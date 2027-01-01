'use strict';

/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * FUIN KDBX 4.0 SERVICE: services/importers/kdbxService.js
 *
 * Zero-external-dependency bidirectional KeePass 2.x (KDBX 4.0) engine using
 * Node.js built-ins (crypto, zlib), argon2, and sodium-native:
 * - Import: Argon2id, Argon2d, AES-KDF; ChaCha20 & AES-256-CBC; GZip;
 *           ChaCha20 / Salsa20 / None inner random streams; RecycleBin skip;
 *           History, TOTP (otp / TimeOtp-Secret-Base32), Card & Note round-trip.
 * - Export: KDBX 4.0 with Argon2id (64 MiB, t=3, p=1), ChaCha20 outer & inner
 *           streams, GZip compression, HMAC-SHA256 block stream.
 * ═══════════════════════════════════════════════════════════════════════════════
 */

const crypto = require('crypto');
const zlib = require('zlib');
const argon2 = require('argon2');
const sodium = require('sodium-native');
const secureMemory = require('../secureMemory');
const { parseKeyfileBuffer } = require('./keyfileService');
const attachmentService = require('../attachmentService');

const KDBX_SIG1 = 0x9aa2d903;
const KDBX_SIG2 = 0xb54bfb67;
const MAX_KDBX_BYTES = 50 * 1024 * 1024;
const MAX_XML_DEPTH = 64;
const MAX_XML_NODES = 250000;
const BLOCK_SIZE = 1024 * 1024; // 1 MiB HMAC stream block size
const KDBX_EPOCH_OFFSET_SEC = 62135596800n; // Seconds between 0001-01-01 and 1970-01-01

const CIPHER_UUID = Object.freeze({
  CHACHA20: Buffer.from('d6038a2b8b6f4cb5a524339a31dbb59a', 'hex'),
  AES256_CBC: Buffer.from('31c1f2e6bf714350be5805216afc5aff', 'hex'),
});

const KDF_UUID = Object.freeze({
  ARGON2ID: Buffer.from('9e298b1956db4773b23dfc3ec6f0a1e6', 'hex'),
  ARGON2D: Buffer.from('ef636ddf8c29444b91f7a9a403e30a0c', 'hex'),
  AES_KDF: Buffer.from('c9d9f39a628a4460bf740d08c18a4fea', 'hex'),
});

const OUTER_FIELD = Object.freeze({
  END_OF_HEADER: 0,
  CIPHER_ID: 2,
  COMPRESSION_FLAGS: 3,
  MASTER_SEED: 4,
  ENCRYPTION_IV: 7,
  KDF_PARAMETERS: 11,
  PUBLIC_CUSTOM_DATA: 12,
});

const INNER_FIELD = Object.freeze({
  END: 0,
  STREAM_ID: 1,
  STREAM_KEY: 2,
  BINARY: 3,
});

const INNER_STREAM_ID = Object.freeze({
  NONE: 0,
  SALSA20: 2,
  CHACHA20: 3,
});

const VD_TYPE = Object.freeze({
  END: 0x00,
  UINT32: 0x04,
  UINT64: 0x05,
  BOOL: 0x08,
  INT32: 0x0c,
  INT64: 0x0d,
  STRING: 0x18,
  BYTE_ARRAY: 0x42,
});

const SALSA20_IV = Buffer.from([0xe8, 0x30, 0x09, 0x4b, 0x97, 0x20, 0x5d, 0x2a]);
const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function secureZero(buf) {
  secureMemory.zeroBuffer(buf);
}

function u64le(val) {
  const b = Buffer.allocUnsafe(8);
  b.writeBigUInt64LE(BigInt(val), 0);
  return b;
}

function u32le(val) {
  const b = Buffer.allocUnsafe(4);
  b.writeUInt32LE(val >>> 0, 0);
  return b;
}

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest();
}

function sha512(buf) {
  return crypto.createHash('sha512').update(buf).digest();
}

function hmacSha256(key, data) {
  return crypto.createHmac('sha256', key).update(data).digest();
}

function generateUuidBytes() {
  const b = crypto.randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  return b;
}

function generateUuidString() {
  return crypto.randomUUID();
}

function sanitizeCardBrand(rawBrand) {
  if (typeof rawBrand !== 'string') return '';
  const lower = rawBrand.trim().toLowerCase();
  if (!lower || lower.length > 32) return '';
  const brandMap = {
    troy: 'Troy',
    visa: 'Visa',
    mastercard: 'Mastercard',
    'master card': 'Mastercard',
    amex: 'Amex',
    'american express': 'Amex',
    discover: 'Discover',
    jcb: 'JCB',
    maestro: 'Maestro',
    generic: '',
  };
  return Object.prototype.hasOwnProperty.call(brandMap, lower) ? brandMap[lower] : '';
}

function normalizeCardLastFour(cardNumber, providedLastFour) {
  if (providedLastFour) return String(providedLastFour).trim().slice(-4);
  const digits = String(cardNumber || '').replace(/\D/g, '');
  return digits.length >= 4 ? digits.slice(-4) : '';
}

// ── VariantDictionary ────────────────────────────────────────────────────────

function readVariantDictionary(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 3) {
    throw new Error('Malformed KDBX VariantDictionary');
  }
  const version = buf.readUInt16LE(0);
  if ((version & 0xff00) !== 0x0100) {
    throw new Error(`Unsupported VariantDictionary version: 0x${version.toString(16)}`);
  }

  let off = 2;
  const map = Object.create(null);

  while (off < buf.length) {
    const type = buf.readUInt8(off);
    off += 1;
    if (type === VD_TYPE.END) {
      return map;
    }
    if (off + 4 > buf.length) throw new Error('Truncated VariantDictionary key length');
    const nameLen = buf.readUInt32LE(off);
    off += 4;
    if (nameLen > 1024 || off + nameLen + 4 > buf.length) {
      throw new Error('Invalid VariantDictionary key length');
    }
    const name = buf.subarray(off, off + nameLen).toString('utf8');
    off += nameLen;

    const valLen = buf.readUInt32LE(off);
    off += 4;
    if (valLen > MAX_KDBX_BYTES || off + valLen > buf.length) {
      throw new Error('Invalid VariantDictionary value length');
    }
    const raw = buf.subarray(off, off + valLen);
    off += valLen;

    let value;
    switch (type) {
      case VD_TYPE.UINT32:
        if (valLen !== 4) throw new Error('Invalid UInt32 in VariantDictionary');
        value = raw.readUInt32LE(0);
        break;
      case VD_TYPE.UINT64:
        if (valLen !== 8) throw new Error('Invalid UInt64 in VariantDictionary');
        value = raw.readBigUInt64LE(0);
        break;
      case VD_TYPE.BOOL:
        if (valLen !== 1) throw new Error('Invalid Bool in VariantDictionary');
        value = raw.readUInt8(0) !== 0;
        break;
      case VD_TYPE.INT32:
        if (valLen !== 4) throw new Error('Invalid Int32 in VariantDictionary');
        value = raw.readInt32LE(0);
        break;
      case VD_TYPE.INT64:
        if (valLen !== 8) throw new Error('Invalid Int64 in VariantDictionary');
        value = raw.readBigInt64LE(0);
        break;
      case VD_TYPE.STRING:
        value = raw.toString('utf8');
        break;
      case VD_TYPE.BYTE_ARRAY:
        value = Buffer.from(raw);
        break;
      default:
        throw new Error(`Unsupported VariantDictionary type: 0x${type.toString(16)}`);
    }

    if (!DANGEROUS_KEYS.has(name)) {
      map[name] = value;
    }
  }
  throw new Error('Unterminated VariantDictionary');
}

function writeVariantDictionary(entries) {
  const parts = [Buffer.from([0x00, 0x01])]; // version 0x0100 LE
  for (const [name, type, val] of entries) {
    const nameBuf = Buffer.from(name, 'utf8');
    let valBuf;
    switch (type) {
      case VD_TYPE.UINT32:
        valBuf = u32le(val);
        break;
      case VD_TYPE.UINT64:
        valBuf = u64le(val);
        break;
      case VD_TYPE.BOOL:
        valBuf = Buffer.from([val ? 1 : 0]);
        break;
      case VD_TYPE.STRING:
        valBuf = Buffer.from(String(val), 'utf8');
        break;
      case VD_TYPE.BYTE_ARRAY:
        valBuf = Buffer.from(val);
        break;
      default:
        throw new Error(`Unsupported VariantDictionary write type: ${type}`);
    }
    const hdr = Buffer.allocUnsafe(5);
    hdr.writeUInt8(type, 0);
    hdr.writeUInt32LE(nameBuf.length, 1);
    parts.push(hdr, nameBuf, u32le(valBuf.length), valBuf);
  }
  parts.push(Buffer.from([VD_TYPE.END]));
  return Buffer.concat(parts);
}

// ── Inner Random Stream (ChaCha20 / Salsa20) ─────────────────────────────────

class InnerRandomStream {
  /**
   * @param {number} streamId INNER_STREAM_ID.*
   * @param {Buffer} keyMaterial Raw key bytes from InnerHeader
   */
  constructor(streamId, keyMaterial) {
    this.streamId = streamId;
    this.key = null;
    this.nonce = null;
    this.blockCounter = 0;
    this.block = Buffer.alloc(64);
    this.pos = 64; // triggers refill on first byte

    if (streamId === INNER_STREAM_ID.NONE) {
      return;
    }
    if (!Buffer.isBuffer(keyMaterial) || keyMaterial.length === 0) {
      throw new Error('Missing inner random stream key');
    }
    if (streamId === INNER_STREAM_ID.CHACHA20) {
      const h = sha512(keyMaterial);
      this.key = Buffer.from(h.subarray(0, 32));
      this.nonce = Buffer.from(h.subarray(32, 44));
      h.fill(0);
    } else if (streamId === INNER_STREAM_ID.SALSA20) {
      this.key = sha256(keyMaterial);
      this.nonce = Buffer.from(SALSA20_IV);
    } else {
      throw new Error(`Unsupported inner random stream ID: ${streamId}`);
    }
  }

  _refill() {
    const zeros = Buffer.alloc(64);
    if (this.streamId === INNER_STREAM_ID.CHACHA20) {
      sodium.crypto_stream_chacha20_ietf_xor_ic(
        this.block,
        zeros,
        this.nonce,
        this.blockCounter,
        this.key
      );
    } else if (this.streamId === INNER_STREAM_ID.SALSA20) {
      sodium.crypto_stream_salsa20_xor_ic(
        this.block,
        zeros,
        this.nonce,
        this.blockCounter,
        this.key
      );
    }
    this.blockCounter += 1;
    this.pos = 0;
  }

  xorBytes(inputBuf) {
    if (!Buffer.isBuffer(inputBuf) || inputBuf.length === 0) {
      return Buffer.alloc(0);
    }
    if (this.streamId === INNER_STREAM_ID.NONE) {
      return Buffer.from(inputBuf);
    }
    const out = Buffer.allocUnsafe(inputBuf.length);
    for (let i = 0; i < inputBuf.length; i++) {
      if (this.pos >= 64) {
        this._refill();
      }
      out[i] = inputBuf[i] ^ this.block[this.pos++];
    }
    return out;
  }

  destroy() {
    secureZero(this.key);
    secureZero(this.nonce);
    secureZero(this.block);
  }
}

// ── Key Derivation & Verification ────────────────────────────────────────────

// KDBX 4.0 specification mandates SHA-256(SHA-256(password)) strictly as the
// composite-key pre-hash fed into Argon2id/Argon2d in deriveTransformedKey();
// it is never used as a standalone password hash.
function resolveKeyFileBytes(options) {
  if (!options) return null;
  if (options.keyFileBuffer) {
    return parseKeyfileBuffer(options.keyFileBuffer).keyBytes;
  }
  if (options.keyFileBytes) {
    if ((!Buffer.isBuffer(options.keyFileBytes) && !(options.keyFileBytes instanceof Uint8Array)) || options.keyFileBytes.length !== 32) {
      throw new Error('keyFileBytes must be exactly 32 bytes');
    }
    return Buffer.from(options.keyFileBytes);
  }
  return null;
}

function computeCompositeKey(password, keyFileBytes = null) {
  const hasPassword = typeof password === 'string' && password.length > 0;
  const hasKeyFile = (Buffer.isBuffer(keyFileBytes) || keyFileBytes instanceof Uint8Array) && keyFileBytes.length === 32;
  if (!hasPassword && !hasKeyFile) {
    throw new Error('KDBX composite key requires a password, a 32-byte keyfile, or both');
  }

  const parts = [];
  let pwBuf = null;
  let pwHash = null;
  let concatBuf = null;
  try {
    if (hasPassword) {
      pwBuf = Buffer.from(password, 'utf8');
      pwHash = sha256(pwBuf);
      parts.push(pwHash);
    }
    if (hasKeyFile) {
      parts.push(Buffer.isBuffer(keyFileBytes) ? keyFileBytes : Buffer.from(keyFileBytes));
    }
    if (parts.length === 1) {
      return sha256(parts[0]);
    }
    concatBuf = Buffer.concat(parts);
    return sha256(concatBuf);
  } finally {
    secureZero(pwBuf);
    secureZero(pwHash);
    secureZero(concatBuf);
  }
}

async function deriveTransformedKey(compositeKey, kdfParams) {
  const uuid = kdfParams.$UUID;
  if (!Buffer.isBuffer(uuid) || uuid.length !== 16) {
    throw new Error('Missing or invalid KDF $UUID');
  }

  if (uuid.equals(KDF_UUID.ARGON2ID) || uuid.equals(KDF_UUID.ARGON2D)) {
    const isId = uuid.equals(KDF_UUID.ARGON2ID);
    const salt = kdfParams.S;
    const memBytes = typeof kdfParams.M === 'bigint' ? kdfParams.M : BigInt(kdfParams.M || 0);
    const iterations = typeof kdfParams.I === 'bigint' ? kdfParams.I : BigInt(kdfParams.I || 0);
    const parallelism = Number(kdfParams.P || 1);
    const version = Number(kdfParams.V || 19);

    if (!Buffer.isBuffer(salt) || salt.length < 8 || salt.length > 128) {
      throw new Error('Invalid Argon2 salt in KDBX');
    }
    if (memBytes < 8192n || memBytes > 1073741824n) {
      throw new Error('Argon2 memory parameter out of safe bounds (8 KiB .. 1 GiB)');
    }
    if (iterations < 1n || iterations > 100n) {
      throw new Error('Argon2 iterations parameter out of safe bounds (1 .. 100)');
    }
    if (parallelism < 1 || parallelism > 16) {
      throw new Error('Argon2 parallelism parameter out of safe bounds (1 .. 16)');
    }
    if (version !== 19) {
      throw new Error(`Unsupported Argon2 version: ${version}`);
    }
    if (kdfParams.K && Buffer.isBuffer(kdfParams.K) && kdfParams.K.length > 0) {
      throw new Error('KDBX Argon2 secret key parameter is not supported');
    }

    const memoryCostKiB = Number(memBytes / 1024n);
    const raw = await argon2.hash(compositeKey, {
      type: isId ? argon2.argon2id : argon2.argon2d,
      salt,
      memoryCost: memoryCostKiB,
      timeCost: Number(iterations),
      parallelism,
      hashLength: 32,
      raw: true,
    });
    const out = Buffer.from(raw);
    secureZero(raw);
    return out;
  }

  if (uuid.equals(KDF_UUID.AES_KDF)) {
    const seed = kdfParams.S;
    const rounds = typeof kdfParams.R === 'bigint' ? kdfParams.R : BigInt(kdfParams.R || 0);
    if (!Buffer.isBuffer(seed) || seed.length !== 32) {
      throw new Error('Invalid AES-KDF seed');
    }
    if (rounds < 1n || rounds > 50000000n) {
      throw new Error('AES-KDF rounds out of safe bounds');
    }
    const left = Buffer.from(compositeKey.subarray(0, 16));
    const right = Buffer.from(compositeKey.subarray(16, 32));
    const cipherL = crypto.createCipheriv('aes-256-ecb', seed, null);
    cipherL.setAutoPadding(false);
    const cipherR = crypto.createCipheriv('aes-256-ecb', seed, null);
    cipherR.setAutoPadding(false);

    let l = left;
    let r = right;
    const n = Number(rounds);
    for (let i = 0; i < n; i++) {
      l = cipherL.update(l);
      r = cipherR.update(r);
    }
    const combined = Buffer.concat([l, r]);
    const out = sha256(combined);
    secureZero(left);
    secureZero(right);
    secureZero(combined);
    return out;
  }

  throw new Error(`Unsupported KDF UUID: ${uuid.toString('hex')}`);
}

function deriveMasterAndHmacKeys(masterSeed, transformedKey) {
  const masterKey = sha256(Buffer.concat([masterSeed, transformedKey]));
  const hmacKeyBase = sha512(Buffer.concat([masterSeed, transformedKey, Buffer.from([0x01])]));
  const headerHmacKey = sha512(Buffer.concat([Buffer.alloc(8, 0xff), hmacKeyBase]));
  return { masterKey, hmacKeyBase, headerHmacKey };
}

function deriveBlockHmacKey(blockIndex, hmacKeyBase) {
  return sha512(Buffer.concat([u64le(blockIndex), hmacKeyBase]));
}

// ── XXE-Safe XML Parser & Serializer ─────────────────────────────────────────

function isSafeXmlCodePoint(code) {
  return Number.isInteger(code) && code > 0 && code <= 0x10ffff && !(code >= 0xd800 && code <= 0xdfff);
}

function decodeXmlEntities(str) {
  return str.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|amp|lt|gt|quot|apos);/g, (_, ent) => {
    if (ent === 'amp') return '&';
    if (ent === 'lt') return '<';
    if (ent === 'gt') return '>';
    if (ent === 'quot') return '"';
    if (ent === 'apos') return "'";
    if (ent.startsWith('#x')) {
      const code = parseInt(ent.slice(2), 16);
      return isSafeXmlCodePoint(code) ? String.fromCodePoint(code) : '';
    }
    if (ent.startsWith('#')) {
      const code = parseInt(ent.slice(1), 10);
      return isSafeXmlCodePoint(code) ? String.fromCodePoint(code) : '';
    }
    return '';
  });
}

function escapeXml(str) {
  return String(str || '')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function parseAttrs(attrStr) {
  const attrs = Object.create(null);
  if (!attrStr) return attrs;
  const re = /([A-Za-z_][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m;
  while ((m = re.exec(attrStr)) !== null) {
    const k = m[1];
    if (!DANGEROUS_KEYS.has(k)) {
      attrs[k] = decodeXmlEntities(m[2] !== undefined ? m[2] : m[3]);
    }
  }
  return attrs;
}

/**
 * Strict, non-validating, XXE-proof XML parser for KDBX payloads.
 * @param {string} xml
 */
function parseXmlSafe(xml) {
  if (typeof xml !== 'string' || !xml.trim()) {
    throw new Error('Empty KDBX XML payload');
  }
  if (/<!(?:DOCTYPE|ENTITY)\b/i.test(xml)) {
    throw new Error('Rejected unsafe XML containing DOCTYPE or ENTITY declaration');
  }

  const root = { tag: '#root', attrs: Object.create(null), children: [], text: '' };
  const stack = [root];
  let idx = 0;
  let nodeCount = 0;
  const len = xml.length;

  while (idx < len) {
    const lt = xml.indexOf('<', idx);
    if (lt === -1) {
      const tail = xml.slice(idx);
      if (tail && stack.length > 1) {
        stack[stack.length - 1].text += decodeXmlEntities(tail);
      }
      break;
    }

    if (lt > idx) {
      const chunk = xml.slice(idx, lt);
      if (stack.length > 1) {
        stack[stack.length - 1].text += decodeXmlEntities(chunk);
      }
    }

    // Processing instruction <?...?>
    if (xml.startsWith('<?', lt)) {
      const end = xml.indexOf('?>', lt + 2);
      if (end === -1) throw new Error('Unterminated XML processing instruction');
      idx = end + 2;
      continue;
    }

    // Comment <!-- ... -->
    if (xml.startsWith('<!--', lt)) {
      const end = xml.indexOf('-->', lt + 4);
      if (end === -1) throw new Error('Unterminated XML comment');
      idx = end + 3;
      continue;
    }

    // CDATA <![CDATA[ ... ]]>
    if (xml.startsWith('<![CDATA[', lt)) {
      const end = xml.indexOf(']]>', lt + 9);
      if (end === -1) throw new Error('Unterminated XML CDATA');
      if (stack.length > 1) {
        stack[stack.length - 1].text += xml.slice(lt + 9, end);
      }
      idx = end + 3;
      continue;
    }

    const gt = xml.indexOf('>', lt + 1);
    if (gt === -1) throw new Error('Unterminated XML tag');

    const rawTag = xml.slice(lt + 1, gt).trim();
    if (!rawTag) throw new Error('Empty XML tag');

    if (rawTag.startsWith('/')) {
      const closeName = rawTag.slice(1).trim();
      const top = stack.pop();
      if (!top || top.tag !== closeName) {
        throw new Error(`Mismatched XML closing tag </${closeName}>`);
      }
      idx = gt + 1;
      continue;
    }

    const selfClosing = rawTag.endsWith('/');
    const body = selfClosing ? rawTag.slice(0, -1).trim() : rawTag;
    const spaceIdx = body.search(/\s/);
    const tagName = spaceIdx === -1 ? body : body.slice(0, spaceIdx);
    const attrPart = spaceIdx === -1 ? '' : body.slice(spaceIdx + 1);

    if (DANGEROUS_KEYS.has(tagName)) {
      throw new Error(`Disallowed XML element name: ${tagName}`);
    }
    nodeCount += 1;
    if (nodeCount > MAX_XML_NODES) {
      throw new Error('XML exceeds maximum node count');
    }

    const node = {
      tag: tagName,
      attrs: parseAttrs(attrPart),
      children: [],
      text: '',
    };
    stack[stack.length - 1].children.push(node);

    if (!selfClosing) {
      if (stack.length >= MAX_XML_DEPTH) {
        throw new Error('XML exceeds maximum nesting depth');
      }
      stack.push(node);
    }

    idx = gt + 1;
  }

  if (stack.length !== 1) {
    throw new Error('Unclosed XML tags in KDBX payload');
  }
  const docEl = root.children.find((c) => c.tag === 'KeePassFile');
  if (!docEl) {
    throw new Error('Missing <KeePassFile> root element');
  }
  return docEl;
}

function decryptProtectedNodesInOrder(node, innerStream) {
  if (!node) return;
  if (
    node.tag === 'Value' &&
    node.attrs &&
    String(node.attrs.Protected || '').toLowerCase() === 'true'
  ) {
    node._wasProtected = true;
    const b64 = (node.text || '').trim();
    if (b64.length > 0) {
      const encBuf = Buffer.from(b64, 'base64');
      const decBuf = innerStream.xorBytes(encBuf);
      node.text = decBuf.toString('utf8');
      secureZero(decBuf);
    } else {
      node.text = '';
    }
  }
  for (const child of node.children) {
    decryptProtectedNodesInOrder(child, innerStream);
  }
}

// ── KDBX Timestamp Helpers ───────────────────────────────────────────────────

function decodeKdbxTime(rawText) {
  const s = String(rawText || '').trim();
  if (!s) return 0;
  if (/^\d{4}-\d{2}-\d{2}T/.test(s)) {
    const parsed = Date.parse(s);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
  }
  try {
    const buf = Buffer.from(s, 'base64');
    if (buf.length === 8) {
      const kdbxSec = buf.readBigInt64LE(0);
      const unixMs = Number((kdbxSec - KDBX_EPOCH_OFFSET_SEC) * 1000n);
      return Number.isFinite(unixMs) && unixMs > 0 ? unixMs : 0;
    }
  } catch {}
  return 0;
}

function encodeKdbxTime(ms) {
  const safeMs = typeof ms === 'number' && Number.isFinite(ms) && ms > 0 ? ms : Date.now();
  const unixSec = BigInt(Math.floor(safeMs / 1000));
  const kdbxSec = unixSec + KDBX_EPOCH_OFFSET_SEC;
  const buf = Buffer.allocUnsafe(8);
  buf.writeBigInt64LE(kdbxSec, 0);
  return buf.toString('base64');
}

function uuidBytesToKdbxBase64(bytes) {
  return Buffer.from(bytes).toString('base64');
}

function kdbxUuidToHex(b64) {
  try {
    return Buffer.from(String(b64 || '').trim(), 'base64').toString('hex');
  } catch {
    return '';
  }
}

// ── XML <-> Fuin Entry Mapping ───────────────────────────────────────────────

function childText(node, tagName) {
  const child = node && node.children ? node.children.find((c) => c.tag === tagName) : null;
  return child ? child.text : '';
}

function childNode(node, tagName) {
  return node && node.children ? node.children.find((c) => c.tag === tagName) : null;
}

const RESERVED_KDBX_STRING_KEYS = new Set([
  'Title',
  'UserName',
  'Password',
  'URL',
  'Notes',
  'otp',
  'TOTP Seed',
  'TimeOtp-Secret-Base32',
  'TimeOtp-Period',
  'TimeOtp-Length',
  'FuinType',
  'FuinCardholderName',
  'FuinCardNumber',
  'FuinCardExpiry',
  'FuinCardCvv',
  'FuinCardPin',
  'FuinCardBrand',
  'FuinCardLastFour',
  'FuinSecureNote',
  'FuinSshAlgorithm',
  'FuinSshKeyType',
  'FuinSshPublicKey',
  'FuinSshPrivateKey',
  'FuinSshFingerprint',
  'FuinPasskeyRpId',
  'FuinPasskeyRpName',
  'FuinPasskeyCredentialId',
  'FuinPasskeyUserHandle',
  'FuinPasskeyUserName',
  'FuinPasskeyAlg',
  'FuinPasskeySignCount',
  'FuinPasskeyPublicKeySpki',
  'FuinPasskeyPrivateKey',
]);

function extractStringFields(entryNode) {
  const fields = Object.create(null);
  const customFields = [];
  for (const child of entryNode.children) {
    if (child.tag !== 'String') continue;
    const key = childText(child, 'Key');
    const valNode = childNode(child, 'Value');
    if (!key || DANGEROUS_KEYS.has(key)) continue;
    const valText = valNode ? valNode.text : '';
    fields[key] = valText;
    if (!RESERVED_KDBX_STRING_KEYS.has(key) && customFields.length < 20) {
      const isProtected = Boolean(
        valNode &&
        (valNode._wasProtected ||
          (valNode.attrs && String(valNode.attrs.Protected || '').toLowerCase() === 'true'))
      );
      customFields.push({ label: key.slice(0, 64), value: valText, hidden: isProtected });
    }
  }
  return { fields, customFields };
}

function parseTagsText(rawTags) {
  if (typeof rawTags !== 'string' || !rawTags.trim()) return [];
  const seen = new Set();
  const out = [];
  for (const part of rawTags.split(/[;,]/)) {
    const cleaned = part.replace(/^#+/, '').replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 32);
    if (!cleaned) continue;
    const lower = cleaned.toLowerCase();
    if (seen.has(lower)) continue;
    seen.add(lower);
    out.push(cleaned);
    if (out.length >= 15) break;
  }
  return out;
}

function buildTotpFromFields(fields) {
  if (fields.otp && fields.otp.trim()) {
    return fields.otp.trim();
  }
  if (fields['TOTP Seed'] && fields['TOTP Seed'].trim()) {
    return fields['TOTP Seed'].trim();
  }
  const secret = (fields['TimeOtp-Secret-Base32'] || '').trim();
  if (!secret) return '';
  const period = parseInt(fields['TimeOtp-Period'] || '30', 10) || 30;
  const digits = parseInt(fields['TimeOtp-Length'] || '6', 10) || 6;
  const label = encodeURIComponent((fields.Title || 'Fuin').trim() || 'Fuin');
  return `otpauth://totp/${label}?secret=${encodeURIComponent(secret)}&digits=${digits}&period=${period}`;
}

function parseKdbxEntryNode(entryNode, categoryName, options) {
  const { fields, customFields } = extractStringFields(entryNode);
  const tags = parseTagsText(childText(entryNode, 'Tags'));
  const timesNode = childNode(entryNode, 'Times');
  const now = typeof options.now === 'number' ? options.now : Date.now();
  const created = decodeKdbxTime(childText(timesNode, 'CreationTime')) || now;
  const updated = decodeKdbxTime(childText(timesNode, 'LastModificationTime')) || created;

  const uuidRaw = childText(entryNode, 'UUID').trim();
  let id = generateUuidString();
  if (uuidRaw) {
    try {
      const b = Buffer.from(uuidRaw, 'base64');
      if (b.length === 16) {
        const h = b.toString('hex');
        id = `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
      }
    } catch {}
  }

  const fuinType = fields.FuinType;
  const title = fields.Title || '';
  const notes = fields.Notes || '';
  const category = categoryName || options.defaultCategory || 'Diğer';

  // Extract password history (up to 5 revisions, matching Fuin ENTRY_SPEC)
  const history = [];
  const historyNode = childNode(entryNode, 'History');
  if (historyNode) {
    for (const histEntry of historyNode.children) {
      if (histEntry.tag !== 'Entry') continue;
      const { fields: hFields } = extractStringFields(histEntry);
      const hTimes = childNode(histEntry, 'Times');
      const hDate = decodeKdbxTime(childText(hTimes, 'LastModificationTime')) || created;
      if (typeof hFields.Password === 'string' && hFields.Password.length > 0) {
        history.push({ password: hFields.Password, date: hDate });
      }
    }
  }
  const trimmedHistory = history.slice(-5);

  if (fuinType === 'card') {
    const cardNumber = fields.FuinCardNumber || fields.Password || '';
    const cardBrand = sanitizeCardBrand(fields.FuinCardBrand);
    const cardLastFour = normalizeCardLastFour(cardNumber, fields.FuinCardLastFour);
    const entry = {
      id,
      type: 'card',
      title: title || 'Kart',
      site: title || 'Kart',
      username: '',
      password: '',
      url: '',
      notes,
      note: notes,
      totp: '',
      category,
      fav: false,
      reprompt: false,
      isDeleted: false,
      deletedAt: null,
      created,
      createdAt: created,
      updated,
      updatedAt: updated,
      cardholderName: fields.FuinCardholderName || fields.UserName || '',
      cardNumber,
      cardExpiry: fields.FuinCardExpiry || '',
      cardCvv: fields.FuinCardCvv || '',
      cardPin: fields.FuinCardPin || '',
    };
    if (cardBrand) entry.cardBrand = cardBrand;
    if (cardLastFour) entry.cardLastFour = cardLastFour;
    if (tags.length > 0) entry.tags = tags;
    if (customFields.length > 0) entry.customFields = customFields;
    return entry;
  }

  if (fuinType === 'note') {
    const secureNote = fields.FuinSecureNote != null ? fields.FuinSecureNote : notes;
    const noteEntry = {
      id,
      type: 'note',
      title: title || 'Güvenli Not',
      site: title || 'Güvenli Not',
      username: '',
      password: '',
      url: '',
      notes,
      note: notes,
      secureNote,
      totp: '',
      category,
      fav: false,
      reprompt: false,
      isDeleted: false,
      deletedAt: null,
      created,
      createdAt: created,
      updated,
      updatedAt: updated,
    };
    if (tags.length > 0) noteEntry.tags = tags;
    if (customFields.length > 0) noteEntry.customFields = customFields;
    return noteEntry;
  }

  if (fuinType === 'ssh_key') {
    const sshEntry = {
      id,
      type: 'ssh_key',
      title: title || 'SSH Key',
      site: title || 'SSH Key',
      username: fields.FuinSshKeyType || fields.UserName || '',
      password: '',
      url: '',
      notes,
      note: notes,
      totp: '',
      category,
      fav: false,
      reprompt: false,
      isDeleted: false,
      deletedAt: null,
      created,
      createdAt: created,
      updated,
      updatedAt: updated,
      sshAlgorithm: fields.FuinSshAlgorithm || 'ed25519',
      sshKeyType: fields.FuinSshKeyType || 'ssh-ed25519',
      sshPublicKey: fields.FuinSshPublicKey || '',
      sshPrivateKey: fields.FuinSshPrivateKey || '',
      sshFingerprint: fields.FuinSshFingerprint || '',
    };
    if (tags.length > 0) sshEntry.tags = tags;
    if (customFields.length > 0) sshEntry.customFields = customFields;
    return sshEntry;
  }

  if (fuinType === 'passkey') {
    const pkEntry = {
      id,
      type: 'passkey',
      title: title || fields.FuinPasskeyRpId || 'Passkey',
      site: title || fields.FuinPasskeyRpId || 'Passkey',
      username: fields.FuinPasskeyUserName || fields.UserName || '',
      password: '',
      url: fields.URL || '',
      notes,
      note: notes,
      totp: '',
      category,
      fav: false,
      reprompt: false,
      isDeleted: false,
      deletedAt: null,
      created,
      createdAt: created,
      updated,
      updatedAt: updated,
      passkeyRpId: fields.FuinPasskeyRpId || '',
      passkeyRpName: fields.FuinPasskeyRpName || title || '',
      passkeyCredentialId: fields.FuinPasskeyCredentialId || '',
      passkeyUserHandle: fields.FuinPasskeyUserHandle || '',
      passkeyUserName: fields.FuinPasskeyUserName || fields.UserName || '',
      passkeyAlg: Number(fields.FuinPasskeyAlg || -7),
      passkeySignCount: Number(fields.FuinPasskeySignCount || 0),
      passkeyPublicKeySpki: fields.FuinPasskeyPublicKeySpki || '',
      passkeyPrivateKey: fields.FuinPasskeyPrivateKey || '',
    };
    if (tags.length > 0) pkEntry.tags = tags;
    if (customFields.length > 0) pkEntry.customFields = customFields;
    return pkEntry;
  }

  const derivedTitle = title || (() => {
    try {
      return fields.URL ? new URL(fields.URL).hostname : '';
    } catch {
      return fields.URL || '';
    }
  })();

  const loginEntry = {
    id,
    type: 'login',
    title: derivedTitle,
    site: derivedTitle,
    username: fields.UserName || '',
    password: fields.Password || '',
    url: fields.URL || '',
    notes,
    note: notes,
    totp: buildTotpFromFields(fields),
    category,
    fav: false,
    reprompt: false,
    isDeleted: false,
    deletedAt: null,
    created,
    createdAt: created,
    updated,
    updatedAt: updated,
  };
  if (trimmedHistory.length > 0) {
    loginEntry.history = trimmedHistory;
  }
  if (tags.length > 0) {
    loginEntry.tags = tags;
  }
  if (customFields.length > 0) {
    loginEntry.customFields = customFields;
  }
  return loginEntry;
}

function parseEntryBinaries(entryNode, innerBinaries, stats = null) {
  if (!Array.isArray(innerBinaries) || innerBinaries.length === 0) return [];
  const out = [];
  const seenRefs = new Set();
  for (const child of entryNode.children) {
    if (child.tag !== 'Binary') continue;
    if (out.length >= attachmentService.MAX_ATTACHMENTS_PER_ENTRY) break;
    const keyName = childText(child, 'Key') || 'attachment.bin';
    const valNode = childNode(child, 'Value');
    if (!valNode) continue;
    const refAttr = valNode.attrs && valNode.attrs.Ref;
    if (refAttr === undefined || refAttr === null || !/^\d+$/.test(String(refAttr).trim())) continue;
    const refIdx = Number(refAttr);
    if (!Number.isInteger(refIdx) || refIdx < 0 || refIdx >= innerBinaries.length) continue;
    if (seenRefs.has(refIdx)) continue;
    const binBuf = innerBinaries[refIdx];
    if (!binBuf || binBuf.length === 0 || binBuf.length > attachmentService.MAX_ATTACHMENT_BYTES) continue;
    if (stats && (stats.importedAttachmentBytes + binBuf.length > attachmentService.MAX_VAULT_ATTACHMENT_BYTES)) {
      continue;
    }
    try {
      out.push(attachmentService.buildAttachmentFromBuffer(keyName, binBuf));
      seenRefs.add(refIdx);
      if (stats) stats.importedAttachmentBytes += binBuf.length;
    } catch {}
  }
  return out;
}

function collectEntriesFromGroup(groupNode, pathParts, recycleBinHex, outEntries, stats, options) {
  const groupUuidHex = kdbxUuidToHex(childText(groupNode, 'UUID'));
  if (recycleBinHex && groupUuidHex && groupUuidHex === recycleBinHex) {
    stats.skippedCount += countEntriesRecursive(groupNode);
    return;
  }

  const groupName = (childText(groupNode, 'Name') || '').trim();
  const isRoot = pathParts.length === 0;
  const nextPath = isRoot ? [''] : [...pathParts, groupName];
  const category = nextPath.slice(1).filter(Boolean).join(' / ') || options.defaultCategory || 'Diğer';

  for (const child of groupNode.children) {
    if (child.tag === 'Entry') {
      const entry = parseKdbxEntryNode(child, category, options);
      const parsedAtts = parseEntryBinaries(child, options.innerBinaries, stats);
      if (parsedAtts.length > 0) {
        entry.attachments = parsedAtts;
      }
      const hasData = Boolean(
        entry.title ||
          entry.username ||
          entry.password ||
          entry.url ||
          entry.notes ||
          entry.cardNumber ||
          entry.secureNote ||
          entry.sshPublicKey ||
          entry.sshPrivateKey ||
          entry.passkeyCredentialId ||
          parsedAtts.length > 0
      );
      if (hasData) {
        outEntries.push(entry);
      } else {
        stats.skippedCount += 1;
      }
    } else if (child.tag === 'Group') {
      collectEntriesFromGroup(child, nextPath, recycleBinHex, outEntries, stats, options);
    }
  }
}

function countEntriesRecursive(groupNode) {
  let count = 0;
  for (const child of groupNode.children) {
    if (child.tag === 'Entry') count += 1;
    else if (child.tag === 'Group') count += countEntriesRecursive(child);
  }
  return count;
}

// ── XML Builder for KDBX 4.0 Export ──────────────────────────────────────────

function renderXmlStringField(key, value, protect, innerStream) {
  const safeVal = value == null ? '' : String(value);
  if (protect) {
    const plainBuf = Buffer.from(safeVal, 'utf8');
    const encBuf = innerStream.xorBytes(plainBuf);
    const b64 = encBuf.toString('base64');
    secureZero(plainBuf);
    secureZero(encBuf);
    return `      <String><Key>${escapeXml(key)}</Key><Value Protected="True">${b64}</Value></String>\n`;
  }
  return `      <String><Key>${escapeXml(key)}</Key><Value>${escapeXml(safeVal)}</Value></String>\n`;
}

function renderEntryXml(entry, innerStream, includeHistory = true, binaryCollector = null) {
  const type = entry.type || 'login';
  const title = entry.title || entry.site || '';
  const notes = entry.notes != null ? entry.notes : (entry.note || '');
  const created = entry.created || entry.createdAt || Date.now();
  const updated = entry.updated || entry.updatedAt || created;

  let uuidBytes;
  if (typeof entry.id === 'string' && /^[0-9a-f-]{32,36}$/i.test(entry.id)) {
    const hex = entry.id.replace(/-/g, '');
    uuidBytes = hex.length === 32 ? Buffer.from(hex, 'hex') : generateUuidBytes();
  } else {
    uuidBytes = generateUuidBytes();
  }

  let xml = '    <Entry>\n';
  xml += `      <UUID>${uuidBytesToKdbxBase64(uuidBytes)}</UUID>\n`;
  xml += '      <IconID>0</IconID>\n';
  xml += '      <Times>\n';
  xml += `        <CreationTime>${encodeKdbxTime(created)}</CreationTime>\n`;
  xml += `        <LastModificationTime>${encodeKdbxTime(updated)}</LastModificationTime>\n`;
  xml += `        <LastAccessTime>${encodeKdbxTime(updated)}</LastAccessTime>\n`;
  xml += '        <Expires>False</Expires>\n';
  xml += '      </Times>\n';
  if (Array.isArray(entry.tags) && entry.tags.length > 0) {
    const cleanTags = entry.tags
      .filter((t) => typeof t === 'string' && t.trim())
      .map((t) => t.trim())
      .slice(0, 15);
    if (cleanTags.length > 0) {
      xml += `      <Tags>${escapeXml(cleanTags.join(';'))}</Tags>\n`;
    }
  }

  if (type === 'card') {
    const summaryParts = [
      entry.cardBrand ? `Brand: ${entry.cardBrand}` : '',
      entry.cardExpiry ? `Expiry: ${entry.cardExpiry}` : '',
      notes || '',
    ].filter(Boolean);
    xml += renderXmlStringField('Title', title || 'Kart', false, innerStream);
    xml += renderXmlStringField('UserName', entry.cardholderName || '', false, innerStream);
    xml += renderXmlStringField('Password', entry.cardNumber || '', true, innerStream);
    xml += renderXmlStringField('URL', '', false, innerStream);
    xml += renderXmlStringField('Notes', summaryParts.join('\n'), false, innerStream);
    xml += renderXmlStringField('FuinType', 'card', false, innerStream);
    xml += renderXmlStringField('FuinCardholderName', entry.cardholderName || '', false, innerStream);
    xml += renderXmlStringField('FuinCardNumber', entry.cardNumber || '', true, innerStream);
    xml += renderXmlStringField('FuinCardExpiry', entry.cardExpiry || '', false, innerStream);
    xml += renderXmlStringField('FuinCardCvv', entry.cardCvv || '', true, innerStream);
    xml += renderXmlStringField('FuinCardPin', entry.cardPin || '', true, innerStream);
    if (entry.cardBrand) {
      xml += renderXmlStringField('FuinCardBrand', entry.cardBrand, false, innerStream);
    }
  } else if (type === 'note') {
    const secText = entry.secureNote != null ? String(entry.secureNote) : String(notes);
    xml += renderXmlStringField('Title', title || 'Güvenli Not', false, innerStream);
    xml += renderXmlStringField('UserName', '', false, innerStream);
    xml += renderXmlStringField('Password', '', true, innerStream);
    xml += renderXmlStringField('URL', '', false, innerStream);
    xml += renderXmlStringField('Notes', notes || secText, false, innerStream);
    xml += renderXmlStringField('FuinType', 'note', false, innerStream);
    xml += renderXmlStringField('FuinSecureNote', secText, true, innerStream);
  } else if (type === 'ssh_key') {
    xml += renderXmlStringField('Title', title || 'SSH Key', false, innerStream);
    xml += renderXmlStringField('UserName', entry.sshKeyType || '', false, innerStream);
    xml += renderXmlStringField('Password', '', true, innerStream);
    xml += renderXmlStringField('URL', '', false, innerStream);
    xml += renderXmlStringField('Notes', notes || entry.sshPublicKey || '', false, innerStream);
    xml += renderXmlStringField('FuinType', 'ssh_key', false, innerStream);
    xml += renderXmlStringField('FuinSshAlgorithm', entry.sshAlgorithm || 'ed25519', false, innerStream);
    xml += renderXmlStringField('FuinSshKeyType', entry.sshKeyType || '', false, innerStream);
    xml += renderXmlStringField('FuinSshPublicKey', entry.sshPublicKey || '', false, innerStream);
    xml += renderXmlStringField('FuinSshPrivateKey', entry.sshPrivateKey || '', true, innerStream);
    xml += renderXmlStringField('FuinSshFingerprint', entry.sshFingerprint || '', false, innerStream);
  } else if (type === 'passkey') {
    xml += renderXmlStringField('Title', title || entry.passkeyRpId || 'Passkey', false, innerStream);
    xml += renderXmlStringField('UserName', entry.passkeyUserName || entry.username || '', false, innerStream);
    xml += renderXmlStringField('Password', '', true, innerStream);
    xml += renderXmlStringField('URL', entry.url || '', false, innerStream);
    xml += renderXmlStringField('Notes', notes, false, innerStream);
    xml += renderXmlStringField('FuinType', 'passkey', false, innerStream);
    xml += renderXmlStringField('FuinPasskeyRpId', entry.passkeyRpId || '', false, innerStream);
    xml += renderXmlStringField('FuinPasskeyRpName', entry.passkeyRpName || '', false, innerStream);
    xml += renderXmlStringField('FuinPasskeyCredentialId', entry.passkeyCredentialId || '', false, innerStream);
    xml += renderXmlStringField('FuinPasskeyUserHandle', entry.passkeyUserHandle || '', false, innerStream);
    xml += renderXmlStringField('FuinPasskeyUserName', entry.passkeyUserName || '', false, innerStream);
    xml += renderXmlStringField('FuinPasskeyAlg', String(entry.passkeyAlg != null ? entry.passkeyAlg : -7), false, innerStream);
    xml += renderXmlStringField('FuinPasskeySignCount', String(entry.passkeySignCount || 0), false, innerStream);
    xml += renderXmlStringField('FuinPasskeyPublicKeySpki', entry.passkeyPublicKeySpki || '', false, innerStream);
    xml += renderXmlStringField('FuinPasskeyPrivateKey', entry.passkeyPrivateKey || '', true, innerStream);
  } else {
    xml += renderXmlStringField('Title', title, false, innerStream);
    xml += renderXmlStringField('UserName', entry.username || '', false, innerStream);
    xml += renderXmlStringField('Password', entry.password != null ? String(entry.password) : '', true, innerStream);
    xml += renderXmlStringField('URL', entry.url || '', false, innerStream);
    xml += renderXmlStringField('Notes', notes, false, innerStream);
    if (entry.totp) {
      const totpVal = String(entry.totp).trim();
      const otpUri = /^otpauth:\/\//i.test(totpVal)
        ? totpVal
        : `otpauth://totp/${encodeURIComponent(title || 'Fuin')}?secret=${encodeURIComponent(totpVal.replace(/\s+/g, ''))}`;
      xml += renderXmlStringField('otp', otpUri, true, innerStream);
    }
  }

  if (Array.isArray(entry.customFields) && entry.customFields.length > 0) {
    for (const cf of entry.customFields.slice(0, 20)) {
      if (!cf || typeof cf !== 'object') continue;
      const label = typeof cf.label === 'string' ? cf.label.trim().slice(0, 64) : '';
      if (!label || DANGEROUS_KEYS.has(label) || RESERVED_KDBX_STRING_KEYS.has(label)) continue;
      const val = cf.value == null ? '' : String(cf.value);
      xml += renderXmlStringField(label, val, Boolean(cf.hidden), innerStream);
    }
  }

  if (binaryCollector && Array.isArray(entry.attachments) && entry.attachments.length > 0) {
    for (const att of entry.attachments.slice(0, attachmentService.MAX_ATTACHMENTS_PER_ENTRY)) {
      const ref = binaryCollector.register(att);
      if (ref !== null) {
        const safeKey = attachmentService.sanitizeAttachmentName(att.name);
        xml += `      <Binary><Key>${escapeXml(safeKey)}</Key><Value Ref="${ref}" /></Binary>\n`;
      }
    }
  }

  if (type !== 'card' && type !== 'note' && type !== 'ssh_key' && type !== 'passkey') {
    if (includeHistory && Array.isArray(entry.history) && entry.history.length > 0) {
      xml += '      <History>\n';
      for (const rev of entry.history.slice(-5)) {
        if (!rev || typeof rev.password !== 'string') continue;
        const revDate = typeof rev.date === 'number' && rev.date > 0 ? rev.date : updated;
        xml += '        <Entry>\n';
        xml += `          <UUID>${uuidBytesToKdbxBase64(uuidBytes)}</UUID>\n`;
        xml += '          <Times>\n';
        xml += `            <CreationTime>${encodeKdbxTime(created)}</CreationTime>\n`;
        xml += `            <LastModificationTime>${encodeKdbxTime(revDate)}</LastModificationTime>\n`;
        xml += '          </Times>\n';
        xml += renderXmlStringField('Title', title, false, innerStream);
        xml += renderXmlStringField('UserName', entry.username || '', false, innerStream);
        xml += renderXmlStringField('Password', rev.password, true, innerStream);
        xml += '        </Entry>\n';
      }
      xml += '      </History>\n';
    }
  }

  xml += '    </Entry>\n';
  return xml;
}

function createBinaryCollector() {
  const buffers = [];
  const hashToIdx = new Map();
  let totalBytes = 0;
  return {
    buffers,
    register(att) {
      if (!att || typeof att.data !== 'string') return null;
      const decodedLen = attachmentService.decodedBase64ByteLength(att.data);
      if (decodedLen <= 0 || decodedLen > attachmentService.MAX_ATTACHMENT_BYTES) return null;
      const cleanB64 = att.data.replace(/\s+/g, '');
      const raw = Buffer.from(cleanB64, 'base64');
      if (raw.length === 0 || raw.length > attachmentService.MAX_ATTACHMENT_BYTES) {
        secureZero(raw);
        return null;
      }
      const sha = attachmentService.computeSha256Hex(raw);
      if (hashToIdx.has(sha)) {
        secureZero(raw);
        return hashToIdx.get(sha);
      }
      if (totalBytes + raw.length > attachmentService.MAX_VAULT_ATTACHMENT_BYTES) {
        secureZero(raw);
        return null;
      }
      const idx = buffers.length;
      buffers.push(raw);
      hashToIdx.set(sha, idx);
      totalBytes += raw.length;
      return idx;
    },
    zeroAll() {
      for (const b of buffers) secureZero(b);
      buffers.length = 0;
    },
  };
}

function buildKdbxXml(entries, innerStream, binaryCollector = null) {
  const grouped = new Map();
  const rootEntries = [];

  for (const e of entries) {
    if (!e || e.isDeleted) continue;
    const cat = typeof e.category === 'string' ? e.category.trim() : '';
    if (!cat || cat === 'Genel' || cat === 'Diğer') {
      rootEntries.push({ entry: e, cat });
    } else {
      if (!grouped.has(cat)) grouped.set(cat, []);
      grouped.get(cat).push(e);
    }
  }

  const nowB64 = encodeKdbxTime(Date.now());
  const rootUuidB64 = uuidBytesToKdbxBase64(generateUuidBytes());

  let xml = '<?xml version="1.0" encoding="utf-8" standalone="yes"?>\n';
  xml += '<KeePassFile>\n';
  xml += '  <Meta>\n';
  xml += '    <Generator>Fuin</Generator>\n';
  xml += '    <DatabaseName>Fuin Vault</DatabaseName>\n';
  xml += `    <DatabaseNameChanged>${nowB64}</DatabaseNameChanged>\n`;
  xml += '    <MemoryProtection>\n';
  xml += '      <ProtectTitle>False</ProtectTitle>\n';
  xml += '      <ProtectUserName>False</ProtectUserName>\n';
  xml += '      <ProtectPassword>True</ProtectPassword>\n';
  xml += '      <ProtectURL>False</ProtectURL>\n';
  xml += '      <ProtectNotes>False</ProtectNotes>\n';
  xml += '    </MemoryProtection>\n';
  xml += '    <RecycleBinEnabled>False</RecycleBinEnabled>\n';
  xml += '    <HistoryMaxItems>10</HistoryMaxItems>\n';
  xml += '  </Meta>\n';
  xml += '  <Root>\n';
  xml += '    <Group>\n';
  xml += `      <UUID>${rootUuidB64}</UUID>\n`;
  xml += '      <Name>Fuin</Name>\n';
  xml += '      <IconID>48</IconID>\n';

  // Ungrouped / Genel / Diğer entries: preserve category via sub-group if explicitly Diğer/Genel or keep in root if empty
  const byDefaultCat = new Map();
  for (const item of rootEntries) {
    const key = item.cat || '';
    if (!byDefaultCat.has(key)) byDefaultCat.set(key, []);
    byDefaultCat.get(key).push(item.entry);
  }
  if (byDefaultCat.has('')) {
    for (const e of byDefaultCat.get('')) {
      xml += renderEntryXml(e, innerStream, true, binaryCollector);
    }
    byDefaultCat.delete('');
  }
  for (const [catName, list] of byDefaultCat.entries()) {
    xml += '      <Group>\n';
    xml += `        <UUID>${uuidBytesToKdbxBase64(generateUuidBytes())}</UUID>\n`;
    xml += `        <Name>${escapeXml(catName)}</Name>\n`;
    for (const e of list) {
      xml += renderEntryXml(e, innerStream, true, binaryCollector);
    }
    xml += '      </Group>\n';
  }

  for (const [catName, list] of grouped.entries()) {
    xml += '      <Group>\n';
    xml += `        <UUID>${uuidBytesToKdbxBase64(generateUuidBytes())}</UUID>\n`;
    xml += `        <Name>${escapeXml(catName)}</Name>\n`;
    for (const e of list) {
      xml += renderEntryXml(e, innerStream, true, binaryCollector);
    }
    xml += '      </Group>\n';
  }

  xml += '    </Group>\n';
  xml += '  </Root>\n';
  xml += '</KeePassFile>\n';
  return xml;
}

// ── Public Import & Export API ───────────────────────────────────────────────

/**
 * Import entries from a KDBX 4.x database buffer.
 * @param {Buffer} buf
 * @param {string} password
 * @param {object} [options]
 * @returns {Promise<{ format: 'kdbx', version: string, entries: object[], count: number, skippedCount: number }>}
 */
async function importKdbxBuffer(buf, password, options = {}) {
  if (!Buffer.isBuffer(buf) || buf.length < 16) {
    throw new Error('Invalid KDBX file buffer');
  }
  if (buf.length > MAX_KDBX_BYTES) {
    throw new Error('KDBX file exceeds 50 MB size limit');
  }
  const hasPassword = typeof password === 'string' && password.length > 0;
  const hasKeyFileInput = Boolean(options.keyFileBuffer || options.keyFileBytes);
  if (typeof password === 'string' && password.length > 1024) {
    throw new Error('Invalid password');
  }
  if (!hasPassword && !hasKeyFileInput) {
    throw new Error('Invalid password');
  }

  const sig1 = buf.readUInt32LE(0);
  const sig2 = buf.readUInt32LE(4);
  if (sig1 !== KDBX_SIG1 || sig2 !== KDBX_SIG2) {
    throw new Error('Not a valid KDBX file (invalid magic signature)');
  }

  const minorVersion = buf.readUInt16LE(8);
  const majorVersion = buf.readUInt16LE(10);
  if (majorVersion !== 4) {
    throw new Error(`Unsupported KDBX version ${majorVersion}.${minorVersion}; KDBX 4.x is required`);
  }

  let off = 12;
  let cipherId = null;
  let compressionFlags = 0;
  let masterSeed = null;
  let encryptionIV = null;
  let kdfParams = null;

  while (true) {
    if (off + 5 > buf.length) {
      throw new Error('Truncated KDBX outer header');
    }
    const fieldId = buf.readUInt8(off);
    const size = buf.readUInt32LE(off + 1);
    off += 5;
    if (size > MAX_KDBX_BYTES || off + size > buf.length) {
      throw new Error('Invalid KDBX outer header field size');
    }
    const data = buf.subarray(off, off + size);
    off += size;

    if (fieldId === OUTER_FIELD.END_OF_HEADER) {
      break;
    } else if (fieldId === OUTER_FIELD.CIPHER_ID) {
      cipherId = Buffer.from(data);
    } else if (fieldId === OUTER_FIELD.COMPRESSION_FLAGS) {
      if (size !== 4) throw new Error('Invalid CompressionFlags size');
      compressionFlags = data.readUInt32LE(0);
    } else if (fieldId === OUTER_FIELD.MASTER_SEED) {
      masterSeed = Buffer.from(data);
    } else if (fieldId === OUTER_FIELD.ENCRYPTION_IV) {
      encryptionIV = Buffer.from(data);
    } else if (fieldId === OUTER_FIELD.KDF_PARAMETERS) {
      kdfParams = readVariantDictionary(data);
    }
  }

  const outerHeaderBytes = buf.subarray(0, off);
  if (off + 64 > buf.length) {
    throw new Error('Missing KDBX header SHA-256 / HMAC');
  }
  const expectedHeaderSha = buf.subarray(off, off + 32);
  const expectedHeaderHmac = buf.subarray(off + 32, off + 64);
  off += 64;

  const actualHeaderSha = sha256(outerHeaderBytes);
  if (!crypto.timingSafeEqual(actualHeaderSha, expectedHeaderSha)) {
    throw new Error('KDBX header SHA-256 mismatch (corrupted file)');
  }

  if (!cipherId || !masterSeed || masterSeed.length !== 32 || !encryptionIV || !kdfParams) {
    throw new Error('Incomplete KDBX 4.0 header');
  }
  if (compressionFlags !== 0 && compressionFlags !== 1) {
    throw new Error(`Unsupported KDBX compression flag: ${compressionFlags}`);
  }

  let compositeKey = null;
  let transformedKey = null;
  let keys = null;
  let innerStream = null;
  let decryptedPayload = null;
  let plainData = null;
  let streamKey = null;
  let parsedKeyFileBytes = null;

  try {
    parsedKeyFileBytes = resolveKeyFileBytes(options);
    compositeKey = computeCompositeKey(hasPassword ? password : '', parsedKeyFileBytes);
    transformedKey = await deriveTransformedKey(compositeKey, kdfParams);
    keys = deriveMasterAndHmacKeys(masterSeed, transformedKey);

    const actualHeaderHmac = hmacSha256(keys.headerHmacKey, outerHeaderBytes);
    if (!crypto.timingSafeEqual(actualHeaderHmac, expectedHeaderHmac)) {
      throw new Error('Invalid password or corrupted KDBX header');
    }

    // Read & verify HMAC block stream
    const encryptedChunks = [];
    let totalEncLen = 0;
    let blockIdx = 0n;
    let terminated = false;

    while (off < buf.length) {
      if (off + 36 > buf.length) {
        throw new Error('Truncated KDBX HMAC block header');
      }
      const blockHmac = buf.subarray(off, off + 32);
      const blockLen = buf.readUInt32LE(off + 32);
      off += 36;
      if (blockLen > MAX_KDBX_BYTES || off + blockLen > buf.length) {
        throw new Error('Invalid KDBX HMAC block size');
      }
      const blockData = buf.subarray(off, off + blockLen);
      off += blockLen;

      const blockKey = deriveBlockHmacKey(blockIdx, keys.hmacKeyBase);
      const expectedBlockHmac = hmacSha256(
        blockKey,
        Buffer.concat([u64le(blockIdx), u32le(blockLen), blockData])
      );
      secureZero(blockKey);

      if (!crypto.timingSafeEqual(expectedBlockHmac, blockHmac)) {
        throw new Error(`KDBX block ${blockIdx} HMAC verification failed`);
      }

      if (blockLen === 0) {
        terminated = true;
        break;
      }

      totalEncLen += blockLen;
      if (totalEncLen > MAX_KDBX_BYTES) {
        throw new Error('KDBX encrypted payload exceeds 50 MB limit');
      }
      encryptedChunks.push(blockData);
      blockIdx += 1n;
    }

    if (!terminated) {
      throw new Error('Missing terminating zero-length HMAC block in KDBX');
    }

    const encryptedPayload = Buffer.concat(encryptedChunks);

    if (cipherId.equals(CIPHER_UUID.CHACHA20)) {
      if (encryptionIV.length !== 12) {
        throw new Error('Invalid ChaCha20 IV length in KDBX');
      }
      decryptedPayload = Buffer.allocUnsafe(encryptedPayload.length);
      sodium.crypto_stream_chacha20_ietf_xor(
        decryptedPayload,
        encryptedPayload,
        encryptionIV,
        keys.masterKey
      );
    } else if (cipherId.equals(CIPHER_UUID.AES256_CBC)) {
      if (encryptionIV.length !== 16) {
        throw new Error('Invalid AES-256-CBC IV length in KDBX');
      }
      const decipher = crypto.createDecipheriv('aes-256-cbc', keys.masterKey, encryptionIV);
      decryptedPayload = Buffer.concat([decipher.update(encryptedPayload), decipher.final()]);
    } else {
      throw new Error(`Unsupported KDBX cipher UUID: ${cipherId.toString('hex')}`);
    }

    plainData =
      compressionFlags === 1
        ? zlib.gunzipSync(decryptedPayload, { maxOutputLength: MAX_KDBX_BYTES })
        : decryptedPayload;

    // Parse Inner Header
    let innerOff = 0;
    let streamId = INNER_STREAM_ID.NONE;
    const innerBinaries = [];
    let totalInnerBinaryBytes = 0;

    while (true) {
      if (innerOff + 5 > plainData.length) {
        throw new Error('Truncated KDBX inner header');
      }
      const type = plainData.readUInt8(innerOff);
      const size = plainData.readUInt32LE(innerOff + 1);
      innerOff += 5;
      if (size > MAX_KDBX_BYTES || innerOff + size > plainData.length) {
        throw new Error('Invalid KDBX inner header field size');
      }
      const data = plainData.subarray(innerOff, innerOff + size);
      innerOff += size;

      if (type === INNER_FIELD.END) {
        break;
      } else if (type === INNER_FIELD.STREAM_ID) {
        if (size !== 4) throw new Error('Invalid InnerRandomStreamID size');
        streamId = data.readUInt32LE(0);
      } else if (type === INNER_FIELD.STREAM_KEY) {
        streamKey = Buffer.from(data);
      } else if (type === INNER_FIELD.BINARY) {
        if (size > 1) {
          const binLen = size - 1;
          if (binLen <= attachmentService.MAX_ATTACHMENT_BYTES &&
              totalInnerBinaryBytes + binLen <= attachmentService.MAX_VAULT_ATTACHMENT_BYTES) {
            innerBinaries.push(Buffer.from(data.subarray(1)));
            totalInnerBinaryBytes += binLen;
          } else {
            innerBinaries.push(null); // Preserve Ref index alignment
          }
        } else {
          innerBinaries.push(null);
        }
      }
    }

    const xmlStr = plainData.subarray(innerOff).toString('utf8');
    secureZero(decryptedPayload);
    if (plainData !== decryptedPayload) secureZero(plainData);

    const docEl = parseXmlSafe(xmlStr);
    innerStream = new InnerRandomStream(streamId, streamKey);
    secureZero(streamKey);

    decryptProtectedNodesInOrder(docEl, innerStream);

    const metaNode = childNode(docEl, 'Meta');
    const recycleBinHex = kdbxUuidToHex(childText(metaNode, 'RecycleBinUUID'));
    const rootNode = childNode(docEl, 'Root');
    const topGroup = childNode(rootNode, 'Group');

    const entries = [];
    const stats = { skippedCount: 0, importedAttachmentBytes: 0 };
    try {
      if (topGroup) {
        collectEntriesFromGroup(topGroup, [], recycleBinHex, entries, stats, { ...options, innerBinaries });
      }
    } finally {
      for (const b of innerBinaries) {
        if (b) secureZero(b);
      }
    }

    return {
      format: 'kdbx',
      version: `${majorVersion}.${minorVersion}`,
      entries,
      count: entries.length,
      skippedCount: stats.skippedCount,
    };
  } finally {
    secureZero(parsedKeyFileBytes);
    secureZero(compositeKey);
    secureZero(transformedKey);
    secureZero(decryptedPayload);
    if (plainData && plainData !== decryptedPayload) secureZero(plainData);
    secureZero(streamKey);
    if (keys) {
      secureZero(keys.masterKey);
      secureZero(keys.hmacKeyBase);
      secureZero(keys.headerHmacKey);
    }
    if (innerStream) innerStream.destroy();
  }
}

/**
 * Export Fuin entries into an encrypted KDBX 4.0 buffer (Argon2id + ChaCha20 + GZip).
 * @param {object[]} entries
 * @param {string} password
 * @param {object} [options]
 * @returns {Promise<Buffer>}
 */
async function exportKdbxBuffer(entries, password, options = {}) {
  if (!Array.isArray(entries)) {
    throw new Error('Entries must be an array');
  }
  const hasPassword = typeof password === 'string' && password.length > 0;
  const hasKeyFileInput = Boolean(options.keyFileBuffer || options.keyFileBytes);
  if (typeof password === 'string' && password.length > 1024) {
    throw new Error('Invalid password for KDBX export');
  }
  if (!hasPassword && !hasKeyFileInput) {
    throw new Error('Invalid password for KDBX export');
  }

  const kdfSalt = crypto.randomBytes(32);
  const masterSeed = crypto.randomBytes(32);
  const encryptionIV = crypto.randomBytes(12);
  const innerStreamKey = crypto.randomBytes(64);

  const memBytes = BigInt(options.memoryBytes || 64 * 1024 * 1024); // 64 MiB default
  const iterations = BigInt(options.iterations || 3);
  const parallelism = Number(options.parallelism || 1);

  const kdfDict = writeVariantDictionary([
    ['$UUID', VD_TYPE.BYTE_ARRAY, KDF_UUID.ARGON2ID],
    ['S', VD_TYPE.BYTE_ARRAY, kdfSalt],
    ['P', VD_TYPE.UINT32, parallelism],
    ['M', VD_TYPE.UINT64, memBytes],
    ['I', VD_TYPE.UINT64, iterations],
    ['V', VD_TYPE.UINT32, 19],
  ]);

  const kdfParamsObj = {
    $UUID: KDF_UUID.ARGON2ID,
    S: kdfSalt,
    P: parallelism,
    M: memBytes,
    I: iterations,
    V: 19,
  };

  function makeOuterTlv(fieldId, dataBuf) {
    const hdr = Buffer.allocUnsafe(5);
    hdr.writeUInt8(fieldId, 0);
    hdr.writeUInt32LE(dataBuf.length, 1);
    return Buffer.concat([hdr, dataBuf]);
  }

  const preamble = Buffer.allocUnsafe(12);
  preamble.writeUInt32LE(KDBX_SIG1, 0);
  preamble.writeUInt32LE(KDBX_SIG2, 4);
  preamble.writeUInt16LE(0, 8); // minor = 0
  preamble.writeUInt16LE(4, 10); // major = 4

  const outerHeaderBytes = Buffer.concat([
    preamble,
    makeOuterTlv(OUTER_FIELD.CIPHER_ID, CIPHER_UUID.CHACHA20),
    makeOuterTlv(OUTER_FIELD.COMPRESSION_FLAGS, u32le(1)), // gzip
    makeOuterTlv(OUTER_FIELD.MASTER_SEED, masterSeed),
    makeOuterTlv(OUTER_FIELD.ENCRYPTION_IV, encryptionIV),
    makeOuterTlv(OUTER_FIELD.KDF_PARAMETERS, kdfDict),
    makeOuterTlv(OUTER_FIELD.END_OF_HEADER, Buffer.from([0x0d, 0x0a, 0x0d, 0x0a])),
  ]);

  let compositeKey = null;
  let transformedKey = null;
  let keys = null;
  let innerStream = null;
  let xmlBuf = null;
  let rawPayload = null;
  let compressedPayload = null;
  let parsedKeyFileBytes = null;

  try {
    parsedKeyFileBytes = resolveKeyFileBytes(options);
    compositeKey = computeCompositeKey(hasPassword ? password : '', parsedKeyFileBytes);
    transformedKey = await deriveTransformedKey(compositeKey, kdfParamsObj);
    keys = deriveMasterAndHmacKeys(masterSeed, transformedKey);

    const headerSha = sha256(outerHeaderBytes);
    const headerHmac = hmacSha256(keys.headerHmacKey, outerHeaderBytes);

    innerStream = new InnerRandomStream(INNER_STREAM_ID.CHACHA20, innerStreamKey);
    const binaryCollector = createBinaryCollector();
    let innerHeader;
    try {
      const xmlStr = buildKdbxXml(entries, innerStream, binaryCollector);
      xmlBuf = Buffer.from(xmlStr, 'utf8');

      const innerParts = [
        makeOuterTlv(INNER_FIELD.STREAM_ID, u32le(INNER_STREAM_ID.CHACHA20)),
        makeOuterTlv(INNER_FIELD.STREAM_KEY, innerStreamKey),
      ];
      for (const binBuf of binaryCollector.buffers) {
        const flagged = Buffer.concat([Buffer.from([0x01]), binBuf]);
        innerParts.push(makeOuterTlv(INNER_FIELD.BINARY, flagged));
        secureZero(flagged);
      }
      innerParts.push(makeOuterTlv(INNER_FIELD.END, Buffer.alloc(0)));
      innerHeader = Buffer.concat(innerParts);
    } finally {
      binaryCollector.zeroAll();
    }

    rawPayload = Buffer.concat([innerHeader, xmlBuf]);
    compressedPayload = zlib.gzipSync(rawPayload);
    const encryptedPayload = Buffer.allocUnsafe(compressedPayload.length);
    sodium.crypto_stream_chacha20_ietf_xor(
      encryptedPayload,
      compressedPayload,
      encryptionIV,
      keys.masterKey
    );

    secureZero(xmlBuf);
    secureZero(rawPayload);
    secureZero(compressedPayload);

    // Write HMAC block stream
    const blocks = [];
    let blockIdx = 0n;
    for (let pos = 0; pos < encryptedPayload.length; pos += BLOCK_SIZE) {
      const slice = encryptedPayload.subarray(pos, Math.min(pos + BLOCK_SIZE, encryptedPayload.length));
      const blockKey = deriveBlockHmacKey(blockIdx, keys.hmacKeyBase);
      const blockHmac = hmacSha256(
        blockKey,
        Buffer.concat([u64le(blockIdx), u32le(slice.length), slice])
      );
      secureZero(blockKey);
      blocks.push(blockHmac, u32le(slice.length), slice);
      blockIdx += 1n;
    }

    // Terminating empty block (also HMAC-authenticated per KDBX 4 spec)
    const endBlockKey = deriveBlockHmacKey(blockIdx, keys.hmacKeyBase);
    const endBlockHmac = hmacSha256(
      endBlockKey,
      Buffer.concat([u64le(blockIdx), u32le(0)])
    );
    secureZero(endBlockKey);
    blocks.push(endBlockHmac, u32le(0));

    return Buffer.concat([outerHeaderBytes, headerSha, headerHmac, ...blocks]);
  } finally {
    secureZero(innerStreamKey);
    secureZero(parsedKeyFileBytes);
    secureZero(compositeKey);
    secureZero(transformedKey);
    secureZero(xmlBuf);
    secureZero(rawPayload);
    secureZero(compressedPayload);
    if (keys) {
      secureZero(keys.masterKey);
      secureZero(keys.hmacKeyBase);
      secureZero(keys.headerHmacKey);
    }
    if (innerStream) innerStream.destroy();
  }
}

module.exports = {
  CIPHER_UUID,
  KDF_UUID,
  INNER_STREAM_ID,
  InnerRandomStream,
  parseXmlSafe,
  importKdbxBuffer,
  exportKdbxBuffer,
};
