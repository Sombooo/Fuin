'use strict';

/**
 * FUIN — KeePass KeyFile v2.0 (.keyx) Parser, Generator & Vault Key Mixer
 *
 * Zero external dependencies; uses Node.js built-in `crypto` only.
 * Supported input formats (strictly bounded at 64 KB, XXE-proof):
 *   1. KeePass XML v2.0 (.keyx) — 32-byte hex <Data Hash="AABBCCDD"> with mandatory SHA-256 prefix check
 *   2. KeePass XML v1.0 (.key)  — base64 32-byte <Data>
 *   3. Raw 32-byte binary keyfile
 *   4. 64-character ASCII hex keyfile (with optional whitespace)
 *   5. Arbitrary binary/text keyfile (KeePass legacy SHA-256 fallback)
 */

const crypto = require('crypto');

const MAX_KEYFILE_BYTES = 65536; // 64 KB
const KEYFILE_SECRET_PREFIX = 'fuin-kf1:';
const KEYFILE_HMAC_DOMAIN = 'fuin-keyfile-v1:';

function zeroBuffer(buf) {
  if (Buffer.isBuffer(buf) || buf instanceof Uint8Array) {
    buf.fill(0);
  }
}

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest();
}

function computeHashHint(keyBytes) {
  const digest = sha256(keyBytes);
  try {
    return digest.subarray(0, 4).toString('hex').toUpperCase();
  } finally {
    zeroBuffer(digest);
  }
}

function formatHexGroups(hexUpper) {
  const clean = hexUpper.trim();
  const lines = [];
  for (let i = 0; i < clean.length; i += 16) {
    const chunk = clean.slice(i, i + 16);
    const spaced = chunk.replace(/(.{8})(?=.)/g, '$1 ');
    lines.push(`      ${spaced}`);
  }
  return lines.join('\n');
}

/**
 * Generates a fresh standard KeePass XML v2.0 (.keyx) keyfile.
 * @returns {{ xml: string, keyBytes: Buffer, hashHint: string }}
 */
function generateKeyxXml() {
  const keyBytes = crypto.randomBytes(32);
  const hashHint = computeHashHint(keyBytes);
  const hexUpper = keyBytes.toString('hex').toUpperCase();
  const xml = [
    '<?xml version="1.0" encoding="utf-8"?>',
    '<KeyFile>',
    '  <Meta>',
    '    <Version>2.0</Version>',
    '  </Meta>',
    '  <Key>',
    `    <Data Hash="${hashHint}">`,
    formatHexGroups(hexUpper),
    '    </Data>',
    '  </Key>',
    '</KeyFile>',
    '',
  ].join('\n');

  return { xml, keyBytes, hashHint };
}

function stripUtf8Bom(text) {
  return text.charCodeAt(0) === 0xFEFF ? text.slice(1) : text;
}

function extractXmlTagText(xml, tagName) {
  const re = new RegExp(`<${tagName}(?:\\s[^>]*)?>([\\s\\S]*?)</${tagName}>`, 'i');
  const m = xml.match(re);
  return m ? m[1] : null;
}

function parseXmlKeyfile(xmlText) {
  if (/<!\s*(DOCTYPE|ENTITY)\b/i.test(xmlText)) {
    throw new Error('Unsafe XML declaration rejected in keyfile (XXE protection)');
  }

  const versionRaw = extractXmlTagText(xmlText, 'Version');
  const version = versionRaw ? versionRaw.trim() : '';

  const dataMatch = xmlText.match(/<Data(\s[^>]*)?>([\s\S]*?)<\/Data>/i);
  if (!dataMatch) {
    throw new Error('Malformed XML keyfile: missing <Data> element');
  }
  const attrs = dataMatch[1] || '';
  const body = dataMatch[2].replace(/\s+/g, '');

  if (version.startsWith('2')) {
    const hashAttr = attrs.match(/\bHash\s*=\s*["']([0-9a-fA-F]{8})["']/i);
    if (!hashAttr) {
      throw new Error('Malformed .keyx (v2.0): missing 8-char Hash attribute on <Data>');
    }
    if (!/^[0-9a-fA-F]{64}$/.test(body)) {
      throw new Error('Malformed .keyx (v2.0): <Data> must contain 64 hex characters (32 bytes)');
    }
    const keyBytes = Buffer.from(body, 'hex');
    const actualHint = computeHashHint(keyBytes);
    const expectedHint = hashAttr[1].toUpperCase();
    const a = Buffer.from(actualHint, 'ascii');
    const b = Buffer.from(expectedHint, 'ascii');
    if (!crypto.timingSafeEqual(a, b)) {
      zeroBuffer(keyBytes);
      throw new Error('Corrupted .keyx file: SHA-256 Hash prefix mismatch');
    }
    return { keyBytes, hashHint: actualHint, format: 'xml-v2' };
  }

  if (version.startsWith('1') || (!version && body.length > 0)) {
    if (body.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(body)) {
      throw new Error('Malformed XML keyfile (v1.0): invalid base64 <Data>');
    }
    const keyBytes = Buffer.from(body, 'base64');
    if (keyBytes.length !== 32) {
      zeroBuffer(keyBytes);
      throw new Error('Malformed XML keyfile (v1.0): decoded key must be 32 bytes');
    }
    return { keyBytes, hashHint: computeHashHint(keyBytes), format: 'xml-v1' };
  }

  throw new Error(`Unsupported XML keyfile version: ${version || 'unknown'}`);
}

/**
 * Parses a keyfile buffer into a verified 32-byte key buffer.
 * @param {Buffer|Uint8Array} inputBuf
 * @returns {{ keyBytes: Buffer, hashHint: string, format: 'xml-v2'|'xml-v1'|'raw-32'|'hex-64'|'hashed' }}
 */
function parseKeyfileBuffer(inputBuf) {
  if (!Buffer.isBuffer(inputBuf) && !(inputBuf instanceof Uint8Array)) {
    throw new Error('Keyfile input must be a Buffer or Uint8Array');
  }
  const buf = Buffer.isBuffer(inputBuf) ? inputBuf : Buffer.from(inputBuf);
  if (buf.length === 0) {
    throw new Error('Keyfile is empty');
  }
  if (buf.length > MAX_KEYFILE_BYTES) {
    throw new Error(`Keyfile exceeds maximum size limit (${MAX_KEYFILE_BYTES} bytes)`);
  }

  // Raw 32-byte binary keyfile (exact KeePass convention)
  if (buf.length === 32) {
    const keyBytes = Buffer.from(buf);
    return { keyBytes, hashHint: computeHashHint(keyBytes), format: 'raw-32' };
  }

  // Check XML / ASCII hex representation
  const text = stripUtf8Bom(buf.toString('utf8'));
  const trimmed = text.trim();

  if (trimmed.startsWith('<') && /<KeyFile\b/i.test(trimmed)) {
    return parseXmlKeyfile(trimmed);
  }
  if (trimmed.startsWith('<') && /<!\s*(DOCTYPE|ENTITY)\b/i.test(trimmed)) {
    throw new Error('Unsafe XML declaration rejected in keyfile (XXE protection)');
  }

  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    const keyBytes = Buffer.from(trimmed, 'hex');
    return { keyBytes, hashHint: computeHashHint(keyBytes), format: 'hex-64' };
  }

  // Arbitrary legacy binary/text keyfile fallback (SHA-256)
  const keyBytes = sha256(buf);
  return { keyBytes, hashHint: computeHashHint(keyBytes), format: 'hashed' };
}

/**
 * Combines a Fuin master password with a verified 32-byte keyfile into a deterministic
 * domain-separated secret fed into Argon2id (zero change to vault binary layout).
 *
 * Format: "fuin-kf1:" + lowercase_hex(HMAC-SHA256(keyBytes32, "fuin-keyfile-v1:" || utf8(password)))
 *
 * @param {string} passwordStr
 * @param {Buffer|Uint8Array} keyBytes32
 * @returns {string}
 */
function combineMasterAndKeyfile(passwordStr, keyBytes32) {
  if (typeof passwordStr !== 'string' || passwordStr.length === 0 || passwordStr.length > 1024) {
    throw new Error('Invalid password for keyfile combination');
  }
  if ((!Buffer.isBuffer(keyBytes32) && !(keyBytes32 instanceof Uint8Array)) || keyBytes32.length !== 32) {
    throw new Error('Keyfile bytes must be exactly 32 bytes');
  }

  const domainBuf = Buffer.from(KEYFILE_HMAC_DOMAIN, 'utf8');
  const pwBuf = Buffer.from(passwordStr, 'utf8');
  const msg = Buffer.concat([domainBuf, pwBuf]);
  let mac = null;
  try {
    mac = crypto.createHmac('sha256', keyBytes32).update(msg).digest();
    return KEYFILE_SECRET_PREFIX + mac.toString('hex');
  } finally {
    zeroBuffer(pwBuf);
    zeroBuffer(msg);
    if (mac) zeroBuffer(mac);
  }
}

module.exports = {
  MAX_KEYFILE_BYTES,
  KEYFILE_SECRET_PREFIX,
  KEYFILE_HMAC_DOMAIN,
  generateKeyxXml,
  parseKeyfileBuffer,
  combineMasterAndKeyfile,
  computeHashHint,
  zeroBuffer,
};
