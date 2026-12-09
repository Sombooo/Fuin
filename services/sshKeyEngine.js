'use strict';

/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * FUIN SSH KEY ENGINE: services/sshKeyEngine.js
 *
 * Zero-dependency OpenSSH key generation, PKCS#8 / SEC1 / openssh-key-v1 parsing,
 * public key blob / fingerprint derivation, and RFC 8332 / RFC 5656 / RFC 8709
 * SSH signature framing for Ed25519 and ECDSA P-256.
 * ═══════════════════════════════════════════════════════════════════════════════
 */

const crypto = require('crypto');
const secureMemory = require('./secureMemory');

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const OPENSSH_MAGIC = Buffer.from('openssh-key-v1\0', 'ascii');
const MAX_PEM_BYTES = 128 * 1024;

function encodeSshString(bufOrStr) {
  const buf = Buffer.isBuffer(bufOrStr) ? bufOrStr : Buffer.from(String(bufOrStr || ''), 'utf8');
  const len = Buffer.allocUnsafe(4);
  len.writeUInt32BE(buf.length, 0);
  return Buffer.concat([len, buf]);
}

function encodeSshMpint(buf) {
  let i = 0;
  while (i < buf.length && buf[i] === 0) i++;
  if (i === buf.length) {
    return Buffer.alloc(4); // length 0
  }
  const trimmed = buf.subarray(i);
  if (trimmed[0] & 0x80) {
    return encodeSshString(Buffer.concat([Buffer.from([0x00]), trimmed]));
  }
  return encodeSshString(trimmed);
}

function readSshString(buf, offset) {
  if (!Buffer.isBuffer(buf) || offset + 4 > buf.length) {
    throw new Error('Truncated SSH wire string length');
  }
  const len = buf.readUInt32BE(offset);
  const start = offset + 4;
  if (len > MAX_PEM_BYTES || start + len > buf.length) {
    throw new Error('Invalid SSH wire string length');
  }
  return {
    data: buf.subarray(start, start + len),
    nextOffset: start + len,
  };
}

function computeFingerprint(publicKeyBlob) {
  const hash = crypto.createHash('sha256').update(publicKeyBlob).digest('base64').replace(/=+$/, '');
  return `SHA256:${hash}`;
}

function leftPad32(buf) {
  if (buf.length === 32) return buf;
  if (buf.length > 32) return buf.subarray(buf.length - 32);
  const out = Buffer.alloc(32);
  buf.copy(out, 32 - buf.length);
  return out;
}

function sanitizeComment(comment) {
  return String(comment || 'fuin')
    .replace(/[\r\n\u0000-\u001f\u007f]/g, ' ')
    .trim()
    .slice(0, 96) || 'fuin';
}

function derivePublicKeyFromPrivate(privateKeyObject, comment = 'fuin') {
  const publicKey = crypto.createPublicKey(privateKeyObject);
  const keyTypeRaw = publicKey.asymmetricKeyType;
  const cleanComment = sanitizeComment(comment);

  if (keyTypeRaw === 'ed25519') {
    const jwk = publicKey.export({ format: 'jwk' });
    const pub32 = Buffer.from(jwk.x, 'base64url');
    if (pub32.length !== 32) {
      throw new Error('Invalid Ed25519 public key length');
    }
    const keyType = 'ssh-ed25519';
    const publicKeyBlob = Buffer.concat([encodeSshString(keyType), encodeSshString(pub32)]);
    const authorizedKey = `${keyType} ${publicKeyBlob.toString('base64')} ${cleanComment}`;
    const fingerprint = computeFingerprint(publicKeyBlob);
    return { keyType, publicKeyBlob, authorizedKey, fingerprint };
  }

  if (keyTypeRaw === 'ec') {
    const details = publicKey.asymmetricKeyDetails || {};
    if (details.namedCurve !== 'prime256v1' && details.namedCurve !== 'P-256') {
      throw new Error(`Unsupported EC curve: ${details.namedCurve || 'unknown'} (only P-256 is supported)`);
    }
    const jwk = publicKey.export({ format: 'jwk' });
    const x32 = leftPad32(Buffer.from(jwk.x, 'base64url'));
    const y32 = leftPad32(Buffer.from(jwk.y, 'base64url'));
    const qPoint = Buffer.concat([Buffer.from([0x04]), x32, y32]);
    const keyType = 'ecdsa-sha2-nistp256';
    const publicKeyBlob = Buffer.concat([
      encodeSshString(keyType),
      encodeSshString('nistp256'),
      encodeSshString(qPoint),
    ]);
    const authorizedKey = `${keyType} ${publicKeyBlob.toString('base64')} ${cleanComment}`;
    const fingerprint = computeFingerprint(publicKeyBlob);
    return { keyType, publicKeyBlob, authorizedKey, fingerprint };
  }

  throw new Error(`Unsupported SSH key algorithm: ${keyTypeRaw}`);
}

/**
 * Generate a fresh Ed25519 or ECDSA P-256 SSH key pair.
 * @param {'ed25519'|'ecdsa-p256'} [algorithm='ed25519']
 * @param {string} [comment='fuin']
 */
function generateSshKeyPair(algorithm = 'ed25519', comment = 'fuin') {
  const alg = String(algorithm || 'ed25519').toLowerCase();
  let kp;
  if (alg === 'ed25519' || alg === 'ssh-ed25519') {
    kp = crypto.generateKeyPairSync('ed25519');
  } else if (alg === 'ecdsa-p256' || alg === 'ecdsa' || alg === 'nistp256') {
    kp = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  } else {
    throw new Error(`Unsupported SSH key generation algorithm: ${algorithm}`);
  }

  const privateKeyPem = kp.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const derived = derivePublicKeyFromPrivate(kp.privateKey, comment);
  return {
    algorithm: derived.keyType === 'ssh-ed25519' ? 'ed25519' : 'ecdsa-p256',
    keyType: derived.keyType,
    privateKeyPem,
    publicKeyBlob: derived.publicKeyBlob,
    authorizedKey: derived.authorizedKey,
    fingerprint: derived.fingerprint,
  };
}

function parseOpenSshPrivateKeyPem(pemText) {
  const match = String(pemText).match(/-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]+?)-----END OPENSSH PRIVATE KEY-----/);
  if (!match) {
    throw new Error('Malformed OpenSSH private key block');
  }
  const b64 = match[1].replace(/\s+/g, '');
  const raw = Buffer.from(b64, 'base64');
  let privSection = null;
  let derBuf = null;
  let seedBuf = null;
  let d32 = null;

  try {
    if (raw.length < OPENSSH_MAGIC.length || !raw.subarray(0, OPENSSH_MAGIC.length).equals(OPENSSH_MAGIC)) {
      throw new Error('Invalid OpenSSH private key magic header');
    }
    let off = OPENSSH_MAGIC.length;
    const cipherRes = readSshString(raw, off);
    off = cipherRes.nextOffset;
    const kdfRes = readSshString(raw, off);
    off = kdfRes.nextOffset;
    const kdfOptsRes = readSshString(raw, off);
    off = kdfOptsRes.nextOffset;

    const cipherName = cipherRes.data.toString('utf8');
    const kdfName = kdfRes.data.toString('utf8');
    if (cipherName !== 'none' || kdfName !== 'none') {
      throw new Error('Encrypted OpenSSH private keys are not supported directly; remove passphrase first or generate a new key in Fuin');
    }

    if (off + 4 > raw.length) throw new Error('Truncated OpenSSH key count');
    const numKeys = raw.readUInt32BE(off);
    off += 4;
    if (numKeys < 1 || numKeys > 16) {
      throw new Error('Unsupported OpenSSH key count');
    }

    // Skip public key blob
    const pubBlobRes = readSshString(raw, off);
    off = pubBlobRes.nextOffset;

    const privBlobRes = readSshString(raw, off);
    privSection = Buffer.from(privBlobRes.data);
    if (privSection.length < 8) {
      throw new Error('Truncated OpenSSH private section');
    }

    const check1 = privSection.readUInt32BE(0);
    const check2 = privSection.readUInt32BE(4);
    if (check1 !== check2) {
      throw new Error('OpenSSH private key checkint mismatch');
    }

    let pOff = 8;
    const keyTypeRes = readSshString(privSection, pOff);
    pOff = keyTypeRes.nextOffset;
    const keyType = keyTypeRes.data.toString('utf8');

    if (keyType === 'ssh-ed25519') {
      const pubRes = readSshString(privSection, pOff);
      pOff = pubRes.nextOffset;
      const privRes = readSshString(privSection, pOff);
      pOff = privRes.nextOffset;
      const commentRes = readSshString(privSection, pOff);

      if (privRes.data.length < 32) {
        throw new Error('Invalid Ed25519 private key length in OpenSSH container');
      }
      seedBuf = Buffer.from(privRes.data.subarray(0, 32));
      derBuf = Buffer.concat([ED25519_PKCS8_PREFIX, seedBuf]);
      const keyObj = crypto.createPrivateKey({ key: derBuf, format: 'der', type: 'pkcs8' });
      const embeddedComment = commentRes.data.toString('utf8').trim();
      return { keyObj, embeddedComment };
    }

    if (keyType === 'ecdsa-sha2-nistp256') {
      const curveRes = readSshString(privSection, pOff);
      pOff = curveRes.nextOffset;
      if (curveRes.data.toString('utf8') !== 'nistp256') {
        throw new Error('Only P-256 (nistp256) ECDSA SSH keys are supported');
      }
      const qRes = readSshString(privSection, pOff);
      pOff = qRes.nextOffset;
      const dRes = readSshString(privSection, pOff);
      pOff = dRes.nextOffset;
      const commentRes = readSshString(privSection, pOff);

      if (qRes.data.length !== 65 || qRes.data[0] !== 0x04) {
        throw new Error('Invalid ECDSA P-256 public point in OpenSSH key');
      }
      const x32 = qRes.data.subarray(1, 33);
      const y32 = qRes.data.subarray(33, 65);
      let dSlice = dRes.data;
      while (dSlice.length > 0 && dSlice[0] === 0x00) {
        dSlice = dSlice.subarray(1);
      }
      d32 = leftPad32(dSlice);
      const keyObj = crypto.createPrivateKey({
        key: {
          kty: 'EC',
          crv: 'P-256',
          x: x32.toString('base64url'),
          y: y32.toString('base64url'),
          d: d32.toString('base64url'),
        },
        format: 'jwk',
      });
      const embeddedComment = commentRes.data.toString('utf8').trim();
      return { keyObj, embeddedComment };
    }

    throw new Error(`Unsupported OpenSSH key type: ${keyType}`);
  } finally {
    secureMemory.zeroBuffer(raw);
    secureMemory.zeroBuffer(privSection);
    secureMemory.zeroBuffer(derBuf);
    secureMemory.zeroBuffer(seedBuf);
    secureMemory.zeroBuffer(d32);
  }
}

/**
 * Parse PKCS#8, SEC1 EC, or unencrypted OpenSSH private key PEM and normalize to PKCS#8 PEM.
 * @param {string|Buffer} rawPem
 * @param {string} [comment='fuin']
 */
function parsePrivateKey(rawPem, comment = 'fuin') {
  const pemText = Buffer.isBuffer(rawPem) ? rawPem.toString('utf8') : String(rawPem || '');
  if (!pemText.trim() || pemText.length > MAX_PEM_BYTES) {
    throw new Error('Invalid SSH private key input');
  }

  let keyObj;
  let effectiveComment = comment;

  if (pemText.includes('-----BEGIN OPENSSH PRIVATE KEY-----')) {
    const parsed = parseOpenSshPrivateKeyPem(pemText);
    keyObj = parsed.keyObj;
    if ((!comment || comment === 'fuin') && parsed.embeddedComment) {
      effectiveComment = parsed.embeddedComment;
    }
  } else {
    keyObj = crypto.createPrivateKey({ key: pemText, format: 'pem' });
  }

  const privateKeyPem = keyObj.export({ type: 'pkcs8', format: 'pem' });
  const derived = derivePublicKeyFromPrivate(keyObj, effectiveComment);
  return {
    algorithm: derived.keyType === 'ssh-ed25519' ? 'ed25519' : 'ecdsa-p256',
    keyType: derived.keyType,
    privateKeyPem,
    publicKeyBlob: derived.publicKeyBlob,
    authorizedKey: derived.authorizedKey,
    fingerprint: derived.fingerprint,
  };
}

/**
 * Sign an SSH agent challenge buffer using an unlocked PKCS#8 PEM buffer.
 * Returns the OpenSSH signature blob (`string algo || string sig`).
 * @param {Buffer} privateKeyPemBuf
 * @param {string} keyType
 * @param {Buffer} dataBuf
 */
function signWithPrivateKeyBuffer(privateKeyPemBuf, keyType, dataBuf) {
  if (!Buffer.isBuffer(privateKeyPemBuf) || privateKeyPemBuf.length === 0) {
    throw new Error('Missing private key buffer');
  }
  if (!Buffer.isBuffer(dataBuf)) {
    throw new Error('Signing payload must be a Buffer');
  }

  const keyObj = crypto.createPrivateKey({ key: privateKeyPemBuf, format: 'pem' });

  if (keyType === 'ssh-ed25519') {
    const rawSig = crypto.sign(null, dataBuf, keyObj);
    return Buffer.concat([encodeSshString('ssh-ed25519'), encodeSshString(rawSig)]);
  }

  if (keyType === 'ecdsa-sha2-nistp256') {
    const rawSig = crypto.sign('sha256', dataBuf, { key: keyObj, dsaEncoding: 'ieee-p1363' });
    if (rawSig.length !== 64) {
      throw new Error('Unexpected ECDSA P-256 signature length');
    }
    const r = rawSig.subarray(0, 32);
    const s = rawSig.subarray(32, 64);
    const inner = Buffer.concat([encodeSshMpint(r), encodeSshMpint(s)]);
    return Buffer.concat([encodeSshString('ecdsa-sha2-nistp256'), encodeSshString(inner)]);
  }

  throw new Error(`Unsupported SSH signing key type: ${keyType}`);
}

module.exports = {
  encodeSshString,
  encodeSshMpint,
  readSshString,
  computeFingerprint,
  derivePublicKeyFromPrivate,
  generateSshKeyPair,
  parsePrivateKey,
  signWithPrivateKeyBuffer,
};
