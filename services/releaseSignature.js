'use strict';

/**
 * FUIN - Hybrid Post-Quantum Release Checksum Signing & Verification
 * Verifies SHA256SUMS.txt against a detached hybrid Ed25519 + ML-DSA-65 (NIST FIPS 204)
 * signature (SHA256SUMS.txt.sig) using Node's built-in crypto so updates fail closed
 * if unsigned, downgraded, or tampered once release public keys are pinned below.
 */

const crypto = require('crypto');

let argon2 = null;
try {
  argon2 = require('argon2');
} catch {
  argon2 = null;
}

const HYBRID_SIGNATURE_FORMAT_VERSION = 'fuin-hybrid-pqc-v1';
const LEGACY_SIGNATURE_FORMAT_VERSION = 'fuin-ed25519-v1';
const SIGNATURE_FORMAT_VERSION = HYBRID_SIGNATURE_FORMAT_VERSION;
const HYBRID_DOMAIN_PREFIX = Buffer.from('FUIN-RELEASE-CHECKSUMS-HYBRID-V1\n', 'utf8');
const ED25519_SIG_BYTES = 64;
const MLDSA65_SIG_BYTES = 3309;
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

// Public Ed25519 & ML-DSA-65 keys (SPKI PEM). Safe to embed in source code and public docs:
// public keys can ONLY verify signatures, never create them. Keep the matching
// private keys strictly offline outside git (e.g. ~/.fuin-release-keys/).
// Run `npm run release:keygen` offline and paste the printed public keys below.
const RELEASE_PUBLIC_KEY_PEM = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA/PwycBuTgEYvbdNddYyoEE1eJwMat6qxzLY2ZjoGZjU=
-----END PUBLIC KEY-----`;
const RELEASE_MLDSA65_PUBLIC_KEY_PEM = `-----BEGIN PUBLIC KEY-----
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
RQwWu1Lx
-----END PUBLIC KEY-----`;

let _nativeMlDsa65Supported = null;

function hasPublicKeyPem(pem) {
  return typeof pem === 'string' && pem.includes('BEGIN PUBLIC KEY');
}

function hasPrivateKeyPem(pem) {
  return typeof pem === 'string' && pem.includes('BEGIN PRIVATE KEY');
}

function getPinnedReleasePublicKeys() {
  return {
    ed25519PublicKeyPem: RELEASE_PUBLIC_KEY_PEM,
    mldsa65PublicKeyPem: RELEASE_MLDSA65_PUBLIC_KEY_PEM
  };
}

function supportsNativeMlDsa65() {
  if (_nativeMlDsa65Supported !== null) {
    return _nativeMlDsa65Supported;
  }
  try {
    const kp = crypto.generateKeyPairSync('ml-dsa-65');
    _nativeMlDsa65Supported = Boolean(kp && kp.publicKey && kp.privateKey);
  } catch {
    _nativeMlDsa65Supported = false;
  }
  return _nativeMlDsa65Supported;
}

function isReleaseSignatureEnforced(publicKeyOrBundle = getPinnedReleasePublicKeys()) {
  if (typeof publicKeyOrBundle === 'string') {
    return hasPublicKeyPem(publicKeyOrBundle);
  }
  if (!publicKeyOrBundle || typeof publicKeyOrBundle !== 'object') {
    return false;
  }
  const ed = publicKeyOrBundle.ed25519PublicKeyPem || publicKeyOrBundle.publicKeyPem || '';
  const pq = publicKeyOrBundle.mldsa65PublicKeyPem || '';
  return hasPublicKeyPem(ed) || hasPublicKeyPem(pq);
}

function decodeStrictBase64(b64, expectedBytes) {
  if (typeof b64 !== 'string' || !b64 || !BASE64_RE.test(b64)) {
    return null;
  }
  const buf = Buffer.from(b64, 'base64');
  if (buf.length !== expectedBytes) {
    return null;
  }
  return buf;
}

function parseSignatureEnvelope(sigText) {
  if (typeof sigText !== 'string' || !sigText.trim()) return null;
  const lines = sigText
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(l => l && !l.startsWith('#'));
  if (lines.length === 0) return null;

  if (lines[0] === HYBRID_SIGNATURE_FORMAT_VERSION) {
    if (lines.length !== 3) return null;
    let ed25519Signature = null;
    let mldsa65Signature = null;

    for (let i = 1; i < lines.length; i++) {
      const line = lines[i];
      if (line.startsWith('ed25519:')) {
        if (ed25519Signature) return null;
        ed25519Signature = decodeStrictBase64(line.slice('ed25519:'.length), ED25519_SIG_BYTES);
        if (!ed25519Signature) return null;
      } else if (line.startsWith('ml-dsa-65:')) {
        if (mldsa65Signature) return null;
        mldsa65Signature = decodeStrictBase64(line.slice('ml-dsa-65:'.length), MLDSA65_SIG_BYTES);
        if (!mldsa65Signature) return null;
      } else {
        return null;
      }
    }

    if (!ed25519Signature || !mldsa65Signature) return null;
    return {
      version: HYBRID_SIGNATURE_FORMAT_VERSION,
      mode: 'hybrid',
      ed25519Signature,
      mldsa65Signature
    };
  }

  let b64 = null;
  if (lines.length === 2 && lines[0] === LEGACY_SIGNATURE_FORMAT_VERSION) {
    b64 = lines[1];
  } else if (lines.length === 1 && lines[0] !== LEGACY_SIGNATURE_FORMAT_VERSION) {
    b64 = lines[0];
  } else {
    return null;
  }

  const sigBuf = decodeStrictBase64(b64, ED25519_SIG_BYTES);
  if (!sigBuf) return null;
  return {
    version: LEGACY_SIGNATURE_FORMAT_VERSION,
    mode: 'ed25519',
    signature: sigBuf
  };
}

function toChecksumsBuffer(checksumsBuf) {
  return Buffer.isBuffer(checksumsBuf)
    ? checksumsBuf
    : Buffer.from(String(checksumsBuf || ''), 'utf8');
}

function signChecksumsBuffer(checksumsBuf, privateKeyOrBundle) {
  const buf = toChecksumsBuffer(checksumsBuf);
  if (buf.length === 0) {
    throw new Error('Cannot sign empty checksums payload');
  }

  if (privateKeyOrBundle && typeof privateKeyOrBundle === 'object') {
    const edPriv = privateKeyOrBundle.ed25519PrivateKeyPem;
    const pqPriv = privateKeyOrBundle.mldsa65PrivateKeyPem;
    if (!hasPrivateKeyPem(edPriv) || !hasPrivateKeyPem(pqPriv)) {
      throw new Error('Invalid hybrid Ed25519 + ML-DSA-65 private key bundle');
    }
    const domainPayload = Buffer.concat([HYBRID_DOMAIN_PREFIX, buf]);
    const edSig = crypto.sign(null, domainPayload, edPriv);
    const pqSig = crypto.sign(null, domainPayload, pqPriv);
    if (edSig.length !== ED25519_SIG_BYTES || pqSig.length !== MLDSA65_SIG_BYTES) {
      throw new Error('Unexpected hybrid signature length');
    }
    return (
      `${HYBRID_SIGNATURE_FORMAT_VERSION}\n` +
      `ed25519:${edSig.toString('base64')}\n` +
      `ml-dsa-65:${pqSig.toString('base64')}\n`
    );
  }

  if (!hasPrivateKeyPem(privateKeyOrBundle)) {
    throw new Error('Invalid Ed25519 private key PEM');
  }
  const sig = crypto.sign(null, buf, privateKeyOrBundle);
  return `${LEGACY_SIGNATURE_FORMAT_VERSION}\n${sig.toString('base64')}\n`;
}

function verifyChecksumsSignature(checksumsBuf, sigText, publicKeyOrBundle = getPinnedReleasePublicKeys()) {
  if (typeof publicKeyOrBundle === 'string') {
    if (!hasPublicKeyPem(publicKeyOrBundle)) {
      return { valid: false, reason: 'public-key-unconfigured' };
    }
    const parsed = parseSignatureEnvelope(sigText);
    if (!parsed) {
      return { valid: false, reason: 'malformed-signature' };
    }
    if (parsed.mode !== 'ed25519') {
      return { valid: false, reason: 'signature-mode-mismatch' };
    }
    const buf = toChecksumsBuffer(checksumsBuf);
    if (buf.length === 0) {
      return { valid: false, reason: 'empty-payload' };
    }
    try {
      const ok = crypto.verify(null, buf, publicKeyOrBundle, parsed.signature);
      return ok ? { valid: true } : { valid: false, reason: 'signature-mismatch' };
    } catch {
      return { valid: false, reason: 'verify-error' };
    }
  }

  if (!publicKeyOrBundle || typeof publicKeyOrBundle !== 'object') {
    return { valid: false, reason: 'public-key-unconfigured' };
  }

  const edPub = publicKeyOrBundle.ed25519PublicKeyPem || publicKeyOrBundle.publicKeyPem || '';
  const pqPub = publicKeyOrBundle.mldsa65PublicKeyPem || '';
  const hasEd = hasPublicKeyPem(edPub);
  const hasPq = hasPublicKeyPem(pqPub);

  if (!hasEd && !hasPq) {
    return { valid: false, reason: 'public-key-unconfigured' };
  }
  if (!hasEd || !hasPq) {
    return { valid: false, reason: 'hybrid-public-key-incomplete' };
  }

  const parsed = parseSignatureEnvelope(sigText);
  if (!parsed) {
    return { valid: false, reason: 'malformed-signature' };
  }
  if (parsed.mode !== 'hybrid') {
    return { valid: false, reason: 'downgrade-rejected' };
  }

  const buf = toChecksumsBuffer(checksumsBuf);
  if (buf.length === 0) {
    return { valid: false, reason: 'empty-payload' };
  }

  const domainPayload = Buffer.concat([HYBRID_DOMAIN_PREFIX, buf]);
  try {
    const edOk = crypto.verify(null, domainPayload, edPub, parsed.ed25519Signature);
    if (!edOk) {
      return { valid: false, reason: 'ed25519-signature-mismatch' };
    }
    const pqOk = crypto.verify(null, domainPayload, pqPub, parsed.mldsa65Signature);
    if (!pqOk) {
      return { valid: false, reason: 'mldsa65-signature-mismatch' };
    }
    return { valid: true, mode: 'hybrid-ed25519-mldsa65' };
  } catch {
    return { valid: false, reason: 'verify-error' };
  }
}

function generateEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
  return { publicKeyPem: publicKey, privateKeyPem: privateKey };
}

function generateHybridReleaseKeypair() {
  const ed = generateEd25519Keypair();
  const pq = crypto.generateKeyPairSync('ml-dsa-65', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
  return {
    ed25519PublicKeyPem: ed.publicKeyPem,
    ed25519PrivateKeyPem: ed.privateKeyPem,
    mldsa65PublicKeyPem: pq.publicKey,
    mldsa65PrivateKeyPem: pq.privateKey
  };
}

async function encryptSecretPayloadForDisk(plaintextUtf8, passphrase, formatTag) {
  if (!argon2) {
    throw new Error('argon2 native module is required to protect release signing key');
  }
  if (typeof passphrase !== 'string' || passphrase.length < 12) {
    throw new Error('Passphrase must be at least 12 characters');
  }

  const salt = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const pwBuf = Buffer.from(passphrase, 'utf8');
  const plainBuf = Buffer.from(plaintextUtf8, 'utf8');
  let key = null;
  let ct1 = null;
  let ct2 = null;

  try {
    const raw = await argon2.hash(pwBuf, {
      type: argon2.argon2id,
      salt,
      memoryCost: 131072,
      timeCost: 4,
      parallelism: 1,
      hashLength: 32,
      raw: true
    });
    key = Buffer.from(raw);
    raw.fill(0);

    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    ct1 = cipher.update(plainBuf);
    ct2 = cipher.final();
    const tag = cipher.getAuthTag();

    return JSON.stringify({
      format: formatTag,
      kdf: 'argon2id-128m-4t-1p',
      cipher: 'aes-256-gcm',
      salt: salt.toString('base64'),
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      ciphertext: Buffer.concat([ct1, ct2]).toString('base64')
    }, null, 2) + '\n';
  } finally {
    pwBuf.fill(0);
    plainBuf.fill(0);
    if (key) key.fill(0);
    if (ct1) ct1.fill(0);
    if (ct2) ct2.fill(0);
  }
}

async function decryptSecretPayloadFromDisk(payloadJson, passphrase, expectedFormat) {
  if (!argon2) {
    throw new Error('argon2 native module is required to decrypt release signing key');
  }
  if (typeof passphrase !== 'string' || !passphrase) {
    throw new Error('Passphrase is required');
  }
  const doc = typeof payloadJson === 'string' ? JSON.parse(payloadJson) : payloadJson;
  if (
    !doc ||
    doc.format !== expectedFormat ||
    doc.kdf !== 'argon2id-128m-4t-1p' ||
    doc.cipher !== 'aes-256-gcm'
  ) {
    throw new Error('Unsupported encrypted release key format');
  }

  const salt = Buffer.from(doc.salt, 'base64');
  const iv = Buffer.from(doc.iv, 'base64');
  const tag = Buffer.from(doc.tag, 'base64');
  const ciphertext = Buffer.from(doc.ciphertext, 'base64');
  if (salt.length !== 32 || iv.length !== 12 || tag.length !== 16 || ciphertext.length === 0) {
    throw new Error('Malformed encrypted release key fields');
  }

  const pwBuf = Buffer.from(passphrase, 'utf8');
  let key = null;
  let d1 = null;
  let d2 = null;

  try {
    const raw = await argon2.hash(pwBuf, {
      type: argon2.argon2id,
      salt,
      memoryCost: 131072,
      timeCost: 4,
      parallelism: 1,
      hashLength: 32,
      raw: true
    });
    key = Buffer.from(raw);
    raw.fill(0);

    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    d1 = decipher.update(ciphertext);
    d2 = decipher.final();
    return Buffer.concat([d1, d2]).toString('utf8');
  } finally {
    pwBuf.fill(0);
    if (key) key.fill(0);
    if (d1) d1.fill(0);
    if (d2) d2.fill(0);
  }
}

async function encryptPrivateKeyForDisk(privateKeyPem, passphrase) {
  if (!hasPrivateKeyPem(privateKeyPem)) {
    throw new Error('Invalid private key PEM');
  }
  return encryptSecretPayloadForDisk(privateKeyPem, passphrase, 'fuin-release-key-v1');
}

async function decryptPrivateKeyFromDisk(payloadJson, passphrase) {
  return decryptSecretPayloadFromDisk(payloadJson, passphrase, 'fuin-release-key-v1');
}

async function encryptReleaseKeyBundleForDisk(bundle, passphrase) {
  if (
    !bundle ||
    typeof bundle !== 'object' ||
    !hasPrivateKeyPem(bundle.ed25519PrivateKeyPem) ||
    !hasPrivateKeyPem(bundle.mldsa65PrivateKeyPem)
  ) {
    throw new Error('Invalid hybrid private key bundle');
  }
  const serialized = JSON.stringify({
    format: 'fuin-hybrid-private-keys-v1',
    ed25519PrivateKeyPem: bundle.ed25519PrivateKeyPem,
    mldsa65PrivateKeyPem: bundle.mldsa65PrivateKeyPem
  });
  return encryptSecretPayloadForDisk(serialized, passphrase, 'fuin-release-key-v2');
}

async function decryptReleaseKeyBundleFromDisk(payloadJson, passphrase) {
  const plaintext = await decryptSecretPayloadFromDisk(payloadJson, passphrase, 'fuin-release-key-v2');
  const parsed = JSON.parse(plaintext);
  if (
    !parsed ||
    parsed.format !== 'fuin-hybrid-private-keys-v1' ||
    !hasPrivateKeyPem(parsed.ed25519PrivateKeyPem) ||
    !hasPrivateKeyPem(parsed.mldsa65PrivateKeyPem)
  ) {
    throw new Error('Malformed decrypted hybrid release key bundle');
  }
  return {
    ed25519PrivateKeyPem: parsed.ed25519PrivateKeyPem,
    mldsa65PrivateKeyPem: parsed.mldsa65PrivateKeyPem
  };
}

module.exports = {
  HYBRID_SIGNATURE_FORMAT_VERSION,
  LEGACY_SIGNATURE_FORMAT_VERSION,
  SIGNATURE_FORMAT_VERSION,
  HYBRID_DOMAIN_PREFIX,
  ED25519_SIG_BYTES,
  MLDSA65_SIG_BYTES,
  RELEASE_PUBLIC_KEY_PEM,
  RELEASE_MLDSA65_PUBLIC_KEY_PEM,
  getPinnedReleasePublicKeys,
  supportsNativeMlDsa65,
  isReleaseSignatureEnforced,
  parseSignatureEnvelope,
  signChecksumsBuffer,
  verifyChecksumsSignature,
  generateEd25519Keypair,
  generateHybridReleaseKeypair,
  encryptPrivateKeyForDisk,
  decryptPrivateKeyFromDisk,
  encryptReleaseKeyBundleForDisk,
  decryptReleaseKeyBundleFromDisk
};
