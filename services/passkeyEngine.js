'use strict';

/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * FUIN PASSKEY ENGINE: services/passkeyEngine.js
 *
 * Offline-first WebAuthn / FIDO2 credential engine:
 * - Deterministic CTAP2 Canonical CBOR encoder (RFC 8949)
 * - Strict rpId / origin & multi-tenant public-suffix phishing validation
 * - ES256 (ECDSA P-256, alg -7), EdDSA (Ed25519, alg -8), and
 *   Post-Quantum ML-DSA-44/65/87 (RFC 9964 / FIPS 204, alg -48/-49/-50) registration & assertion
 * - Zeroized temporary private key buffers via services/secureMemory.js
 * ═══════════════════════════════════════════════════════════════════════════════
 */

const crypto = require('crypto');
const secureMemory = require('./secureMemory');

const FUIN_AAGUID = Buffer.from('f01400004675696e506173736b657901', 'hex'); // 16 bytes
const ALG_ES256 = -7;
const ALG_EDDSA = -8;
const ALG_ML_DSA_44 = -48;
const ALG_ML_DSA_65 = -49;
const ALG_ML_DSA_87 = -50;
const COSE_KTY_AKP = 7;

const ML_DSA_SPECS = Object.freeze({
  [ALG_ML_DSA_44]: Object.freeze({
    alg: ALG_ML_DSA_44,
    name: 'ML-DSA-44',
    nodeKeyType: 'ml-dsa-44',
    pubBytes: 1312,
    sigBytes: 2420,
  }),
  [ALG_ML_DSA_65]: Object.freeze({
    alg: ALG_ML_DSA_65,
    name: 'ML-DSA-65',
    nodeKeyType: 'ml-dsa-65',
    pubBytes: 1952,
    sigBytes: 3309,
  }),
  [ALG_ML_DSA_87]: Object.freeze({
    alg: ALG_ML_DSA_87,
    name: 'ML-DSA-87',
    nodeKeyType: 'ml-dsa-87',
    pubBytes: 2592,
    sigBytes: 4627,
  }),
});

const _mlDsaSupportCache = new Map();

function isMlDsaAlgSupported(alg) {
  const spec = ML_DSA_SPECS[Number(alg)];
  if (!spec) return false;
  if (_mlDsaSupportCache.has(spec.alg)) {
    return _mlDsaSupportCache.get(spec.alg);
  }
  let ok = false;
  try {
    const kp = crypto.generateKeyPairSync(spec.nodeKeyType);
    ok = Boolean(kp && kp.publicKey && kp.privateKey);
  } catch {
    ok = false;
  }
  _mlDsaSupportCache.set(spec.alg, ok);
  return ok;
}

function getPasskeyAlgorithmName(alg) {
  const num = Number(alg);
  if (num === ALG_ES256) return 'ES256';
  if (num === ALG_EDDSA) return 'EdDSA';
  return ML_DSA_SPECS[num] ? ML_DSA_SPECS[num].name : null;
}

function isSupportedAlg(alg) {
  const num = Number(alg);
  if (num === ALG_ES256 || num === ALG_EDDSA) return true;
  return Boolean(ML_DSA_SPECS[num] && isMlDsaAlgSupported(num));
}

const BASE64URL_CHALLENGE_RE = /^[A-Za-z0-9_-]{8,512}$/;

const DISALLOWED_RP_SUFFIXES = new Set([
  'github.io', 'gitlab.io', 'pages.dev', 'workers.dev', 'vercel.app', 'netlify.app',
  'herokuapp.com', 'appspot.com', 'firebaseapp.com', 'web.app', 'amazonaws.com',
  's3.amazonaws.com', 'azurewebsites.net', 'cloudfront.net', 'fly.dev', 'railway.app',
  'onrender.com', 'glitch.me', 'replit.app', 'blogspot.com', 'wordpress.com',
  'tumblr.com', 'wixsite.com', 'squarespace.com', 'myshopify.com',
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.tr', 'org.tr', 'net.tr', 'gov.tr',
  'edu.tr', 'bel.tr', 'pol.tr', 'com.au', 'net.au', 'co.jp', 'ne.jp', 'com.br',
  'com.cn', 'com.mx', 'co.in', 'co.kr', 'co.za',
]);

// ── CTAP2 Canonical CBOR Encoder (RFC 8949) ──────────────────────────────────

function encodeCborTypeAndArg(majorType, val) {
  const mt = majorType << 5;
  if (val < 24) {
    return Buffer.from([mt | val]);
  }
  if (val <= 0xff) {
    return Buffer.from([mt | 24, val]);
  }
  if (val <= 0xffff) {
    const b = Buffer.allocUnsafe(3);
    b[0] = mt | 25;
    b.writeUInt16BE(val, 1);
    return b;
  }
  if (val <= 0xffffffff) {
    const b = Buffer.allocUnsafe(5);
    b[0] = mt | 26;
    b.writeUInt32BE(val, 1);
    return b;
  }
  const b = Buffer.allocUnsafe(9);
  b[0] = mt | 27;
  b.writeBigUInt64BE(BigInt(val), 1);
  return b;
}

function encodeCanonicalCbor(value) {
  if (value === null) return Buffer.from([0xf6]);
  if (value === true) return Buffer.from([0xf5]);
  if (value === false) return Buffer.from([0xf4]);

  if (typeof value === 'number') {
    if (!Number.isInteger(value)) {
      throw new Error('Floating-point CBOR values are not supported');
    }
    if (value >= 0) {
      return encodeCborTypeAndArg(0, value);
    }
    return encodeCborTypeAndArg(1, -1 - value);
  }

  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    const buf = Buffer.isBuffer(value) ? value : Buffer.from(value.buffer, value.byteOffset, value.byteLength);
    return Buffer.concat([encodeCborTypeAndArg(2, buf.length), buf]);
  }

  if (typeof value === 'string') {
    const utf8 = Buffer.from(value, 'utf8');
    return Buffer.concat([encodeCborTypeAndArg(3, utf8.length), utf8]);
  }

  if (Array.isArray(value)) {
    const items = value.map((item) => encodeCanonicalCbor(item));
    return Buffer.concat([encodeCborTypeAndArg(4, value.length), ...items]);
  }

  if (value instanceof Map || (typeof value === 'object' && value !== null)) {
    const rawEntries = value instanceof Map ? Array.from(value.entries()) : Object.entries(value);
    const encodedPairs = [];
    for (const [k, v] of rawEntries) {
      if (v === undefined) continue;
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      const encKey = encodeCanonicalCbor(k);
      const encVal = encodeCanonicalCbor(v);
      encodedPairs.push({ encKey, encVal });
    }
    encodedPairs.sort((a, b) => {
      if (a.encKey.length !== b.encKey.length) {
        return a.encKey.length - b.encKey.length;
      }
      return Buffer.compare(a.encKey, b.encKey);
    });
    const chunks = [encodeCborTypeAndArg(5, encodedPairs.length)];
    for (const pair of encodedPairs) {
      chunks.push(pair.encKey, pair.encVal);
    }
    return Buffer.concat(chunks);
  }

  throw new Error(`Unsupported CBOR type: ${typeof value}`);
}

// ── Helpers ──────────────────────────────────────────────────────────────────

function leftPad32(buf) {
  if (buf.length === 32) return buf;
  if (buf.length > 32) return buf.subarray(buf.length - 32);
  const out = Buffer.alloc(32);
  buf.copy(out, 32 - buf.length);
  return out;
}

function resolveAndValidateRpId(rawRpId, origin) {
  let parsedOrigin;
  try {
    parsedOrigin = new URL(String(origin || ''));
  } catch {
    throw new Error('Invalid WebAuthn origin');
  }
  if (parsedOrigin.protocol !== 'https:') {
    throw new Error('WebAuthn requires an https:// origin');
  }
  const hostname = parsedOrigin.hostname.toLowerCase().replace(/\.+$/, '');
  if (!hostname || hostname.includes(':') || /^\d+\.\d+\.\d+\.\d+$/.test(hostname)) {
    throw new Error('WebAuthn does not allow IP address origins');
  }

  const rpId = (rawRpId ? String(rawRpId) : hostname).toLowerCase().replace(/\.+$/, '');
  if (!rpId || rpId.length > 253 || !rpId.includes('.')) {
    throw new Error('Invalid rpId');
  }
  if (rpId.includes(':') || /^\d+\.\d+\.\d+\.\d+$/.test(rpId)) {
    throw new Error('rpId cannot be an IP address');
  }
  if (DISALLOWED_RP_SUFFIXES.has(rpId)) {
    throw new Error(`Disallowed multi-tenant/public-suffix rpId: ${rpId}`);
  }
  if (hostname !== rpId && !hostname.endsWith('.' + rpId)) {
    throw new Error(`Origin ${hostname} is not authorized for rpId ${rpId}`);
  }
  return { rpId, origin: parsedOrigin.origin, hostname };
}

function selectSupportedAlg(pubKeyCredParams) {
  if (!Array.isArray(pubKeyCredParams) || pubKeyCredParams.length === 0) {
    return ALG_ES256;
  }
  for (const p of pubKeyCredParams) {
    const alg = typeof p === 'number' ? p : Number(p && p.alg);
    if (isSupportedAlg(alg)) {
      return alg;
    }
  }
  throw new Error(
    'No supported WebAuthn algorithm requested (supports ES256 -7, EdDSA -8, ML-DSA-44 -48, ML-DSA-65 -49, ML-DSA-87 -50)'
  );
}

function buildCosePublicKey(publicKey, alg) {
  if (alg === ALG_ES256) {
    const jwk = publicKey.export({ format: 'jwk' });
    const x32 = leftPad32(Buffer.from(jwk.x, 'base64url'));
    const y32 = leftPad32(Buffer.from(jwk.y, 'base64url'));
    const map = new Map([
      [1, 2],  // kty: EC2
      [3, ALG_ES256],
      [-1, 1], // crv: P-256
      [-2, x32],
      [-3, y32],
    ]);
    return encodeCanonicalCbor(map);
  }
  if (alg === ALG_EDDSA) {
    const jwk = publicKey.export({ format: 'jwk' });
    const pub32 = Buffer.from(jwk.x, 'base64url');
    if (pub32.length !== 32) {
      throw new Error('Invalid Ed25519 public key length');
    }
    const map = new Map([
      [1, 1],  // kty: OKP
      [3, ALG_EDDSA],
      [-1, 6], // crv: Ed25519
      [-2, pub32],
    ]);
    return encodeCanonicalCbor(map);
  }
  const mlDsaSpec = ML_DSA_SPECS[alg];
  if (mlDsaSpec) {
    const jwk = publicKey.export({ format: 'jwk' });
    const pubBytes = Buffer.from(jwk.pub || '', 'base64url');
    if (pubBytes.length !== mlDsaSpec.pubBytes) {
      throw new Error(`Invalid ${mlDsaSpec.name} public key length (got ${pubBytes.length}, expected ${mlDsaSpec.pubBytes})`);
    }
    const map = new Map([
      [1, COSE_KTY_AKP], // kty: 7 (RFC 9964 AKP)
      [3, alg],          // alg: -48 | -49 | -50
      [-1, pubBytes],    // pub: raw FIPS 204 public key bstr
    ]);
    return encodeCanonicalCbor(map);
  }
  throw new Error(`Unsupported COSE algorithm: ${alg}`);
}

// ── Registration (navigator.credentials.create) ──────────────────────────────

function createPasskeyCredential(req = {}) {
  const { rpId, origin } = resolveAndValidateRpId(req.rpId, req.origin);
  if (typeof req.challengeB64u !== 'string' || !BASE64URL_CHALLENGE_RE.test(req.challengeB64u)) {
    throw new Error('Invalid or missing WebAuthn challenge');
  }
  const alg = selectSupportedAlg(req.pubKeyCredParams);
  const rpName = String(req.rpName || rpId).slice(0, 128);
  const userName = String(req.userName || '').slice(0, 256);
  const userDisplayName = String(req.userDisplayName || userName).slice(0, 256);
  const userIdB64u = String(req.userIdB64u || crypto.randomBytes(16).toString('base64url')).slice(0, 256);

  const mlDsaSpec = ML_DSA_SPECS[alg];
  const kp = mlDsaSpec
    ? crypto.generateKeyPairSync(mlDsaSpec.nodeKeyType)
    : (alg === ALG_EDDSA
      ? crypto.generateKeyPairSync('ed25519')
      : crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }));

  const privateKeyPem = kp.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const publicKeySpkiB64u = kp.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
  const cosePublicKeyBytes = buildCosePublicKey(kp.publicKey, alg);

  const credentialIdBuf = crypto.randomBytes(32);
  const credentialIdB64u = credentialIdBuf.toString('base64url');

  const rpIdHash = crypto.createHash('sha256').update(rpId, 'utf8').digest();
  const flags = Buffer.from([0x5d]); // UP(0x01) | UV(0x04) | BE(0x08) | BS(0x10) | AT(0x40)
  const signCountBuf = Buffer.alloc(4); // 0
  const credIdLenBuf = Buffer.allocUnsafe(2);
  credIdLenBuf.writeUInt16BE(credentialIdBuf.length, 0);

  const authenticatorData = Buffer.concat([
    rpIdHash,
    flags,
    signCountBuf,
    FUIN_AAGUID,
    credIdLenBuf,
    credentialIdBuf,
    cosePublicKeyBytes,
  ]);

  const attestationObject = encodeCanonicalCbor({
    fmt: 'none',
    attStmt: {},
    authData: authenticatorData,
  });

  const clientDataJSONStr = JSON.stringify({
    type: 'webauthn.create',
    challenge: req.challengeB64u,
    origin,
    crossOrigin: false,
  });

  const now = Date.now();
  return {
    credentialRecord: {
      rpId,
      rpName,
      credentialId: credentialIdB64u,
      userHandle: userIdB64u,
      userName,
      userDisplayName,
      alg,
      signCount: 0,
      publicKeySpkiB64u,
      privateKeyPem,
      createdAt: now,
    },
    webauthnResponse: {
      id: credentialIdB64u,
      rawIdB64u: credentialIdB64u,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response: {
        clientDataJSONB64u: Buffer.from(clientDataJSONStr, 'utf8').toString('base64url'),
        attestationObjectB64u: attestationObject.toString('base64url'),
        authenticatorDataB64u: authenticatorData.toString('base64url'),
        publicKeyB64u: publicKeySpkiB64u,
        publicKeyAlgorithm: alg,
        transports: ['internal', 'hybrid'],
      },
    },
  };
}

// ── Assertion (navigator.credentials.get) ────────────────────────────────────

function signPasskeyAssertion(record, req = {}) {
  if (!record || !record.passkeyPrivateKey || !record.passkeyCredentialId || !record.passkeyRpId) {
    throw new Error('Invalid passkey vault record');
  }
  const { rpId, origin } = resolveAndValidateRpId(req.rpId, req.origin);
  if (record.passkeyRpId !== rpId) {
    throw new Error(`Passkey rpId mismatch (${record.passkeyRpId} !== ${rpId})`);
  }
  if (
    Array.isArray(req.allowCredentials) &&
    req.allowCredentials.length > 0 &&
    !req.allowCredentials.includes(String(record.passkeyCredentialId))
  ) {
    throw new Error('Passkey credential is not in allowCredentials');
  }
  if (typeof req.challengeB64u !== 'string' || !BASE64URL_CHALLENGE_RE.test(req.challengeB64u)) {
    throw new Error('Invalid or missing WebAuthn challenge');
  }

  const alg = Number(record.passkeyAlg || ALG_ES256);
  const nextSignCount = (Number(record.signCount ?? record.passkeySignCount) || 0) + 1;

  const rpIdHash = crypto.createHash('sha256').update(rpId, 'utf8').digest();
  const flags = Buffer.from([0x1d]); // UP(0x01) | UV(0x04) | BE(0x08) | BS(0x10)
  const signCountBuf = Buffer.allocUnsafe(4);
  signCountBuf.writeUInt32BE(nextSignCount >>> 0, 0);

  const authenticatorData = Buffer.concat([rpIdHash, flags, signCountBuf]);
  const clientDataJSONStr = JSON.stringify({
    type: 'webauthn.get',
    challenge: req.challengeB64u,
    origin,
    crossOrigin: false,
  });
  const clientDataBuf = Buffer.from(clientDataJSONStr, 'utf8');
  const clientDataHash = crypto.createHash('sha256').update(clientDataBuf).digest();
  const signedData = Buffer.concat([authenticatorData, clientDataHash]);

  const pemBuf = Buffer.from(String(record.passkeyPrivateKey), 'utf8');
  let signature;
  try {
    const privKeyObj = crypto.createPrivateKey({ key: pemBuf, format: 'pem' });
    const mlDsaSpec = ML_DSA_SPECS[alg];
    if (mlDsaSpec) {
      if (privKeyObj.asymmetricKeyType !== mlDsaSpec.nodeKeyType) {
        throw new Error(`Passkey algorithm/key mismatch (expected ${mlDsaSpec.nodeKeyType}, got ${privKeyObj.asymmetricKeyType})`);
      }
      // Pure ML-DSA with empty context per FIPS 204 / WebAuthn profile
      signature = crypto.sign(null, signedData, privKeyObj);
      if (signature.length !== mlDsaSpec.sigBytes) {
        throw new Error(`Unexpected ${mlDsaSpec.name} signature length: ${signature.length}`);
      }
    } else if (alg === ALG_EDDSA) {
      if (privKeyObj.asymmetricKeyType !== 'ed25519') {
        throw new Error(`Passkey algorithm/key mismatch (expected ed25519, got ${privKeyObj.asymmetricKeyType})`);
      }
      signature = crypto.sign(null, signedData, privKeyObj);
    } else if (alg === ALG_ES256) {
      if (privKeyObj.asymmetricKeyType !== 'ec') {
        throw new Error(`Passkey algorithm/key mismatch (expected ec, got ${privKeyObj.asymmetricKeyType})`);
      }
      // WebAuthn ES256 requires ASN.1 DER encoded (r, s) signature
      signature = crypto.sign('sha256', signedData, { key: privKeyObj, dsaEncoding: 'der' });
    } else {
      throw new Error(`Unsupported stored passkey algorithm: ${alg}`);
    }
  } finally {
    secureMemory.zeroBuffer(pemBuf);
  }

  const credIdB64u = String(record.passkeyCredentialId);
  const userHandleB64u = record.passkeyUserHandle ? String(record.passkeyUserHandle) : null;

  return {
    nextSignCount,
    webauthnResponse: {
      id: credIdB64u,
      rawIdB64u: credIdB64u,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response: {
        clientDataJSONB64u: clientDataBuf.toString('base64url'),
        authenticatorDataB64u: authenticatorData.toString('base64url'),
        signatureB64u: signature.toString('base64url'),
        userHandleB64u,
      },
    },
  };
}

// ── Single-Use Bound Approval Token Store (Post-Approval Decryption) ─────────
function constantTimeStrEqual(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function createPasskeyApprovalStore({ ttlMs = 15000, maxPending = 16 } = {}) {
  const pending = new Map();

  function pruneExpired(now) {
    for (const [k, v] of pending.entries()) {
      if (!v || now > v.expiresAt) {
        pending.delete(k);
      }
    }
  }

  return {
    issue({ rpId, origin, candidateId, credentialId }) {
      const now = Date.now();
      pruneExpired(now);
      while (pending.size >= maxPending) {
        const oldestKey = pending.keys().next().value;
        if (oldestKey === undefined) break;
        pending.delete(oldestKey);
      }
      const token = crypto.randomBytes(32).toString('hex');
      pending.set(token, {
        rpId: String(rpId || '').toLowerCase(),
        origin: String(origin || ''),
        candidateId: String(candidateId || ''),
        credentialId: String(credentialId || ''),
        expiresAt: now + ttlMs,
      });
      return token;
    },

    consume(token, { rpId, origin, credentialId } = {}) {
      if (typeof token !== 'string' || !/^[0-9a-f]{64}$/.test(token)) {
        return false;
      }
      const entry = pending.get(token);
      if (!entry) return false;
      // Single-use: burn token immediately even if binding verification fails
      pending.delete(token);
      if (Date.now() > entry.expiresAt) {
        return false;
      }
      const okRp = constantTimeStrEqual(entry.rpId, String(rpId || '').toLowerCase());
      const okOrigin = constantTimeStrEqual(entry.origin, String(origin || ''));
      const okCred = constantTimeStrEqual(entry.credentialId, String(credentialId || ''));
      return okRp && okOrigin && okCred;
    },

    clear() {
      pending.clear();
    },

    size() {
      return pending.size;
    },
  };
}

module.exports = {
  ALG_ES256,
  ALG_EDDSA,
  ALG_ML_DSA_44,
  ALG_ML_DSA_65,
  ALG_ML_DSA_87,
  COSE_KTY_AKP,
  ML_DSA_SPECS,
  FUIN_AAGUID,
  isMlDsaAlgSupported,
  getPasskeyAlgorithmName,
  selectSupportedAlg,
  encodeCanonicalCbor,
  resolveAndValidateRpId,
  createPasskeyCredential,
  signPasskeyAssertion,
  createPasskeyApprovalStore,
};
