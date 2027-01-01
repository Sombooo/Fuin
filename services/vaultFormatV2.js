'use strict';

/**
 * FUIN - Vault Format v2 (KEK/DEK Envelope + Canonical AAD + Argon2id Calibration)
 *
 * Envelope structure (JSON UTF-8):
 * {
 *   "format": "fuin-vault-v2",
 *   "version": 2,
 *   "kdf": { "alg": "argon2id", "m": 131072, "t": 4, "p": 1, "salt": "<b64 32B>" },
 *   "keyfile": false,
 *   "wrap": { "iv": "<b64 12B>", "tag": "<b64 16B>", "ct": "<b64 32B>" },
 *   "payload": { "iv": "<b64 12B>", "tag": "<b64 16B>", "ct": "<b64>" }
 * }
 *
 * Canonical AAD (byte-for-byte parity across Node, Dart, fuin-decrypt.js, fuin-decrypt.py):
 *   FUIN-VAULT-V2|argon2id|m=<m>|t=<t>|p=<p>|kf=<0|1>|salt=<saltB64>
 */

const crypto = require('crypto');
const secureMemory = require('./secureMemory');

const FORMAT_ID = 'fuin-vault-v2';
const FORMAT_VERSION = 2;

const MIN_MEMORY_KIB = 65536;    // 64 MiB floor (prevents downgrade)
const MAX_MEMORY_KIB = 1048576;  // 1 GiB cap (prevents DoS / OOM)
const MIN_TIME_COST = 3;
const MAX_TIME_COST = 20;
const MIN_PARALLELISM = 1;
const MAX_PARALLELISM = 8;

const MIN_TARGET_MS = 500;
const MAX_TARGET_MS = 10000;

const MAX_ENVELOPE_CHARS = 50 * 1024 * 1024;
const SALT_LEN = 32;
const DEK_LEN = 32;
const IV_LEN = 12;
const TAG_LEN = 16;

const DEFAULT_KDF = Object.freeze({
  alg: 'argon2id',
  m: 131072,
  t: 4,
  p: 1,
});

function validateKdfParams(kdf, { requireSalt = false } = {}) {
  if (!kdf || typeof kdf !== 'object' || Array.isArray(kdf)) {
    throw new Error('Invalid KDF parameters object');
  }
  if (kdf.alg !== 'argon2id') {
    throw new Error(`Unsupported KDF algorithm: ${String(kdf.alg)}`);
  }
  const m = kdf.m;
  const t = kdf.t;
  const p = kdf.p;
  if (!Number.isInteger(m) || m < MIN_MEMORY_KIB || m > MAX_MEMORY_KIB) {
    throw new Error(`Invalid Argon2id memoryCost (m=${String(m)}); allowed [${MIN_MEMORY_KIB}, ${MAX_MEMORY_KIB}]`);
  }
  if (!Number.isInteger(t) || t < MIN_TIME_COST || t > MAX_TIME_COST) {
    throw new Error(`Invalid Argon2id timeCost (t=${String(t)}); allowed [${MIN_TIME_COST}, ${MAX_TIME_COST}]`);
  }
  if (!Number.isInteger(p) || p < MIN_PARALLELISM || p > MAX_PARALLELISM) {
    throw new Error(`Invalid Argon2id parallelism (p=${String(p)}); allowed [${MIN_PARALLELISM}, ${MAX_PARALLELISM}]`);
  }
  let saltBuf = null;
  let saltB64 = null;
  if (requireSalt || kdf.salt !== undefined) {
    if (typeof kdf.salt !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(kdf.salt)) {
      throw new Error('Invalid KDF salt encoding');
    }
    saltBuf = Buffer.from(kdf.salt, 'base64');
    if (saltBuf.length !== SALT_LEN) {
      throw new Error(`Invalid KDF salt length (${saltBuf.length}); expected ${SALT_LEN}`);
    }
    saltB64 = saltBuf.toString('base64');
    if (saltB64 !== kdf.salt) {
      throw new Error('Non-canonical KDF salt base64');
    }
  }
  return { alg: 'argon2id', m, t, p, ...(saltB64 ? { salt: saltB64, saltBuf } : {}) };
}

function decodeStrictBase64(b64, expectedLen, label) {
  if (typeof b64 !== 'string' || b64.length === 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
    throw new Error(`Invalid base64 for ${label}`);
  }
  const buf = Buffer.from(b64, 'base64');
  if (expectedLen !== null && buf.length !== expectedLen) {
    throw new Error(`Invalid byte length for ${label}: ${buf.length} (expected ${expectedLen})`);
  }
  if (buf.toString('base64') !== b64) {
    throw new Error(`Non-canonical base64 for ${label}`);
  }
  return buf;
}

function isVaultV2Envelope(raw) {
  if (!raw || typeof raw !== 'string') return false;
  const trimmed = raw.trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return false;
  if (trimmed.length > MAX_ENVELOPE_CHARS) return false;
  try {
    const parsed = JSON.parse(trimmed);
    return Boolean(parsed && typeof parsed === 'object' && parsed.format === FORMAT_ID && parsed.version === FORMAT_VERSION);
  } catch {
    return false;
  }
}

function parseVaultV2Envelope(raw) {
  if (typeof raw !== 'string') throw new Error('Invalid Vault v2 input');
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_ENVELOPE_CHARS) {
    throw new Error('Invalid Vault v2 envelope size');
  }
  if (!trimmed.startsWith('{')) {
    throw new Error('Not a Vault v2 JSON envelope');
  }
  const parsed = JSON.parse(trimmed, (k, v) => {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
      throw new Error('Forbidden prototype pollution key in Vault v2 envelope');
    }
    return v;
  });
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Invalid Vault v2 envelope root');
  }
  if (parsed.format !== FORMAT_ID || parsed.version !== FORMAT_VERSION) {
    throw new Error('Unsupported Vault v2 format or version');
  }
  if (typeof parsed.keyfile !== 'boolean') {
    throw new Error('Invalid Vault v2 keyfile flag');
  }
  const kdf = validateKdfParams(parsed.kdf, { requireSalt: true });
  if (!parsed.wrap || typeof parsed.wrap !== 'object' || !parsed.payload || typeof parsed.payload !== 'object') {
    throw new Error('Missing wrap or payload block in Vault v2 envelope');
  }

  const wrapIv = decodeStrictBase64(parsed.wrap.iv, IV_LEN, 'wrap.iv');
  const wrapTag = decodeStrictBase64(parsed.wrap.tag, TAG_LEN, 'wrap.tag');
  const wrapCt = decodeStrictBase64(parsed.wrap.ct, DEK_LEN, 'wrap.ct');

  const payloadIv = decodeStrictBase64(parsed.payload.iv, IV_LEN, 'payload.iv');
  const payloadTag = decodeStrictBase64(parsed.payload.tag, TAG_LEN, 'payload.tag');
  const payloadCt = decodeStrictBase64(parsed.payload.ct, null, 'payload.ct');
  if (payloadCt.length === 0) {
    throw new Error('Empty payload ciphertext in Vault v2 envelope');
  }

  return {
    format: FORMAT_ID,
    version: FORMAT_VERSION,
    kdf: { alg: kdf.alg, m: kdf.m, t: kdf.t, p: kdf.p, salt: kdf.salt },
    saltBuf: kdf.saltBuf,
    keyfile: parsed.keyfile,
    wrap: { iv: wrapIv, tag: wrapTag, ct: wrapCt, raw: { iv: parsed.wrap.iv, tag: parsed.wrap.tag, ct: parsed.wrap.ct } },
    payload: { iv: payloadIv, tag: payloadTag, ct: payloadCt, raw: { iv: parsed.payload.iv, tag: parsed.payload.tag, ct: parsed.payload.ct } },
  };
}

function buildV2Aad(header) {
  if (!header || typeof header !== 'object') {
    throw new Error('Invalid Vault v2 header for AAD');
  }
  const kdf = validateKdfParams(header.kdf, { requireSalt: true });
  const kfBit = header.keyfile ? 1 : 0;
  return Buffer.from(
    `FUIN-VAULT-V2|argon2id|m=${kdf.m}|t=${kdf.t}|p=${kdf.p}|kf=${kfBit}|salt=${kdf.salt}`,
    'utf8'
  );
}

async function deriveKekV2(argon2, secretStr, kdf) {
  if (!argon2) {
    throw new Error('CRITICAL: Argon2 native module is unavailable; refusing insecure KDF downgrade.');
  }
  if (typeof secretStr !== 'string' || secretStr.length > 1024) {
    throw new Error('Invalid password length');
  }
  const valid = validateKdfParams(kdf, { requireSalt: true });
  const pwBuf = Buffer.from(secretStr, 'utf8');
  secureMemory.lockBuffer(pwBuf);
  try {
    const raw = await argon2.hash(pwBuf, {
      type: argon2.argon2id,
      salt: valid.saltBuf,
      memoryCost: valid.m,
      timeCost: valid.t,
      parallelism: valid.p,
      hashLength: DEK_LEN,
      raw: true,
    });
    const kek = Buffer.from(raw);
    secureMemory.lockBuffer(kek);
    secureMemory.zeroBuffer(raw);
    return kek;
  } finally {
    secureMemory.unlockBuffer(pwBuf);
    secureMemory.zeroBuffer(pwBuf);
  }
}

function wrapDekV2(dekBuf, kekBuf, header) {
  if (!Buffer.isBuffer(dekBuf) || dekBuf.length !== DEK_LEN) {
    throw new Error('Invalid DEK buffer length');
  }
  if (!Buffer.isBuffer(kekBuf) || kekBuf.length !== DEK_LEN) {
    throw new Error('Invalid KEK buffer length');
  }
  const aad = buildV2Aad(header);
  const iv = crypto.randomBytes(IV_LEN);
  const cipher = crypto.createCipheriv('aes-256-gcm', kekBuf, iv);
  cipher.setAAD(aad);
  const c1 = cipher.update(dekBuf);
  const c2 = cipher.final();
  const tag = cipher.getAuthTag();
  const ct = Buffer.concat([c1, c2]);
  return {
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ct: ct.toString('base64'),
  };
}

function unwrapDekV2(wrapObj, kekBuf, header) {
  if (!wrapObj || typeof wrapObj !== 'object') {
    throw new Error('Invalid wrap block');
  }
  if (!Buffer.isBuffer(kekBuf) || kekBuf.length !== DEK_LEN) {
    throw new Error('Invalid KEK buffer length');
  }
  const iv = Buffer.isBuffer(wrapObj.iv) ? wrapObj.iv : decodeStrictBase64(wrapObj.iv, IV_LEN, 'wrap.iv');
  const tag = Buffer.isBuffer(wrapObj.tag) ? wrapObj.tag : decodeStrictBase64(wrapObj.tag, TAG_LEN, 'wrap.tag');
  const ct = Buffer.isBuffer(wrapObj.ct) ? wrapObj.ct : decodeStrictBase64(wrapObj.ct, DEK_LEN, 'wrap.ct');
  const aad = buildV2Aad(header);

  const decipher = crypto.createDecipheriv('aes-256-gcm', kekBuf, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  let d1 = null;
  let d2 = null;
  let dek = null;
  try {
    d1 = decipher.update(ct);
    d2 = decipher.final();
    secureMemory.lockBuffer(d1);
    secureMemory.lockBuffer(d2);
    dek = Buffer.concat([d1, d2]);
    if (dek.length !== DEK_LEN) {
      throw new Error('Unwrapped DEK has invalid length');
    }
    secureMemory.lockBuffer(dek);
    return dek;
  } catch (err) {
    if (dek) {
      secureMemory.unlockBuffer(dek);
      secureMemory.zeroBuffer(dek);
    }
    throw err;
  } finally {
    if (d1) { secureMemory.unlockBuffer(d1); secureMemory.zeroBuffer(d1); }
    if (d2) { secureMemory.unlockBuffer(d2); secureMemory.zeroBuffer(d2); }
  }
}

function encryptVaultV2WithDek(plaintextObj, dekBuf, header, wrapBlock) {
  if (!Buffer.isBuffer(dekBuf) || dekBuf.length !== DEK_LEN) {
    throw new Error('Invalid DEK buffer');
  }
  const validKdf = validateKdfParams(header.kdf, { requireSalt: true });
  const normalizedHeader = {
    kdf: { alg: validKdf.alg, m: validKdf.m, t: validKdf.t, p: validKdf.p, salt: validKdf.salt },
    keyfile: Boolean(header.keyfile),
  };
  const aad = buildV2Aad(normalizedHeader);
  const iv = crypto.randomBytes(IV_LEN);
  let jsonBuf = null;
  try {
    jsonBuf = Buffer.from(JSON.stringify(plaintextObj), 'utf8');
    secureMemory.lockBuffer(jsonBuf);
    const cipher = crypto.createCipheriv('aes-256-gcm', dekBuf, iv);
    cipher.setAAD(aad);
    const c1 = cipher.update(jsonBuf);
    const c2 = cipher.final();
    const tag = cipher.getAuthTag();
    const ct = Buffer.concat([c1, c2]);

    const envelope = {
      format: FORMAT_ID,
      version: FORMAT_VERSION,
      kdf: normalizedHeader.kdf,
      keyfile: normalizedHeader.keyfile,
      wrap: {
        iv: wrapBlock.iv,
        tag: wrapBlock.tag,
        ct: wrapBlock.ct,
      },
      payload: {
        iv: iv.toString('base64'),
        tag: tag.toString('base64'),
        ct: ct.toString('base64'),
      },
    };
    return JSON.stringify(envelope);
  } finally {
    if (jsonBuf) {
      secureMemory.unlockBuffer(jsonBuf);
      secureMemory.zeroBuffer(jsonBuf);
    }
  }
}

function decryptVaultV2Payload(envelope, dekBuf) {
  if (!envelope || typeof envelope !== 'object' || !envelope.payload) {
    throw new Error('Invalid Vault v2 envelope');
  }
  if (!Buffer.isBuffer(dekBuf) || dekBuf.length !== DEK_LEN) {
    throw new Error('Invalid DEK buffer');
  }
  const header = { kdf: envelope.kdf, keyfile: Boolean(envelope.keyfile) };
  const aad = buildV2Aad(header);
  const iv = Buffer.isBuffer(envelope.payload.iv) ? envelope.payload.iv : decodeStrictBase64(envelope.payload.iv, IV_LEN, 'payload.iv');
  const tag = Buffer.isBuffer(envelope.payload.tag) ? envelope.payload.tag : decodeStrictBase64(envelope.payload.tag, TAG_LEN, 'payload.tag');
  const ct = Buffer.isBuffer(envelope.payload.ct) ? envelope.payload.ct : decodeStrictBase64(envelope.payload.ct, null, 'payload.ct');

  const decipher = crypto.createDecipheriv('aes-256-gcm', dekBuf, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);

  let d1 = null;
  let d2 = null;
  let plainBuf = null;
  try {
    d1 = decipher.update(ct);
    d2 = decipher.final();
    secureMemory.lockBuffer(d1);
    secureMemory.lockBuffer(d2);
    plainBuf = Buffer.concat([d1, d2]);
    secureMemory.lockBuffer(plainBuf);
    const jsonStr = plainBuf.toString('utf8');
    return JSON.parse(jsonStr);
  } finally {
    if (d1) { secureMemory.unlockBuffer(d1); secureMemory.zeroBuffer(d1); }
    if (d2) { secureMemory.unlockBuffer(d2); secureMemory.zeroBuffer(d2); }
    if (plainBuf) { secureMemory.unlockBuffer(plainBuf); secureMemory.zeroBuffer(plainBuf); }
  }
}

async function createVaultV2Envelope(argon2, plaintextObj, secretStr, kdfParams = DEFAULT_KDF, { keyfile = false } = {}) {
  const validBase = validateKdfParams(kdfParams, { requireSalt: false });
  const saltBuf = crypto.randomBytes(SALT_LEN);
  const header = {
    kdf: {
      alg: 'argon2id',
      m: validBase.m,
      t: validBase.t,
      p: validBase.p,
      salt: saltBuf.toString('base64'),
    },
    keyfile: Boolean(keyfile),
  };
  const dek = crypto.randomBytes(DEK_LEN);
  secureMemory.lockBuffer(dek);
  let kek = null;
  try {
    kek = await deriveKekV2(argon2, secretStr, header.kdf);
    const wrapBlock = wrapDekV2(dek, kek, header);
    const envelopeStr = encryptVaultV2WithDek(plaintextObj, dek, header, wrapBlock);
    return {
      envelopeStr,
      header,
      wrap: wrapBlock,
      dek: Buffer.from(dek), // caller owns & must zero/store in GuardedKeyStore
    };
  } finally {
    secureMemory.unlockBuffer(dek);
    secureMemory.zeroBuffer(dek);
    if (kek) {
      secureMemory.unlockBuffer(kek);
      secureMemory.zeroBuffer(kek);
    }
  }
}

async function decryptVaultV2Envelope(argon2, rawStr, secretStr) {
  const env = parseVaultV2Envelope(rawStr);
  let kek = null;
  let dek = null;
  try {
    kek = await deriveKekV2(argon2, secretStr, env.kdf);
    dek = unwrapDekV2(env.wrap, kek, { kdf: env.kdf, keyfile: env.keyfile });
    const plaintext = decryptVaultV2Payload(env, dek);
    return {
      plaintext,
      header: { kdf: env.kdf, keyfile: env.keyfile },
      wrap: env.wrap.raw,
      dek, // caller owns & must zero/store in GuardedKeyStore
    };
  } catch (err) {
    if (dek) {
      secureMemory.unlockBuffer(dek);
      secureMemory.zeroBuffer(dek);
    }
    throw err;
  } finally {
    if (kek) {
      secureMemory.unlockBuffer(kek);
      secureMemory.zeroBuffer(kek);
    }
  }
}

async function calibrateArgon2idTarget(argon2, targetMs = 1000) {
  if (!argon2) {
    throw new Error('CRITICAL: Argon2 native module is unavailable; cannot calibrate.');
  }
  const num = Number(targetMs);
  if (!Number.isFinite(num)) {
    throw new Error('Invalid target duration');
  }
  const clampedTarget = Math.min(Math.max(Math.round(num), MIN_TARGET_MS), MAX_TARGET_MS);
  const probePw = Buffer.from('fuin-kdf-calibration-probe', 'utf8');
  const probeSalt = crypto.randomBytes(SALT_LEN);

  async function bench(m, t, p) {
    const start = process.hrtime.bigint();
    const out = await argon2.hash(probePw, {
      type: argon2.argon2id,
      salt: probeSalt,
      memoryCost: m,
      timeCost: t,
      parallelism: p,
      hashLength: DEK_LEN,
      raw: true,
    });
    const end = process.hrtime.bigint();
    secureMemory.zeroBuffer(out);
    return Number(end - start) / 1e6;
  }

  // Probe baseline at safe floor (64 MiB, t=3, p=1)
  const p = 1;
  const baseM = MIN_MEMORY_KIB;
  const baseT = MIN_TIME_COST;
  const baseMs = Math.max(1, await bench(baseM, baseT, p));

  // Scale memory first (up to 512 MiB for high memory-hardness, 1 GiB for extreme targets), then timeCost
  const memTiers = [65536, 131072, 262144, 524288, 1048576];
  const msPerMiBT = baseMs / ((baseM / 1024) * baseT);

  let bestM = baseM;
  let bestT = baseT;
  let bestDiff = Infinity;

  for (const m of memTiers) {
    const estimatedT = Math.round(clampedTarget / (msPerMiBT * (m / 1024)));
    if (estimatedT < MIN_TIME_COST) continue;
    const t = Math.min(MAX_TIME_COST, Math.max(MIN_TIME_COST, estimatedT));
    const estMs = msPerMiBT * (m / 1024) * t;
    const diff = Math.abs(estMs - clampedTarget);
    // Prefer higher memory when within 15% of target
    if (diff < bestDiff * 0.9 || (m > bestM && estMs <= clampedTarget * 1.15 && estMs >= clampedTarget * 0.75)) {
      bestM = m;
      bestT = t;
      bestDiff = diff;
    }
  }

  // Verify with one real measurement and adjust t by one step if significantly off
  let measuredMs = await bench(bestM, bestT, p);
  if (measuredMs > clampedTarget * 1.35 && bestT > MIN_TIME_COST) {
    const adjT = Math.max(MIN_TIME_COST, Math.round(bestT * (clampedTarget / measuredMs)));
    if (adjT !== bestT) {
      bestT = adjT;
      measuredMs = await bench(bestM, bestT, p);
    }
  } else if (measuredMs < clampedTarget * 0.65 && bestT < MAX_TIME_COST) {
    const adjT = Math.min(MAX_TIME_COST, Math.round(bestT * (clampedTarget / Math.max(1, measuredMs))));
    if (adjT !== bestT) {
      bestT = adjT;
      measuredMs = await bench(bestM, bestT, p);
    }
  }

  return {
    alg: 'argon2id',
    m: bestM,
    t: bestT,
    p,
    targetMs: clampedTarget,
    measuredMs: Math.round(measuredMs),
  };
}

module.exports = {
  FORMAT_ID,
  FORMAT_VERSION,
  MIN_MEMORY_KIB,
  MAX_MEMORY_KIB,
  MIN_TIME_COST,
  MAX_TIME_COST,
  MIN_PARALLELISM,
  MAX_PARALLELISM,
  MIN_TARGET_MS,
  MAX_TARGET_MS,
  DEFAULT_KDF,
  SALT_LEN,
  DEK_LEN,
  IV_LEN,
  TAG_LEN,
  validateKdfParams,
  isVaultV2Envelope,
  parseVaultV2Envelope,
  buildV2Aad,
  deriveKekV2,
  wrapDekV2,
  unwrapDekV2,
  encryptVaultV2WithDek,
  decryptVaultV2Payload,
  createVaultV2Envelope,
  decryptVaultV2Envelope,
  calibrateArgon2idTarget,
};
