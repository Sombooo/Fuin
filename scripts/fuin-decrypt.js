#!/usr/bin/env node
'use strict';

/**
 * Standalone Open-Source Fuin Vault & Backup Decryptor
 *
 * Zero dependencies on Fuin application source code.
 * Uses only Node.js built-ins (crypto, fs, path, readline) and the standard `argon2` package.
 *
 * Usage:
 *   node scripts/fuin-decrypt.js <file.fuin|fuin.enc> [--kdf argon2id-128m-4t-1p|argon2id-64m-3t-1p] [--out vault.json] [--password-stdin]
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const readline = require('readline');
const argon2 = require('argon2');

const MAX_INPUT_BYTES = 50 * 1024 * 1024;
const MAX_KEYFILE_BYTES = 65536;
const KEYFILE_SECRET_PREFIX = 'fuin-kf1:';
const KEYFILE_HMAC_DOMAIN = 'fuin-keyfile-v1:';

/**
 * Parse a KeePass XML v2.0 (.keyx), v1.0 (.key), raw 32B, 64-hex, or legacy hashed keyfile.
 * Standalone duplicate to preserve zero dependency on Fuin source files.
 * @param {Buffer} buf
 * @returns {Buffer} 32-byte key
 */
function parseKeyfileBufferStandalone(buf) {
  if (!Buffer.isBuffer(buf) || buf.length === 0) throw new Error('Keyfile is empty');
  if (buf.length > MAX_KEYFILE_BYTES) throw new Error(`Keyfile exceeds ${MAX_KEYFILE_BYTES} byte limit`);
  if (buf.length === 32) return Buffer.from(buf);

  const text = buf.toString('utf8').replace(/^\uFEFF/, '').trim();
  if (text.startsWith('<') && /<!\s*(DOCTYPE|ENTITY)\b/i.test(text)) {
    throw new Error('Unsafe XML declaration rejected in keyfile (XXE protection)');
  }
  if (text.startsWith('<') && /<KeyFile\b/i.test(text)) {
    const vMatch = text.match(/<Version(?:\s[^>]*)?>([\s\S]*?)<\/Version>/i);
    const version = vMatch ? vMatch[1].trim() : '';
    const dMatch = text.match(/<Data(\s[^>]*)?>([\s\S]*?)<\/Data>/i);
    if (!dMatch) throw new Error('Malformed XML keyfile: missing <Data>');
    const attrs = dMatch[1] || '';
    const body = dMatch[2].replace(/\s+/g, '');
    if (version.startsWith('2')) {
      const hMatch = attrs.match(/\bHash\s*=\s*["']([0-9a-fA-F]{8})["']/i);
      if (!hMatch || !/^[0-9a-fA-F]{64}$/.test(body)) {
        throw new Error('Malformed .keyx (v2.0) keyfile');
      }
      const keyBytes = Buffer.from(body, 'hex');
      const actual = crypto.createHash('sha256').update(keyBytes).digest().subarray(0, 4).toString('hex').toUpperCase();
      const expected = hMatch[1].toUpperCase();
      if (!crypto.timingSafeEqual(Buffer.from(actual, 'ascii'), Buffer.from(expected, 'ascii'))) {
        keyBytes.fill(0);
        throw new Error('Corrupted .keyx file: SHA-256 Hash mismatch');
      }
      return keyBytes;
    }
    if (version.startsWith('1') || (!version && body.length > 0)) {
      if (body.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(body)) throw new Error('Invalid base64 <Data> in keyfile');
      const keyBytes = Buffer.from(body, 'base64');
      if (keyBytes.length !== 32) {
        keyBytes.fill(0);
        throw new Error('XML v1.0 keyfile must decode to 32 bytes');
      }
      return keyBytes;
    }
    throw new Error(`Unsupported XML keyfile version: ${version || 'unknown'}`);
  }
  if (/^[0-9a-fA-F]{64}$/.test(text)) return Buffer.from(text, 'hex');
  return crypto.createHash('sha256').update(buf).digest();
}

function combineMasterAndKeyfileStandalone(password, keyBytes32) {
  const pwBuf = Buffer.from(password, 'utf8');
  const msg = Buffer.concat([Buffer.from(KEYFILE_HMAC_DOMAIN, 'utf8'), pwBuf]);
  let mac = null;
  try {
    mac = crypto.createHmac('sha256', keyBytes32).update(msg).digest();
    return KEYFILE_SECRET_PREFIX + mac.toString('hex');
  } finally {
    pwBuf.fill(0);
    msg.fill(0);
    if (mac) mac.fill(0);
  }
}

const KDF_PROFILES = Object.freeze({
  'argon2id-128m-4t-1p': Object.freeze({ memoryCost: 131072, timeCost: 4, parallelism: 1 }),
  'argon2id-64m-3t-1p': Object.freeze({ memoryCost: 65536, timeCost: 3, parallelism: 1 }),
});

const V2_FORMAT_ID = 'fuin-vault-v2';
const V2_MIN_M = 65536;
const V2_MAX_M = 1048576;
const V2_MIN_T = 3;
const V2_MAX_T = 20;
const V2_MIN_P = 1;
const V2_MAX_P = 8;

function isVaultV2Object(obj) {
  return Boolean(obj && typeof obj === 'object' && obj.format === V2_FORMAT_ID && obj.version === 2);
}

function buildV2AadStandalone(kdf, keyfile) {
  return Buffer.from(
    `FUIN-VAULT-V2|argon2id|m=${kdf.m}|t=${kdf.t}|p=${kdf.p}|kf=${keyfile ? 1 : 0}|salt=${kdf.salt}`,
    'utf8'
  );
}

function decodeStrictB64Standalone(b64, expectedLen, label) {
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

async function decryptVaultV2Standalone(env, effectivePassword, hasKeyfile) {
  if (!env.kdf || typeof env.kdf !== 'object' || env.kdf.alg !== 'argon2id') {
    throw new Error('Unsupported Vault v2 KDF algorithm');
  }
  if (typeof env.keyfile !== 'boolean') {
    throw new Error('Invalid Vault v2 keyfile flag');
  }
  if (!env.wrap || typeof env.wrap !== 'object' || Array.isArray(env.wrap) || !env.payload || typeof env.payload !== 'object' || Array.isArray(env.payload)) {
    throw new Error('Missing wrap or payload block in Vault v2 envelope');
  }
  const { m, t, p, salt } = env.kdf;
  if (!Number.isInteger(m) || m < V2_MIN_M || m > V2_MAX_M) {
    throw new Error(`Invalid Vault v2 Argon2id memoryCost: ${m}`);
  }
  if (!Number.isInteger(t) || t < V2_MIN_T || t > V2_MAX_T) {
    throw new Error(`Invalid Vault v2 Argon2id timeCost: ${t}`);
  }
  if (!Number.isInteger(p) || p < V2_MIN_P || p > V2_MAX_P) {
    throw new Error(`Invalid Vault v2 Argon2id parallelism: ${p}`);
  }
  const saltBuf = decodeStrictB64Standalone(salt, 32, 'kdf.salt');
  if (env.keyfile && !hasKeyfile) {
    throw new Error('This Vault v2 file requires --keyfile (.keyx)');
  }
  const aad = buildV2AadStandalone({ m, t, p, salt: saltBuf.toString('base64') }, env.keyfile);
  const wrapIv = decodeStrictB64Standalone(env.wrap.iv, 12, 'wrap.iv');
  const wrapTag = decodeStrictB64Standalone(env.wrap.tag, 16, 'wrap.tag');
  const wrapCt = decodeStrictB64Standalone(env.wrap.ct, 32, 'wrap.ct');
  const payloadIv = decodeStrictB64Standalone(env.payload.iv, 12, 'payload.iv');
  const payloadTag = decodeStrictB64Standalone(env.payload.tag, 16, 'payload.tag');
  const payloadCt = decodeStrictB64Standalone(env.payload.ct, null, 'payload.ct');
  if (payloadCt.length === 0) {
    throw new Error('Empty Vault v2 payload ciphertext');
  }

  const pwBuf = Buffer.from(effectivePassword, 'utf8');
  let kek = null;
  let dek = null;
  let d1 = null;
  let d2 = null;
  let p1 = null;
  let p2 = null;
  let plainBuf = null;
  try {
    const rawKek = await argon2.hash(pwBuf, {
      type: argon2.argon2id,
      salt: saltBuf,
      memoryCost: m,
      timeCost: t,
      parallelism: p,
      hashLength: 32,
      raw: true,
    });
    kek = Buffer.from(rawKek);
    rawKek.fill(0);

    const wrapDecipher = crypto.createDecipheriv('aes-256-gcm', kek, wrapIv);
    wrapDecipher.setAAD(aad);
    wrapDecipher.setAuthTag(wrapTag);
    d1 = wrapDecipher.update(wrapCt);
    d2 = wrapDecipher.final();
    dek = Buffer.concat([d1, d2]);

    const payloadDecipher = crypto.createDecipheriv('aes-256-gcm', dek, payloadIv);
    payloadDecipher.setAAD(aad);
    payloadDecipher.setAuthTag(payloadTag);
    p1 = payloadDecipher.update(payloadCt);
    p2 = payloadDecipher.final();
    plainBuf = Buffer.concat([p1, p2]);
    return JSON.parse(plainBuf.toString('utf8'));
  } finally {
    pwBuf.fill(0);
    if (kek) kek.fill(0);
    if (dek) dek.fill(0);
    if (d1) d1.fill(0);
    if (d2) d2.fill(0);
    if (p1) p1.fill(0);
    if (p2) p2.fill(0);
    if (plainBuf) plainBuf.fill(0);
  }
}

/**
 * Extract the base64 ciphertext packet and optional KDF tag from a raw fuin.enc or .fuin file.
 * @param {string} rawText
 * @returns {{ ciphertext: string, kdf: string | null }}
 */
function extractCiphertextAndKdf(rawText) {
  const trimmed = String(rawText || '').trim();
  if (!trimmed) {
    throw new Error('Empty input payload');
  }

  let ciphertext = '';
  let kdf = null;

  if (trimmed.startsWith('{') || trimmed.startsWith('"')) {
    const parsed = JSON.parse(trimmed);
    if (typeof parsed === 'string') {
      ciphertext = parsed;
    } else if (parsed && typeof parsed.ciphertext === 'string') {
      ciphertext = parsed.ciphertext;
      if (typeof parsed.kdf === 'string') kdf = parsed.kdf;
    } else if (parsed && typeof parsed.data === 'string' && !parsed.iv) {
      ciphertext = parsed.data;
      if (typeof parsed.kdf === 'string') kdf = parsed.kdf;
    } else {
      throw new Error('Unrecognized .fuin JSON envelope structure');
    }
  } else {
    ciphertext = trimmed;
  }

  ciphertext = ciphertext.trim();
  if (ciphertext.length < 80) {
    throw new Error('Encrypted payload is too short');
  }
  return { ciphertext, kdf };
}

/**
 * Decrypt a raw fuin.enc or .fuin backup string using Argon2id + AES-256-GCM.
 * @param {string} rawText
 * @param {string} password
 * @param {string} [kdfOverride]
 * @returns {Promise<object>}
 */
async function decryptFuinPayload(rawText, password, kdfOverride, keyFileBuf) {
  if (typeof rawText !== 'string' || rawText.length > MAX_INPUT_BYTES) {
    throw new Error('Input payload exceeds maximum allowed size or is invalid');
  }
  if (typeof password !== 'string' || password.length === 0 || password.length > 1024) {
    throw new Error('Invalid password');
  }

  let parsedKeyBytes = null;
  let effectivePassword = password;
  if (keyFileBuf) {
    parsedKeyBytes = parseKeyfileBufferStandalone(keyFileBuf);
    try {
      effectivePassword = combineMasterAndKeyfileStandalone(password, parsedKeyBytes);
    } finally {
      parsedKeyBytes.fill(0);
    }
  }

  // Check direct or wrapped Vault Format v2 envelope first
  const trimmedRaw = rawText.trim();
  if (trimmedRaw.startsWith('{')) {
    let parsedTop = null;
    try { parsedTop = JSON.parse(trimmedRaw); } catch {}
    if (isVaultV2Object(parsedTop)) {
      return decryptVaultV2Standalone(parsedTop, effectivePassword, Boolean(keyFileBuf));
    }
    if (parsedTop && typeof parsedTop.ciphertext === 'string' && parsedTop.ciphertext.trim().startsWith('{')) {
      let innerV2 = null;
      try { innerV2 = JSON.parse(parsedTop.ciphertext.trim()); } catch {}
      if (isVaultV2Object(innerV2)) {
        return decryptVaultV2Standalone(innerV2, effectivePassword, Boolean(keyFileBuf));
      }
    }
  }

  const { ciphertext, kdf } = extractCiphertextAndKdf(rawText);
  const selectedProfile = kdfOverride || kdf || 'argon2id-128m-4t-1p';
  const kdfOpts = Object.prototype.hasOwnProperty.call(KDF_PROFILES, selectedProfile)
    ? KDF_PROFILES[selectedProfile]
    : null;
  if (!kdfOpts) {
    throw new Error(`Unsupported KDF profile: ${selectedProfile}`);
  }

  const packet = Buffer.from(ciphertext, 'base64');
  if (packet.length < 60) {
    throw new Error('Decoded binary packet is shorter than the 60-byte header');
  }

  const salt = packet.subarray(0, 32);
  const iv = packet.subarray(32, 44);
  const authTag = packet.subarray(44, 60);
  const encData = packet.subarray(60);

  const pwBuf = Buffer.from(effectivePassword, 'utf8');
  let key = null;
  let dec1 = null;
  let dec2 = null;
  let plaintextBuf = null;

  try {
    const rawKey = await argon2.hash(pwBuf, {
      type: argon2.argon2id,
      salt,
      memoryCost: kdfOpts.memoryCost,
      timeCost: kdfOpts.timeCost,
      parallelism: kdfOpts.parallelism,
      hashLength: 32,
      raw: true,
    });
    key = Buffer.from(rawKey);
    rawKey.fill(0);

    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(authTag);
    dec1 = decipher.update(encData);
    dec2 = decipher.final();
    plaintextBuf = Buffer.concat([dec1, dec2]);

    return JSON.parse(plaintextBuf.toString('utf8'));
  } finally {
    pwBuf.fill(0);
    if (key) key.fill(0);
    if (dec1) dec1.fill(0);
    if (dec2) dec2.fill(0);
    if (plaintextBuf) plaintextBuf.fill(0);
  }
}

function readPasswordFromStdin() {
  return new Promise((resolve, reject) => {
    const chunks = [];
    process.stdin.on('data', (chunk) => chunks.push(chunk));
    process.stdin.on('end', () => {
      const full = Buffer.concat(chunks).toString('utf8');
      resolve(full.replace(/[\r\n]+$/, ''));
    });
    process.stdin.on('error', reject);
  });
}

function promptPasswordHidden(promptText) {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY) {
      reject(new Error('No TTY available. Pass --password-stdin and pipe the password via stdin.'));
      return;
    }

    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stderr,
      terminal: true,
    });

    const origWrite = rl._writeToOutput;
    let muted = false;
    rl._writeToOutput = function (str) {
      if (!muted) {
        origWrite.call(rl, str);
      } else if (str.includes('\n') || str.includes('\r')) {
        origWrite.call(rl, '\n');
      }
    };

    process.stderr.write(promptText);
    muted = true;
    rl.question('', (answer) => {
      muted = false;
      rl.close();
      resolve(answer);
    });
  });
}

function parseCliArgs(argv) {
  const args = { file: null, kdf: null, keyfile: null, out: null, passwordStdin: false, help: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      args.help = true;
    } else if (arg === '--password-stdin') {
      args.passwordStdin = true;
    } else if (arg === '--kdf') {
      args.kdf = argv[++i] || null;
    } else if (arg === '--keyfile' || arg === '-k') {
      args.keyfile = argv[++i] || null;
    } else if (arg === '--out' || arg === '-o') {
      args.out = argv[++i] || null;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (!args.file) {
      args.file = arg;
    } else {
      throw new Error(`Unexpected extra argument: ${arg}`);
    }
  }
  return args;
}

function printHelp() {
  console.log(
    [
      'Fuin Standalone Decryptor (Zero Fuin Code Dependencies)',
      '',
      'Usage:',
      '  node scripts/fuin-decrypt.js <file.fuin|fuin.enc> [options]',
      '',
      'Options:',
      '  --kdf <profile>      Override KDF profile (argon2id-128m-4t-1p | argon2id-64m-3t-1p)',
      '  --keyfile, -k <path> Optional KeePass .keyx / .key keyfile for 2FA-protected vaults',
      '  --out, -o <path>     Write decrypted JSON to file with 0600 permissions',
      '  --password-stdin     Read master password from stdin instead of interactive prompt',
      '  --help, -h           Show this help message',
    ].join('\n')
  );
}

async function runCli() {
  const args = parseCliArgs(process.argv.slice(2));
  if (args.help || !args.file) {
    printHelp();
    process.exit(args.help ? 0 : 1);
  }

  const resolvedIn = path.resolve(args.file);
  const stat = fs.lstatSync(resolvedIn);
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error('Input path must be a regular file (symlinks rejected)');
  }
  if (stat.size > MAX_INPUT_BYTES) {
    throw new Error('Input file exceeds 50 MB limit');
  }

  const rawText = fs.readFileSync(resolvedIn, 'utf8');
  let keyFileBuf = null;
  if (args.keyfile) {
    const resolvedKey = path.resolve(args.keyfile);
    const flags = fs.constants.O_RDONLY | (typeof fs.constants.O_NOFOLLOW === 'number' ? fs.constants.O_NOFOLLOW : 0);
    const fd = fs.openSync(resolvedKey, flags);
    try {
      const keyStat = fs.fstatSync(fd);
      if (!keyStat.isFile()) {
        throw new Error('Keyfile path must be a regular file (symlinks rejected)');
      }
      if (keyStat.size === 0 || keyStat.size > MAX_KEYFILE_BYTES) {
        throw new Error(`Keyfile exceeds ${MAX_KEYFILE_BYTES} byte limit`);
      }
      keyFileBuf = fs.readFileSync(fd);
    } finally {
      try { fs.closeSync(fd); } catch {}
    }
  }
  const password = args.passwordStdin
    ? await readPasswordFromStdin()
    : await promptPasswordHidden('Master Password: ');

  let vault;
  try {
    vault = await decryptFuinPayload(rawText, password, args.kdf, keyFileBuf);
  } finally {
    if (keyFileBuf) keyFileBuf.fill(0);
  }
  const outputJson = JSON.stringify(vault, null, 2) + '\n';

  if (args.out) {
    const resolvedOut = path.resolve(args.out);
    if (fs.existsSync(resolvedOut)) {
      const outStat = fs.lstatSync(resolvedOut);
      if (outStat.isSymbolicLink()) {
        throw new Error('Refusing to overwrite symlink output path');
      }
    }
    fs.writeFileSync(resolvedOut, outputJson, { encoding: 'utf8', mode: 0o600 });
    if (process.platform !== 'win32') {
      try { fs.chmodSync(resolvedOut, 0o600); } catch {}
    }
    console.error(`Decrypted vault written to ${resolvedOut} (mode 0600)`);
  } else {
    process.stdout.write(outputJson);
  }
}

if (require.main === module) {
  runCli().catch((err) => {
    console.error(`Error: ${err && err.message ? err.message : err}`);
    process.exit(1);
  });
}

module.exports = {
  KDF_PROFILES,
  extractCiphertextAndKdf,
  decryptFuinPayload,
  parseKeyfileBufferStandalone,
  combineMasterAndKeyfileStandalone,
};
