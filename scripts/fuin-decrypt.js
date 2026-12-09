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

const KDF_PROFILES = Object.freeze({
  'argon2id-128m-4t-1p': Object.freeze({ memoryCost: 131072, timeCost: 4, parallelism: 1 }),
  'argon2id-64m-3t-1p': Object.freeze({ memoryCost: 65536, timeCost: 3, parallelism: 1 }),
});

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
async function decryptFuinPayload(rawText, password, kdfOverride) {
  if (typeof rawText !== 'string' || rawText.length > MAX_INPUT_BYTES) {
    throw new Error('Input payload exceeds maximum allowed size or is invalid');
  }
  if (typeof password !== 'string' || password.length === 0 || password.length > 1024) {
    throw new Error('Invalid password');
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

  const pwBuf = Buffer.from(password, 'utf8');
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
  const args = { file: null, kdf: null, out: null, passwordStdin: false, help: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      args.help = true;
    } else if (arg === '--password-stdin') {
      args.passwordStdin = true;
    } else if (arg === '--kdf') {
      args.kdf = argv[++i] || null;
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
  const password = args.passwordStdin
    ? await readPasswordFromStdin()
    : await promptPasswordHidden('Master Password: ');

  const vault = await decryptFuinPayload(rawText, password, args.kdf);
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
};
