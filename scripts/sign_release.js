#!/usr/bin/env node
'use strict';

/**
 * FUIN - Offline Hybrid Post-Quantum Release Keygen, Checksum Signing & Verification CLI
 *
 * Commands:
 *   node scripts/sign_release.js keygen [--out <keyPath>]
 *   node scripts/sign_release.js sign [checksumsFile] [--key <keyPath>]
 *   node scripts/sign_release.js verify [checksumsFile] [sigFile] [--pub <pubPath>]
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const readline = require('readline');
const releaseSignature = require('../services/releaseSignature.js');

const REPO_ROOT = path.resolve(__dirname, '..');
const DEFAULT_KEY_DIR = path.join(os.homedir(), '.fuin-release-keys');
const DEFAULT_KEY_PATH = path.join(DEFAULT_KEY_DIR, 'fuin-release-hybrid-pqc.key.enc');
const DEFAULT_CHECKSUMS_PATH = path.join(REPO_ROOT, 'dist', 'SHA256SUMS.txt');

function isPathInsideRepo(targetPath, repoRoot = REPO_ROOT) {
  const resolvedTarget = path.resolve(targetPath);
  const resolvedRoot = path.resolve(repoRoot);
  const rel = path.relative(resolvedRoot, resolvedTarget);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function assertOutsideRepository(targetPath, repoRoot = REPO_ROOT) {
  if (isPathInsideRepo(targetPath, repoRoot)) {
    throw new Error(
      `Refusing to write private release key inside the git repository: ${path.resolve(targetPath)}`
    );
  }
}

function resolvePublicKeyPath(keyPath, isHybrid) {
  const suffix = isHybrid ? '.pub.json' : '.pub';
  return keyPath.endsWith('.key.enc')
    ? keyPath.replace(/\.key\.enc$/, suffix)
    : `${keyPath}${suffix}`;
}

function parsePublicKeyInput(rawText) {
  const trimmed = String(rawText || '').trim();
  if (trimmed.startsWith('{')) {
    const doc = JSON.parse(trimmed);
    return {
      ed25519PublicKeyPem: doc.ed25519PublicKeyPem || '',
      mldsa65PublicKeyPem: doc.mldsa65PublicKeyPem || ''
    };
  }
  return rawText;
}

function parseCliArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === '--out' || token === '--key' || token === '--pub') {
      flags[token.slice(2)] = argv[i + 1];
      i++;
    } else {
      positional.push(token);
    }
  }
  return { command: positional[0] || '', positional: positional.slice(1), flags };
}

function readHiddenLine(promptText) {
  return new Promise((resolve) => {
    if (!process.stdin.isTTY) {
      let data = '';
      process.stdin.setEncoding('utf8');
      process.stdin.on('data', (c) => { data += c; });
      process.stdin.on('end', () => resolve(data.split(/\r?\n/)[0] || ''));
      return;
    }
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    rl.stdoutMuted = true;
    const origWrite = rl._writeToOutput;
    rl._writeToOutput = function (str) {
      if (rl.stdoutMuted) {
        rl.output.write('');
      } else {
        origWrite.call(rl, str);
      }
    };
    process.stdout.write(promptText);
    rl.question('', (answer) => {
      rl.stdoutMuted = false;
      process.stdout.write('\n');
      rl.close();
      resolve(answer);
    });
  });
}

async function resolvePassphrase(confirmMode) {
  const fromEnv = process.env.FUIN_RELEASE_KEY_PASSPHRASE;
  if (typeof fromEnv === 'string' && fromEnv.length > 0) {
    return fromEnv;
  }
  const first = await readHiddenLine('Enter release key passphrase (min 12 chars): ');
  if (confirmMode) {
    const second = await readHiddenLine('Confirm passphrase: ');
    if (first !== second) {
      throw new Error('Passphrases do not match');
    }
  }
  return first;
}

async function cmdKeygen(flags) {
  const outKeyPath = path.resolve(flags.out || DEFAULT_KEY_PATH);
  assertOutsideRepository(outKeyPath);
  const pubJsonPath = resolvePublicKeyPath(outKeyPath, true);

  if (fs.existsSync(outKeyPath)) {
    throw new Error(`Key file already exists: ${outKeyPath} (refusing to overwrite existing signing key)`);
  }

  const passphrase = await resolvePassphrase(true);
  if (!passphrase || passphrase.length < 12) {
    throw new Error('Passphrase must be at least 12 characters');
  }

  const keypair = releaseSignature.generateHybridReleaseKeypair();
  const encryptedJson = await releaseSignature.encryptReleaseKeyBundleForDisk(keypair, passphrase);
  const publicBundleJson = JSON.stringify({
    format: 'fuin-hybrid-public-keys-v1',
    ed25519PublicKeyPem: keypair.ed25519PublicKeyPem,
    mldsa65PublicKeyPem: keypair.mldsa65PublicKeyPem
  }, null, 2) + '\n';

  const keyDir = path.dirname(outKeyPath);
  fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    try { fs.chmodSync(keyDir, 0o700); } catch {}
  }

  fs.writeFileSync(outKeyPath, encryptedJson, { encoding: 'utf8', mode: 0o600 });
  fs.writeFileSync(pubJsonPath, publicBundleJson, { encoding: 'utf8', mode: 0o644 });

  console.log('\n═══════════════════════════════════════════════════════════════════');
  console.log('FUIN OFFLINE HYBRID PQC RELEASE KEYPAIR GENERATED (Ed25519 + ML-DSA-65)');
  console.log('═══════════════════════════════════════════════════════════════════');
  console.log(`Private key bundle (encrypted, KEEP OFFLINE & BACKED UP): ${outKeyPath}`);
  console.log(`Public key bundle file: ${pubJsonPath}\n`);
  console.log('Paste these public keys into services/releaseSignature.js:');
  console.log('--- RELEASE_PUBLIC_KEY_PEM (Ed25519) ------------------------------');
  console.log(keypair.ed25519PublicKeyPem.trim());
  console.log('--- RELEASE_MLDSA65_PUBLIC_KEY_PEM (ML-DSA-65 / FIPS 204) ---------');
  console.log(keypair.mldsa65PublicKeyPem.trim());
  console.log('-------------------------------------------------------------------\n');
}

async function cmdSign(positional, flags) {
  const checksumsPath = path.resolve(positional[0] || DEFAULT_CHECKSUMS_PATH);
  const keyPath = path.resolve(flags.key || DEFAULT_KEY_PATH);

  if (!fs.existsSync(checksumsPath)) {
    throw new Error(`Checksums file not found: ${checksumsPath} (run npm run checksums first)`);
  }
  if (!fs.existsSync(keyPath)) {
    throw new Error(`Encrypted release key not found: ${keyPath} (run npm run release:keygen first)`);
  }

  const passphrase = await resolvePassphrase(false);
  const encJson = fs.readFileSync(keyPath, 'utf8');
  const parsedDoc = JSON.parse(encJson);
  const isHybrid = parsedDoc && parsedDoc.format === 'fuin-release-key-v2';

  const privateKeyOrBundle = isHybrid
    ? await releaseSignature.decryptReleaseKeyBundleFromDisk(parsedDoc, passphrase)
    : await releaseSignature.decryptPrivateKeyFromDisk(parsedDoc, passphrase);

  const checksumsBuf = fs.readFileSync(checksumsPath);
  const sigText = releaseSignature.signChecksumsBuffer(checksumsBuf, privateKeyOrBundle);

  const pubJsonPath = resolvePublicKeyPath(keyPath, true);
  const legacyPubPath = resolvePublicKeyPath(keyPath, false);
  const candidatePubPath = isHybrid && fs.existsSync(pubJsonPath)
    ? pubJsonPath
    : (fs.existsSync(legacyPubPath) ? legacyPubPath : null);

  if (candidatePubPath) {
    const pubInput = parsePublicKeyInput(fs.readFileSync(candidatePubPath, 'utf8'));
    const selfCheck = releaseSignature.verifyChecksumsSignature(checksumsBuf, sigText, pubInput);
    if (!selfCheck.valid) {
      throw new Error(`Self-verification against ${candidatePubPath} failed: ${selfCheck.reason}`);
    }
  }

  const sigOutPath = `${checksumsPath}.sig`;
  fs.writeFileSync(sigOutPath, sigText, { encoding: 'utf8', mode: 0o644 });
  console.log(
    `✓ Signed ${checksumsPath} -> ${sigOutPath} (${isHybrid ? 'Ed25519 + ML-DSA-65' : 'Ed25519 legacy'})`
  );
}

function cmdVerify(positional, flags) {
  const checksumsPath = path.resolve(positional[0] || DEFAULT_CHECKSUMS_PATH);
  const sigPath = path.resolve(positional[1] || `${checksumsPath}.sig`);
  const pubInput = flags.pub
    ? parsePublicKeyInput(fs.readFileSync(path.resolve(flags.pub), 'utf8'))
    : releaseSignature.getPinnedReleasePublicKeys();

  if (!fs.existsSync(checksumsPath)) {
    throw new Error(`Checksums file not found: ${checksumsPath}`);
  }
  if (!fs.existsSync(sigPath)) {
    throw new Error(`Signature file not found: ${sigPath}`);
  }

  const checksumsBuf = fs.readFileSync(checksumsPath);
  const sigText = fs.readFileSync(sigPath, 'utf8');
  const res = releaseSignature.verifyChecksumsSignature(checksumsBuf, sigText, pubInput);
  if (!res.valid) {
    console.error(`✗ Signature verification failed: ${res.reason}`);
    process.exit(1);
  }
  const modeLabel = res.mode === 'hybrid-ed25519-mldsa65' ? 'Ed25519 + ML-DSA-65' : 'Ed25519';
  console.log(`✓ Verified ${modeLabel} signature: ${sigPath} matches ${checksumsPath}`);
}

async function main() {
  const { command, positional, flags } = parseCliArgs(process.argv.slice(2));
  if (command === 'keygen') {
    await cmdKeygen(flags);
  } else if (command === 'sign') {
    await cmdSign(positional, flags);
  } else if (command === 'verify') {
    cmdVerify(positional, flags);
  } else {
    console.log('Usage: node scripts/sign_release.js <keygen|sign|verify> [args]');
    process.exit(1);
  }
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`[sign_release] ${err.message}`);
    process.exit(1);
  });
}

module.exports = {
  isPathInsideRepo,
  assertOutsideRepository,
  parseCliArgs,
  parsePublicKeyInput
};
