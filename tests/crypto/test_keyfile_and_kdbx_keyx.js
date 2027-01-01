#!/usr/bin/env node
'use strict';

/**
 * FUIN DESKTOP — KeePass KeyFile v2.0 (.keyx) & Composite-Key Test Suite
 *
 * Verifies:
 *  1. XML v2.0 (.keyx) generation, formatting, SHA-256 4-byte Hash prefix & round-trip parsing.
 *  2. Tampered Hash rejection, XXE DOCTYPE/ENTITY rejection, empty & >64 KB size limit guards.
 *  3. Legacy keyfile formats: XML v1.0 base64, raw 32-byte binary, 64-char ASCII hex, hashed fallback.
 *  4. KDBX 4.0 bidirectional round-trip with password + .keyx, .keyx-only, wrong .keyx rejection,
 *     and unchanged backwards-compatibility for password-only KDBX 4.0 databases.
 *  5. Fuin vault combineMasterAndKeyfile domain-separated mixing parity across:
 *     - services/importers/keyfileService.js
 *     - scripts/fuin-decrypt.js (--keyfile)
 *     - scripts/fuin-decrypt.py (--keyfile)
 *  6. CryptoIPC optional vault .keyx lifecycle: backwards-compatible password-only vault,
 *     KEYFILE_REQUIRED when enabled without keyfile, unlock with .keyx, persist/re-open, and disable.
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const argon2 = require('argon2');

const keyfileService = require('../../services/importers/keyfileService');
const kdbxService = require('../../services/importers/kdbxService');
const standaloneJs = require('../../scripts/fuin-decrypt');
const { createCryptoIpc } = require('../../main/ipc/cryptoIpc');

let passed = 0;
let failed = 0;

async function test(label, fn) {
  try {
    await fn();
    console.log(`  ✓ [PASS] ${label}`);
    passed++;
  } catch (err) {
    console.error(`  ✗ [FAIL] ${label}\n    -> ${err.stack || err.message}`);
    failed++;
  }
}

async function run() {
  console.log('═══════════════════════════════════════════════════════════════════');
  console.log('FUIN TEST SUITE: KEEPASS KEYFILE (.keyx) & COMPOSITE-KEY 2FA');
  console.log('═══════════════════════════════════════════════════════════════════\n');

  await test('1. XML v2.0 (.keyx) generation and strict SHA-256 Hash prefix verification', () => {
    const gen = keyfileService.generateKeyxXml();
    assert.ok(gen.xml.includes('<Version>2.0</Version>'), 'Missing v2.0 version tag');
    assert.match(gen.hashHint, /^[0-9A-F]{8}$/, 'hashHint must be 8 uppercase hex chars');
    assert.strictEqual(gen.keyBytes.length, 32);

    const parsed = keyfileService.parseKeyfileBuffer(Buffer.from(gen.xml, 'utf8'));
    assert.strictEqual(parsed.format, 'xml-v2');
    assert.strictEqual(parsed.hashHint, gen.hashHint);
    assert.ok(parsed.keyBytes.equals(gen.keyBytes));

    // Tampering Hash attribute must fail closed
    const badHashXml = gen.xml.replace(`Hash="${gen.hashHint}"`, 'Hash="DEADBEEF"');
    assert.throws(() => keyfileService.parseKeyfileBuffer(Buffer.from(badHashXml, 'utf8')), /mismatch/i);

    // Tampering key data while keeping old Hash must fail closed
    const flipped = gen.keyBytes.toString('hex').toUpperCase();
    const altChar = flipped[0] === '0' ? '1' : '0';
    const tamperedXml = gen.xml.replace(flipped.slice(0, 8), altChar + flipped.slice(1, 8));
    assert.throws(() => keyfileService.parseKeyfileBuffer(Buffer.from(tamperedXml, 'utf8')), /mismatch/i);
  });

  await test('2. Adversarial keyfile defenses: XXE, empty, oversize (>64 KB), malformed XML', () => {
    assert.throws(() => keyfileService.parseKeyfileBuffer(Buffer.alloc(0)), /empty/i);
    assert.throws(() => keyfileService.parseKeyfileBuffer(Buffer.alloc(65537, 0x41)), /size/i);
    assert.throws(
      () => keyfileService.parseKeyfileBuffer(Buffer.from('<!DOCTYPE foo [<!ENTITY xxe "file:///etc/passwd">]><KeyFile/>', 'utf8')),
      /XXE/i
    );
    assert.throws(
      () => keyfileService.parseKeyfileBuffer(Buffer.from('<?xml version="1.0"?><KeyFile><Meta><Version>2.0</Version></Meta><Key><Data>ABCD</Data></Key></KeyFile>')),
      /Hash|Malformed/i
    );
    assert.throws(
      () => keyfileService.parseKeyfileBuffer(Buffer.from('<KeyFile><Meta><Version>9.9</Version></Meta><Key><Data>AAAA</Data></Key></KeyFile>')),
      /Unsupported/i
    );
  });

  await test('3. Legacy keyfile formats: XML v1.0 base64, raw 32B, 64-hex, hashed fallback', () => {
    const raw32 = crypto.randomBytes(32);

    // XML v1.0
    const v1Xml = `<KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>${raw32.toString('base64')}</Data></Key></KeyFile>`;
    const pV1 = keyfileService.parseKeyfileBuffer(Buffer.from(v1Xml, 'utf8'));
    assert.strictEqual(pV1.format, 'xml-v1');
    assert.ok(pV1.keyBytes.equals(raw32));

    // Raw 32-byte
    const pRaw = keyfileService.parseKeyfileBuffer(raw32);
    assert.strictEqual(pRaw.format, 'raw-32');
    assert.ok(pRaw.keyBytes.equals(raw32));

    // 64-char ASCII hex (with trailing newline)
    const pHex = keyfileService.parseKeyfileBuffer(Buffer.from(raw32.toString('hex') + '\n', 'utf8'));
    assert.strictEqual(pHex.format, 'hex-64');
    assert.ok(pHex.keyBytes.equals(raw32));

    // Arbitrary legacy bytes -> SHA-256 fallback
    const legacy = Buffer.from('my-legacy-usb-keyfile-arbitrary-bytes-longer-than-32', 'utf8');
    const pHashed = keyfileService.parseKeyfileBuffer(legacy);
    assert.strictEqual(pHashed.format, 'hashed');
    assert.ok(pHashed.keyBytes.equals(crypto.createHash('sha256').update(legacy).digest()));
  });

  await test('4. KDBX 4.0 round-trip with password + .keyx, .keyx-only, and wrong .keyx rejection', async () => {
    const sampleEntries = [
      { id: '1', type: 'login', title: 'GitHub', site: 'GitHub', username: 'alice', password: 'pw-value-123', url: 'https://github.com', category: 'Geliştirme', notes: 'keyx test' },
    ];
    const kf1 = keyfileService.generateKeyxXml();
    const kf2 = keyfileService.generateKeyxXml();
    const kf1Buf = Buffer.from(kf1.xml, 'utf8');
    const kf2Buf = Buffer.from(kf2.xml, 'utf8');

    // Password + .keyx
    const dbBoth = await kdbxService.exportKdbxBuffer(sampleEntries, 'kdbx-master-pw', {
      keyFileBuffer: kf1Buf,
      memoryBytes: 8 * 1024 * 1024,
      iterations: 2,
    });
    const impBoth = await kdbxService.importKdbxBuffer(dbBoth, 'kdbx-master-pw', { keyFileBuffer: kf1Buf });
    assert.strictEqual(impBoth.count, 1);
    assert.strictEqual(impBoth.entries[0].password, 'pw-value-123');

    // Password-only MUST fail on password+.keyx DB
    await assert.rejects(() => kdbxService.importKdbxBuffer(dbBoth, 'kdbx-master-pw'));
    // Wrong .keyx MUST fail
    await assert.rejects(() => kdbxService.importKdbxBuffer(dbBoth, 'kdbx-master-pw', { keyFileBuffer: kf2Buf }));

    // .keyx-only (empty password)
    const dbKeyOnly = await kdbxService.exportKdbxBuffer(sampleEntries, '', {
      keyFileBuffer: kf1Buf,
      memoryBytes: 8 * 1024 * 1024,
      iterations: 2,
    });
    const impKeyOnly = await kdbxService.importKdbxBuffer(dbKeyOnly, '', { keyFileBuffer: kf1Buf });
    assert.strictEqual(impKeyOnly.count, 1);
    assert.strictEqual(impKeyOnly.entries[0].username, 'alice');

    // Empty password AND no keyfile MUST still fail
    await assert.rejects(() => kdbxService.exportKdbxBuffer(sampleEntries, ''));

    // Password-only KDBX stays unchanged
    const dbPwOnly = await kdbxService.exportKdbxBuffer(sampleEntries, 'legacy-pw', {
      memoryBytes: 8 * 1024 * 1024,
      iterations: 2,
    });
    const impPwOnly = await kdbxService.importKdbxBuffer(dbPwOnly, 'legacy-pw');
    assert.strictEqual(impPwOnly.count, 1);
  });

  await test('5. Vault key mixing parity: keyfileService.js <-> fuin-decrypt.js <-> fuin-decrypt.py', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fuin-keyx-parity-'));
    try {
      const kf = keyfileService.generateKeyxXml();
      const kfBuf = Buffer.from(kf.xml, 'utf8');
      const pw = 'CorrectHorse-BatteryStaple!';
      const mixedMain = keyfileService.combineMasterAndKeyfile(pw, kf.keyBytes);
      assert.ok(mixedMain.startsWith('fuin-kf1:') && mixedMain.length === 73);

      // Standalone JS parity
      const parsedJs = standaloneJs.parseKeyfileBufferStandalone(kfBuf);
      const mixedJs = standaloneJs.combineMasterAndKeyfileStandalone(pw, parsedJs);
      assert.strictEqual(mixedJs, mixedMain);

      // Encrypt sample vault payload with Argon2id (64 MiB) + AES-256-GCM using mixed secret
      const salt = crypto.randomBytes(32);
      const iv = crypto.randomBytes(12);
      const key = Buffer.from(await argon2.hash(Buffer.from(mixedMain, 'utf8'), {
        type: argon2.argon2id, salt, memoryCost: 65536, timeCost: 3, parallelism: 1, hashLength: 32, raw: true,
      }));
      const vaultObj = { type: 'fuin/vault', entries: [{ id: 'k1', title: 'KeyxSite', password: 'secret-value' }] };
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
      const c1 = cipher.update(Buffer.from(JSON.stringify(vaultObj), 'utf8'));
      const c2 = cipher.final();
      const tag = cipher.getAuthTag();
      const envelope = JSON.stringify({ kdf: 'argon2id-64m-3t-1p', ciphertext: Buffer.concat([salt, iv, tag, c1, c2]).toString('base64') });

      const vaultFile = path.join(tmpDir, 'test.fuin');
      const keyFile = path.join(tmpDir, 'test.keyx');
      fs.writeFileSync(vaultFile, envelope, 'utf8');
      fs.writeFileSync(keyFile, kf.xml, 'utf8');

      // Standalone JS decryptor with --keyfile
      const decJs = await standaloneJs.decryptFuinPayload(envelope, pw, 'argon2id-64m-3t-1p', kfBuf);
      assert.strictEqual(decJs.entries[0].password, 'secret-value');
      // Standalone JS without keyfile must fail
      await assert.rejects(() => standaloneJs.decryptFuinPayload(envelope, pw, 'argon2id-64m-3t-1p'));

      // Standalone Python decryptor with --keyfile
      const pyRes = spawnSync('python3', [path.resolve(__dirname, '../../scripts/fuin-decrypt.py'), vaultFile, '--keyfile', keyFile, '--password-stdin'], {
        input: pw + '\n',
        encoding: 'utf8',
      });
      assert.strictEqual(pyRes.status, 0, `Python decryptor failed: ${pyRes.stderr}`);
      const pyParsed = JSON.parse(pyRes.stdout);
      assert.strictEqual(pyParsed.entries[0].password, 'secret-value');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await test('6. CryptoIPC optional vault .keyx lifecycle (backwards-compat, enable, KEYFILE_REQUIRED, unlock, disable)', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fuin-crypto-keyx-'));
    try {
      const dataFile = path.join(tmpDir, 'fuin.enc');
      const metaFile = path.join(tmpDir, 'fuin.keyfile-meta');
      const kfPath = path.join(tmpDir, 'vault.keyx');
      const handlers = {};
      let isUnlocked = false;
      let touchIdCleared = false;
      let lockout = { count: 0, until: 0 };

      const ipc = createCryptoIpc({
        ipcMain: { handle: (ch, fn) => { handlers[ch] = fn; } },
        dialog: {
          showSaveDialog: async () => ({ canceled: false, filePath: kfPath }),
          showOpenDialog: async () => ({ canceled: false, filePaths: [kfPath] }),
        },
        argon2,
        zxcvbn: null,
        secureMemory: { hasNativeGuard: false },
        releaseSignature: { supportsNativeMlDsa65: () => false, isReleaseSignatureEnforced: () => false },
        machineId: 'test-machine',
        secureBuffer: () => {},
        unsecureBuffer: () => {},
        zeroBuffer: (b) => { if (b && b.fill) b.fill(0); },
        writeAtomicSync: (p, data) => fs.writeFileSync(p, data),
        DATA_FILE: dataFile,
        RECOVERY_FILE: path.join(tmpDir, 'fuin.recovery'),
        MASTER_ENC_FILE: path.join(tmpDir, 'fuin.master.enc'),
        KEYFILE_META_FILE: metaFile,
        getMainWindow: () => null,
        getIsUnlocked: () => isUnlocked,
        setIsUnlocked: (v) => { isUnlocked = Boolean(v); },
        startIdleWatcher: () => {},
        setAuthoritativeVaultSession: () => {},
        loadLockoutState: () => ({ ...lockout }),
        saveLockoutState: (c, u) => { lockout = { count: c, until: u }; },
        setRecoveryLegacyBound: () => {},
        clearTouchIdKey: () => { touchIdCleared = true; },
        assertTrustedIpcSender: () => {},
      });

      // Backwards compatible password-only vault
      const vaultObj = { type: 'fuin/vault', entries: [{ id: 'e1', title: 'Test', password: 'pw1' }] };
      const initialB64 = await ipc.encryptData(vaultObj, 'my-strong-password');
      fs.writeFileSync(dataFile, initialB64, 'utf8');
      const dec1 = await ipc.decryptData(initialB64, 'my-strong-password');
      assert.strictEqual(dec1.entries[0].password, 'pw1');
      assert.strictEqual(ipc.isVaultKeyfileEnabled(), false);

      // Enable .keyx (generate mode)
      const enRes = await handlers['vault-keyfile-enable'](null, { mode: 'generate', currentPassword: 'my-strong-password' });
      assert.strictEqual(enRes.ok, true);
      assert.strictEqual(touchIdCleared, true, 'Touch ID must be cleared when .keyx 2FA is enabled');
      assert.strictEqual(ipc.isVaultKeyfileEnabled(), true);
      assert.ok(fs.existsSync(kfPath));

      // Simulate lock (wipe memory)
      isUnlocked = false;
      ipc.clearVaultKeyfileMemory();
      const lockedB64 = fs.readFileSync(dataFile, 'utf8');

      // Unlock without .keyx MUST fail with KEYFILE_REQUIRED (and not burn lockout!)
      await assert.rejects(() => ipc.decryptData(lockedB64, 'my-strong-password'), /KEYFILE_REQUIRED/);
      assert.strictEqual(lockout.count, 0);

      // Select .keyx and unlock
      const selRes = await handlers['vault-keyfile-select'](null);
      assert.strictEqual(selRes.ok, true);
      assert.strictEqual(selRes.matchesExpected, true);
      const dec2 = await ipc.decryptData(lockedB64, 'my-strong-password');
      assert.strictEqual(dec2.entries[0].password, 'pw1');
      assert.strictEqual(isUnlocked, true);

      // Persist while unlocked keeps .keyx encryption
      const updatedB64 = await ipc.encryptData(
        { type: 'fuin/vault', entries: [{ id: 'e1', title: 'Test', password: 'pw2' }] },
        'my-strong-password'
      );
      fs.writeFileSync(dataFile, updatedB64, 'utf8');

      // Portable .fuin backup (has exportedAt) stays password-only so cross-device import works without .keyx
      const portableBackupB64 = await ipc.encryptData(
        { type: 'fuin/vault', exportedAt: Date.now(), categories: [], entries: [{ id: 'e1', title: 'Test', password: 'pw2' }] },
        'my-strong-password'
      );
      isUnlocked = false;
      ipc.clearVaultKeyfileMemory();
      const portableDec = await ipc.decryptData(portableBackupB64, 'my-strong-password');
      assert.strictEqual(portableDec.entries[0].password, 'pw2');

      // On-disk vault without .keyx still MUST fail with KEYFILE_REQUIRED
      await assert.rejects(() => ipc.decryptData(updatedB64, 'my-strong-password'), /KEYFILE_REQUIRED/);
      await handlers['vault-keyfile-select'](null);
      const dec3 = await ipc.decryptData(updatedB64, 'my-strong-password');
      assert.strictEqual(dec3.entries[0].password, 'pw2');

      // Disable .keyx -> back to password-only
      const disRes = await handlers['vault-keyfile-disable'](null, { currentPassword: 'my-strong-password' });
      assert.strictEqual(disRes.ok, true);
      assert.strictEqual(ipc.isVaultKeyfileEnabled(), false);
      const finalB64 = fs.readFileSync(dataFile, 'utf8');
      const dec4 = await ipc.decryptData(finalB64, 'my-strong-password');
      assert.strictEqual(dec4.entries[0].password, 'pw2');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  console.log(`\nKEYFILE (.keyx) SUMMARY: ${passed} PASSED, ${failed} FAILED`);
  if (failed > 0) process.exit(1);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
