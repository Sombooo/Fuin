'use strict';

/**
 * FUIN Security Test: Vault Format v2 (KEK/DEK + Canonical AAD + Calibration)
 * & Zero-Renderer-Master Main-Process GuardedKeyStore Session
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const argon2 = require('argon2');
const vaultFormatV2 = require('../../services/vaultFormatV2');
const secureMemory = require('../../services/secureMemory');
const { createCryptoIpc } = require('../../main/ipc/cryptoIpc');
const fuinDecryptJs = require('../../scripts/fuin-decrypt');

let passed = 0;
let failed = 0;

async function test(label, fn) {
  try {
    await fn();
    console.log(`  ✓ [PASS] ${label}`);
    passed++;
  } catch (err) {
    console.error(`  ✗ [FAIL] ${label}`);
    console.error(`    -> ${err.message}`);
    failed++;
  }
}

async function run() {
  console.log('═══════════════════════════════════════════════════════════════════');
  console.log('VAULT FORMAT V2 & ZERO-RENDERER-MASTER SECURITY TESTS');
  console.log('═══════════════════════════════════════════════════════════════════\n');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fuin-v2-test-'));
  const dataFile = path.join(tmpDir, 'fuin.enc');
  const recoveryFile = path.join(tmpDir, 'fuin.recovery');
  const masterEncFile = path.join(tmpDir, 'fuin.master.enc');
  const keyfileMetaFile = path.join(tmpDir, 'fuin.keyfile-meta');
  const validEvent = { senderFrame: { url: 'file:///trusted/index.html' } };

  try {
    let createdEnvelope = null;
    const sampleVault = {
      type: 'fuin/vault',
      categories: [],
      entries: [{ id: '1', type: 'login', site: 'example.com', username: 'alice', password: 'secret-value-123' }],
    };

    await test('Canonical AAD matches exact byte-for-byte specification', () => {
      const salt = Buffer.alloc(32, 0x07);
      const saltB64 = salt.toString('base64');
      const aad0 = vaultFormatV2.buildV2Aad({
        kdf: { alg: 'argon2id', m: 131072, t: 4, p: 1, salt: saltB64 },
        keyfile: false,
      });
      assert.strictEqual(
        aad0.toString('utf8'),
        `FUIN-VAULT-V2|argon2id|m=131072|t=4|p=1|kf=0|salt=${saltB64}`
      );
      const aad1 = vaultFormatV2.buildV2Aad({
        kdf: { alg: 'argon2id', m: 65536, t: 3, p: 2, salt: saltB64 },
        keyfile: true,
      });
      assert.strictEqual(
        aad1.toString('utf8'),
        `FUIN-VAULT-V2|argon2id|m=65536|t=3|p=2|kf=1|salt=${saltB64}`
      );
    });

    await test('Rejects KDF parameter downgrade and OOM/DoS cap violations', () => {
      assert.throws(() => vaultFormatV2.validateKdfParams({ alg: 'argon2id', m: 32768, t: 3, p: 1 }));
      assert.throws(() => vaultFormatV2.validateKdfParams({ alg: 'argon2id', m: 2 * 1024 * 1024, t: 3, p: 1 }));
      assert.throws(() => vaultFormatV2.validateKdfParams({ alg: 'argon2id', m: 65536, t: 2, p: 1 }));
      assert.throws(() => vaultFormatV2.validateKdfParams({ alg: 'argon2id', m: 65536, t: 21, p: 1 }));
      assert.throws(() => vaultFormatV2.validateKdfParams({ alg: 'argon2id', m: 65536, t: 3, p: 9 }));
      assert.throws(() => vaultFormatV2.validateKdfParams({ alg: 'pbkdf2', m: 65536, t: 3, p: 1 }));
    });

    await test('Envelope roundtrip, AAD tamper rejection, and prototype-pollution guard', async () => {
      const res = await vaultFormatV2.createVaultV2Envelope(
        argon2,
        sampleVault,
        'master-pass-1234',
        { alg: 'argon2id', m: 65536, t: 3, p: 1 }
      );
      createdEnvelope = res.envelopeStr;
      secureMemory.zeroBuffer(res.dek);
      assert.strictEqual(vaultFormatV2.isVaultV2Envelope(createdEnvelope), true);

      const dec = await vaultFormatV2.decryptVaultV2Envelope(argon2, createdEnvelope, 'master-pass-1234');
      assert.deepStrictEqual(dec.plaintext, sampleVault);
      secureMemory.zeroBuffer(dec.dek);

      // Tamper header field t: 3 -> 4 (must fail GCM auth)
      const tampered = JSON.parse(createdEnvelope);
      tampered.kdf.t = 4;
      await assert.rejects(
        () => vaultFormatV2.decryptVaultV2Envelope(argon2, JSON.stringify(tampered), 'master-pass-1234')
      );

      // Tamper keyfile flag false -> true (must fail GCM auth)
      const tamperedKf = JSON.parse(createdEnvelope);
      tamperedKf.keyfile = true;
      await assert.rejects(
        () => vaultFormatV2.decryptVaultV2Envelope(argon2, JSON.stringify(tamperedKf), 'master-pass-1234')
      );

      // Reject __proto__ key
      const protoPayload = '{"__proto__":{"polluted":true},' + createdEnvelope.slice(1);
      assert.throws(() => vaultFormatV2.parseVaultV2Envelope(protoPayload));
    });

    await test('Cross-decrypt parity with standalone scripts/fuin-decrypt.js and fuin-decrypt.py', async () => {
      const viaJs = await fuinDecryptJs.decryptFuinPayload(createdEnvelope, 'master-pass-1234');
      assert.deepStrictEqual(viaJs, sampleVault);

      const envFile = path.join(tmpDir, 'cross.fuin');
      fs.writeFileSync(envFile, createdEnvelope, 'utf8');
      const pyCheck = spawnSync('python3', [path.resolve(__dirname, '../../scripts/fuin-decrypt.py'), '--check-fast-backend'], {
        encoding: 'utf8',
      });
      if (pyCheck.status === 0) {
        const pyRes = spawnSync(
          'python3',
          [path.resolve(__dirname, '../../scripts/fuin-decrypt.py'), envFile, '--password-stdin'],
          { input: 'master-pass-1234\n', encoding: 'utf8' }
        );
        assert.strictEqual(pyRes.status, 0, `fuin-decrypt.py failed: ${pyRes.stderr}`);
        assert.deepStrictEqual(JSON.parse(pyRes.stdout), sampleVault);
      } else {
        console.log('    (note: no fast Python Argon2id backend on host; skipping live 64 MiB Python decrypt)');
      }
    });

    await test('Argon2id calibration returns bounded params matching host hardware', async () => {
      const cal = await vaultFormatV2.calibrateArgon2idTarget(argon2, 500);
      assert.ok(cal.m >= vaultFormatV2.MIN_MEMORY_KIB && cal.m <= vaultFormatV2.MAX_MEMORY_KIB);
      assert.ok(cal.t >= vaultFormatV2.MIN_TIME_COST && cal.t <= vaultFormatV2.MAX_TIME_COST);
      assert.ok(cal.p >= vaultFormatV2.MIN_PARALLELISM && cal.p <= vaultFormatV2.MAX_PARALLELISM);
      assert.ok(cal.measuredMs >= 1);
    });

    await test('Main-process GuardedKeyStore DEK lifecycle, session save, verify, pw change, and wipe on lock', async () => {
      const handlers = new Map();
      let unlocked = false;
      let lockout = { count: 0, until: 0 };
      const ipcMain = {
        handle(ch, fn) { handlers.set(ch, fn); },
      };

      const cryptoIpc = createCryptoIpc({
        ipcMain,
        dialog: null,
        argon2,
        zxcvbn: null,
        secureMemory,
        releaseSignature: { supportsNativeMlDsa65: () => false, isReleaseSignatureEnforced: () => false },
        machineId: 'test-machine',
        secureBuffer: secureMemory.lockBuffer,
        unsecureBuffer: secureMemory.unlockBuffer,
        zeroBuffer: secureMemory.zeroBuffer,
        writeAtomicSync: (p, data) => fs.writeFileSync(p, data, { encoding: 'utf8', mode: 0o600 }),
        persistVaultCiphertext: (data) => fs.writeFileSync(dataFile, data, { encoding: 'utf8', mode: 0o600 }),
        DATA_FILE: dataFile,
        RECOVERY_FILE: recoveryFile,
        MASTER_ENC_FILE: masterEncFile,
        KEYFILE_META_FILE: keyfileMetaFile,
        getMainWindow: () => null,
        getIsUnlocked: () => unlocked,
        setIsUnlocked: (v) => { unlocked = Boolean(v); },
        startIdleWatcher: () => {},
        setAuthoritativeVaultSession: () => {},
        loadLockoutState: () => ({ ...lockout }),
        saveLockoutState: (c, u) => { lockout = { count: c, until: u }; },
        setRecoveryLegacyBound: () => {},
        clearTouchIdKey: () => {},
        assertTrustedIpcSender: (ev) => {
          if (!ev || !ev.senderFrame) throw new Error('Unauthorized IPC sender');
        },
      });

      // 1. Create v2 vault
      const createRes = await handlers.get('vault-session-create')(validEvent, {
        data: sampleVault,
        password: 'initial-master-pw',
        kdf: { alg: 'argon2id', m: 65536, t: 3, p: 1 },
      });
      assert.strictEqual(createRes.ok, true);
      assert.strictEqual(unlocked, true);
      assert.strictEqual(await handlers.get('vault-session-has-dek')(validEvent), true);

      // 2. Session save without password (uses GuardedKeyStore DEK only)
      const updatedVault = {
        type: 'fuin/vault',
        categories: [],
        entries: [...sampleVault.entries, { id: '2', type: 'note', site: 'Secret Note', secureNote: 'hello-v2' }],
      };
      const saveRes = await handlers.get('vault-session-save')(validEvent, { data: updatedVault });
      assert.strictEqual(saveRes.ok, true);

      // 3. Verify master password
      const okCheck = await handlers.get('vault-verify-master')(validEvent, { password: 'initial-master-pw' });
      assert.strictEqual(okCheck.ok, true);
      const badCheck = await handlers.get('vault-verify-master')(validEvent, { password: 'wrong-password' });
      assert.strictEqual(badCheck.ok, false);
      lockout = { count: 0, until: 0 };

      // 4. Change master password (rotates DEK + salt)
      const chRes = await handlers.get('vault-change-master-pw')(validEvent, {
        currentPassword: 'initial-master-pw',
        newPassword: 'rotated-master-pw-99',
        data: updatedVault,
      });
      assert.strictEqual(chRes.ok, true);

      // 5. Wipe on lock
      unlocked = false;
      cryptoIpc.clearVaultSessionSecrets();
      assert.strictEqual(await handlers.get('vault-session-has-dek')(validEvent), false);
      await assert.rejects(() => handlers.get('vault-session-save')(validEvent, { data: updatedVault }));

      // 6. Re-open with rotated password & confirm data persisted
      const onDisk = fs.readFileSync(dataFile, 'utf8');
      assert.strictEqual(vaultFormatV2.isVaultV2Envelope(onDisk), true);
      const reopened = await handlers.get('decrypt')(validEvent, { b64: onDisk, password: 'rotated-master-pw-99' });
      assert.strictEqual(reopened.entries.length, 2);
      assert.strictEqual(await handlers.get('vault-session-has-dek')(validEvent), true);

      // 7. Old password must fail
      lockout = { count: 0, until: 0 };
      await assert.rejects(() => handlers.get('decrypt')(validEvent, { b64: onDisk, password: 'initial-master-pw' }));

      // 8. Exported v2 backup re-imports cleanly via decrypt-backup
      lockout = { count: 0, until: 0 };
      const expRes = await handlers.get('vault-export-encrypted')(validEvent, {
        password: 'backup-export-pw-77',
        data: updatedVault,
        kdf: { alg: 'argon2id', m: 65536, t: 3, p: 1 },
      });
      assert.strictEqual(expRes.ok, true);
      assert.strictEqual(vaultFormatV2.isVaultV2Envelope(expRes.envelope), true);
      const reimported = await handlers.get('decrypt-backup')(validEvent, {
        b64: expRes.envelope,
        password: 'backup-export-pw-77',
      });
      assert.deepStrictEqual(reimported, updatedVault);
    });

    await test('Renderer unlocks v2 vaults with empty master string invariant', () => {
      const appSrc = fs.readFileSync(path.resolve(__dirname, '../../renderer/app.js'), 'utf8');
      assert.ok(appSrc.includes('function hasMainVaultSession()'), 'Missing hasMainVaultSession');
      assert.ok(appSrc.includes('function isSessionUnlocked()'), 'Missing isSessionUnlocked');
      assert.ok(appSrc.includes('master = hasDek ? \'\' : pw;'), 'unlock() must clear master when DEK session is active');
      assert.strictEqual((appSrc.match(/if \(!master\)/g) || []).length, 0, 'All standalone if (!master) guards should use isSessionUnlocked()');
    });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log(`\nSUMMARY: ${passed} PASSED, ${failed} FAILED`);
  if (failed > 0) process.exit(1);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
