'use strict';

/**
 * Automated verification suite for THREAT_MODEL.md Phase-1 hardenings:
 * - T5 / T16: IPC senderFrame.url validation & native OS dialog gate for full-reset
 * - T8 / T12: Removal of raw navigator.clipboard.writeText(revealRes.totp) & Desktop copy-secure TOTP routing
 * - T3 / T17: Immutable SHA-pinned GitHub Actions, no unpinned npx in build-win, execFileSync in afterPack.js
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const os = require('os');
const Module = require('module');
const { pathToFileURL } = require('url');

const releaseSignature = require('../../services/releaseSignature.js');
const signReleaseCli = require('../../scripts/sign_release.js');
const updateManager = require('../../renderer/modules/updateManager.js');

const ROOT = path.resolve(__dirname, '..', '..');

let passes = 0;
let failures = 0;

async function runTest(name, fn) {
  try {
    await fn();
    console.log(`  [PASS] ${name}`);
    passes++;
  } catch (err) {
    console.error(`  [FAIL] ${name}`);
    console.error(`         ${err.stack || err.message}`);
    failures++;
  }
}

function loadIsolatedMain(userDataDir, dialogMock) {
  const mainHandlers = {};
  const mainOnHandlers = {};
  const openedExternal = [];

  const origReq = Module.prototype.require;
  Module.prototype.require = function (id) {
    if (id === 'electron') {
      return {
        app: {
          getPath: () => userDataDir,
          isPackaged: false,
          getVersion: () => '1.0.0-test',
          quit: () => {},
          whenReady: () => new Promise(() => {}),
          on: () => {}
        },
        session: {
          defaultSession: {
            webRequest: { onHeadersReceived: () => {} },
            setPermissionRequestHandler: () => {},
            setPermissionCheckHandler: () => {}
          }
        },
        BrowserWindow: class {
          constructor() {
            this.webContents = { on: () => {}, send: () => {}, setWindowOpenHandler: () => {} };
          }
          on() {}
          setContentProtection() {}
          loadFile() {}
          show() {}
          hide() {}
          isVisible() { return true; }
        },
        ipcMain: {
          handle: (ch, fn) => { mainHandlers[ch] = fn; },
          on: (ch, fn) => { mainOnHandlers[ch] = fn; }
        },
        dialog: dialogMock || {},
        clipboard: { writeText: () => {}, readText: () => '' },
        powerMonitor: { on: () => {}, getSystemIdleTime: () => 0 },
        shell: {
          openPath: async () => '',
          openExternal: (u) => { openedExternal.push(u); }
        },
        Tray: class {
          setToolTip() {}
          popUpContextMenu() {}
          setContextMenu() {}
          on() {}
        },
        Menu: { buildFromTemplate: () => ({}) },
        nativeImage: { createFromPath: () => ({ resize: () => ({}) }) },
        systemPreferences: { canPromptTouchID: () => false },
        safeStorage: { isEncryptionAvailable: () => false },
        Notification: class {}
      };
    }
    return origReq.apply(this, arguments);
  };

  try {
    const mainPath = require.resolve('../../main.js');
    delete require.cache[mainPath];
    const mainMod = require('../../main.js');
    return { mainMod, mainHandlers, mainOnHandlers, openedExternal };
  } finally {
    Module.prototype.require = origReq;
  }
}

(async () => {
  console.log('\n── Threat Model Hardening Regression Suite ──');
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fuin-tm-harden-'));

  try {
    let dialogResponse = 0;
    let dialogCalls = 0;
    const { mainMod, mainHandlers, mainOnHandlers, openedExternal } = loadIsolatedMain(tmpRoot, {
      showMessageBox: async () => {
        dialogCalls++;
        return { response: dialogResponse };
      }
    });

    const trustedUrl = pathToFileURL(path.join(ROOT, 'renderer', 'index.html')).href;
    const trustedEvent = { senderFrame: { url: trustedUrl } };
    const untrustedHttpEvent = { senderFrame: { url: 'https://evil.example/phish.html' } };
    const untrustedFileEvent = { senderFrame: { url: 'file:///tmp/evil.html' } };
    const detachedEvent = { senderFrame: null };

    await runTest('1. assertTrustedIpcSender rejects untrusted & detached senderFrame across sensitive IPC handlers', async () => {
      const sensitiveAsync = [
        ['full-reset', undefined],
        ['save-data', 'cipher'],
        ['load-data', undefined],
        ['load-recovery', undefined],
        ['load-master-enc', undefined],
        ['get-backup-list', undefined],
        ['open-backup-folder', undefined],
        ['cancel-clipboard-clear', undefined],
        ['set-idle-lock', 300],
        ['download-update', { url: 'https://github.com/Sombooo/Fuin/releases/download/v1/a.dmg' }],
        ['install-update', { filePath: '/tmp/a.dmg' }],
        ['register-chrome-ext-id', { extensionId: 'a'.repeat(32) }]
      ];
      for (const [ch, arg] of sensitiveAsync) {
        await assert.rejects(async () => mainHandlers[ch](null, arg), /Unauthorized IPC sender/);
        await assert.rejects(async () => mainHandlers[ch](undefined, arg), /Unauthorized IPC sender/);
        await assert.rejects(async () => mainHandlers[ch]({}, arg), /Unauthorized IPC sender/);
        await assert.rejects(async () => mainHandlers[ch](untrustedHttpEvent, arg), /Unauthorized IPC sender/);
        await assert.rejects(async () => mainHandlers[ch](untrustedFileEvent, arg), /Unauthorized IPC sender/);
        await assert.rejects(async () => mainHandlers[ch](detachedEvent, arg), /Unauthorized IPC sender/);
      }

      assert.throws(() => mainOnHandlers['open-url'](untrustedHttpEvent, 'https://example.com'), /Unauthorized IPC sender/);
      assert.strictEqual(openedExternal.length, 0);

      // Trusted renderer origin (with optional hash/query) is permitted
      mainOnHandlers['open-url']({ senderFrame: { url: `${trustedUrl}#vault` } }, 'https://example.com/');
      assert.deepStrictEqual(openedExternal, ['https://example.com/']);
    });

    await runTest('2. full-reset aborts when OS confirmation dialog is cancelled and erases only when confirmed', async () => {
      const dataFile = path.join(tmpRoot, 'fuin.enc');
      fs.writeFileSync(dataFile, 'encrypted-vault-data', { mode: 0o600 });

      dialogResponse = 0; // Cancel
      const cancelled = await mainHandlers['full-reset'](trustedEvent);
      assert.strictEqual(cancelled, false);
      assert.strictEqual(dialogCalls, 1);
      assert.strictEqual(fs.existsSync(dataFile), true, 'Cancelled full-reset must preserve fuin.enc');

      dialogResponse = 1; // Confirm
      const confirmed = await mainHandlers['full-reset'](trustedEvent);
      assert.strictEqual(confirmed, true);
      assert.strictEqual(dialogCalls, 2);
      assert.strictEqual(fs.existsSync(dataFile), false, 'Confirmed full-reset must delete fuin.enc');
    });

    await runTest('3. Extension TOTP auto-copy routes through Desktop copy-secure instead of raw content.js clipboard', () => {
      const contentJs = fs.readFileSync(path.join(ROOT, 'browser-extension', 'content.js'), 'utf8');
      assert.strictEqual(contentJs.includes('revealRes.totp'), false, 'content.js must not read revealRes.totp');
      assert.strictEqual(contentJs.includes('navigator.clipboard.writeText'), false, 'content.js must not call raw navigator.clipboard.writeText');

      const bgJs = fs.readFileSync(path.join(ROOT, 'browser-extension', 'background.js'), 'utf8');
      const hostJs = fs.readFileSync(path.join(ROOT, 'native-host', 'host.js'), 'utf8');
      const bridgeJs = fs.readFileSync(path.join(ROOT, 'main', 'extensionBridge.js'), 'utf8');
      const appJs = fs.readFileSync(path.join(ROOT, 'renderer', 'app.js'), 'utf8');

      assert.ok(bgJs.includes("'totp'"), 'background.js copy-secure allowlist must include totp');
      assert.ok(hostJs.includes("'totp'"), 'native-host/host.js copy-secure allowlist must include totp');
      assert.ok(bridgeJs.includes("'totp'"), 'extensionBridge.js copy-secure allowlist must include totp');
      assert.ok(appJs.includes('autoCopyTotpSecureIfPresent'), 'renderer/app.js must auto-copy TOTP via copySecure');
      assert.ok(appJs.includes("if (field === 'totp')"), 'renderer/app.js performExtCopySecure must support totp');
    });

    await runTest('4. CI actions pinned to 40-hex commit SHAs, build-win avoids unpinned npx, afterPack uses execFileSync', () => {
      const ciYml = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'security-ci.yml'), 'utf8');
      const usesLines = ciYml.match(/uses:\s*([^\s]+)/g) || [];
      assert.ok(usesLines.length >= 2, 'CI workflow must declare GitHub actions');
      for (const u of usesLines) {
        assert.match(u, /@[0-9a-f]{40}$/, `Action must be pinned to 40-char commit SHA: ${u}`);
      }

      const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
      assert.strictEqual(pkg.scripts['build-win'].includes('npx '), false, 'build-win must not invoke unpinned npx');

      const afterPack = fs.readFileSync(path.join(ROOT, 'build', 'afterPack.js'), 'utf8');
      assert.ok(afterPack.includes('execFileSync'), 'afterPack.js must use execFileSync');
      assert.strictEqual(afterPack.includes('execSync'), false, 'afterPack.js must not use shell execSync');
    });

    await runTest('5. Ed25519 release signing, verification, tamper rejection & encrypted key protection', async () => {
      const { publicKeyPem, privateKeyPem } = releaseSignature.generateEd25519Keypair();
      const otherKeys = releaseSignature.generateEd25519Keypair();
      assert.strictEqual(releaseSignature.isReleaseSignatureEnforced(publicKeyPem), true);
      assert.strictEqual(releaseSignature.isReleaseSignatureEnforced(''), false);

      const checksumsText = `${'a'.repeat(64)}  Fuin-1.0.0-beta.13-arm64.dmg\n`;
      const sigText = releaseSignature.signChecksumsBuffer(checksumsText, privateKeyPem);
      assert.deepStrictEqual(
        releaseSignature.verifyChecksumsSignature(checksumsText, sigText, publicKeyPem),
        { valid: true }
      );

      // Tampered checksums must fail
      const tamperedChecksums = `${'b'.repeat(64)}  Fuin-1.0.0-beta.13-arm64.dmg\n`;
      const tamperedRes = releaseSignature.verifyChecksumsSignature(tamperedChecksums, sigText, publicKeyPem);
      assert.strictEqual(tamperedRes.valid, false);
      assert.strictEqual(tamperedRes.reason, 'signature-mismatch');

      // Wrong public key must fail
      const wrongKeyRes = releaseSignature.verifyChecksumsSignature(checksumsText, sigText, otherKeys.publicKeyPem);
      assert.strictEqual(wrongKeyRes.valid, false);

      // Malformed signature envelope must fail
      const badSigRes = releaseSignature.verifyChecksumsSignature(checksumsText, 'not-a-valid-sig', publicKeyPem);
      assert.strictEqual(badSigRes.valid, false);

      // Encrypted private key roundtrip with Argon2id + AES-256-GCM
      const encKeyJson = await releaseSignature.encryptPrivateKeyForDisk(privateKeyPem, 'StrongPassphrase!2026');
      const parsedEnc = JSON.parse(encKeyJson);
      assert.strictEqual(parsedEnc.kdf, 'argon2id-128m-4t-1p');
      assert.strictEqual(parsedEnc.cipher, 'aes-256-gcm');
      const decryptedPem = await releaseSignature.decryptPrivateKeyFromDisk(encKeyJson, 'StrongPassphrase!2026');
      assert.strictEqual(decryptedPem, privateKeyPem);
      await assert.rejects(
        () => releaseSignature.decryptPrivateKeyFromDisk(encKeyJson, 'WrongPassphrase!2026')
      );

      // Safety guard: sign_release.js must refuse writing private key inside repo
      assert.throws(
        () => signReleaseCli.assertOutsideRepository(path.join(ROOT, 'fuin-release.key.enc')),
        /Refusing to write private release key inside the git repository/
      );
      assert.doesNotThrow(
        () => signReleaseCli.assertOutsideRepository(path.join(tmpRoot, 'fuin-release.key.enc'))
      );
    });

    await runTest('6. fetchExpectedSha256FromChecksumsUrl enforces Ed25519 signature when public key is configured', async () => {
      const { publicKeyPem, privateKeyPem } = releaseSignature.generateEd25519Keypair();
      const expectedHash = crypto.createHash('sha256').update('FUIN-SIGNED-BINARY').digest('hex');
      const checksumsText = `${expectedHash}  Fuin-1.0.0.dmg\n`;
      const validSig = releaseSignature.signChecksumsBuffer(checksumsText, privateKeyPem);

      const checksumUrl = 'https://github.com/Sombooo/Fuin/releases/download/v1.0.0/SHA256SUMS.txt';
      const checksumSigUrl = 'https://github.com/Sombooo/Fuin/releases/download/v1.0.0/SHA256SUMS.txt.sig';
      const origFetch = global.fetch;
      let serveSig = validSig;

      global.fetch = async (reqUrl) => ({
        ok: true,
        status: 200,
        url: reqUrl === checksumUrl
          ? 'https://objects.githubusercontent.com/assets/SHA256SUMS.txt'
          : 'https://objects.githubusercontent.com/assets/SHA256SUMS.txt.sig',
        headers: { get: () => null },
        text: async () => (reqUrl === checksumUrl ? checksumsText : serveSig)
      });

      try {
        // Missing signature fails closed
        await assert.rejects(
          () => mainMod.fetchExpectedSha256FromChecksumsUrl(checksumUrl, 'Fuin-1.0.0.dmg', { publicKeyPem }),
          /signature-missing/
        );

        // Tampered signature fails closed
        serveSig = 'fuin-ed25519-v1\n' + Buffer.alloc(64, 7).toString('base64') + '\n';
        await assert.rejects(
          () => mainMod.fetchExpectedSha256FromChecksumsUrl(checksumUrl, 'Fuin-1.0.0.dmg', { publicKeyPem, checksumSigUrl }),
          /signature-invalid|signature-mismatch/
        );

        // Valid signature succeeds and returns expected SHA-256
        serveSig = validSig;
        const resolved = await mainMod.fetchExpectedSha256FromChecksumsUrl(checksumUrl, 'Fuin-1.0.0.dmg', {
          publicKeyPem,
          checksumSigUrl
        });
        assert.strictEqual(resolved, expectedHash);
      } finally {
        global.fetch = origFetch;
      }

      // updateManager finds SHA256SUMS.txt.sig from trusted GitHub release only
      const trustedSigAsset = updateManager.findChecksumsSigAsset({
        assets: [
          { name: 'SHA256SUMS.txt', browser_download_url: checksumUrl },
          { name: 'SHA256SUMS.txt.sig', browser_download_url: checksumSigUrl }
        ]
      });
      assert.strictEqual(trustedSigAsset?.browser_download_url, checksumSigUrl);

      const evilSigAsset = updateManager.findChecksumsSigAsset({
        assets: [{ name: 'SHA256SUMS.txt.sig', browser_download_url: 'https://evil.example/SHA256SUMS.txt.sig' }]
      });
      assert.strictEqual(evilSigAsset, null);
    });

    await runTest('7. Hybrid Ed25519 + ML-DSA-65 release signing, tamper/downgrade rejection & encrypted bundle protection', async () => {
      assert.strictEqual(releaseSignature.supportsNativeMlDsa65(), true, 'Runtime must support native ML-DSA-65');

      const bundle = releaseSignature.generateHybridReleaseKeypair();
      const otherBundle = releaseSignature.generateHybridReleaseKeypair();
      const pubBundle = {
        ed25519PublicKeyPem: bundle.ed25519PublicKeyPem,
        mldsa65PublicKeyPem: bundle.mldsa65PublicKeyPem
      };
      const privBundle = {
        ed25519PrivateKeyPem: bundle.ed25519PrivateKeyPem,
        mldsa65PrivateKeyPem: bundle.mldsa65PrivateKeyPem
      };

      assert.strictEqual(releaseSignature.isReleaseSignatureEnforced(pubBundle), true);
      assert.strictEqual(releaseSignature.isReleaseSignatureEnforced({ ed25519PublicKeyPem: '', mldsa65PublicKeyPem: '' }), false);
      assert.strictEqual(releaseSignature.isReleaseSignatureEnforced({ ed25519PublicKeyPem: bundle.ed25519PublicKeyPem, mldsa65PublicKeyPem: '' }), true);

      const checksumsText = `${'a'.repeat(64)}  Fuin-1.0.0-beta.13-arm64.dmg\n`;
      const sigText = releaseSignature.signChecksumsBuffer(checksumsText, privBundle);
      assert.ok(sigText.startsWith('fuin-hybrid-pqc-v1\n'), 'Hybrid signature envelope must have fuin-hybrid-pqc-v1 header');
      assert.ok(Buffer.byteLength(sigText, 'utf8') > 4096, 'Hybrid Ed25519 + ML-DSA-65 envelope exceeds 4 KB');

      assert.deepStrictEqual(
        releaseSignature.verifyChecksumsSignature(checksumsText, sigText, pubBundle),
        { valid: true, mode: 'hybrid-ed25519-mldsa65' }
      );

      // Tampered checksums must fail
      const tamperedChecksums = `${'b'.repeat(64)}  Fuin-1.0.0-beta.13-arm64.dmg\n`;
      const tamperedRes = releaseSignature.verifyChecksumsSignature(tamperedChecksums, sigText, pubBundle);
      assert.strictEqual(tamperedRes.valid, false);

      // Valid Ed25519 + tampered ML-DSA-65 must fail
      const lines = sigText.trim().split('\n');
      const otherSigText = releaseSignature.signChecksumsBuffer(checksumsText, {
        ed25519PrivateKeyPem: otherBundle.ed25519PrivateKeyPem,
        mldsa65PrivateKeyPem: otherBundle.mldsa65PrivateKeyPem
      });
      const otherLines = otherSigText.trim().split('\n');
      const badPqEnvelope = `${lines[0]}\n${lines[1]}\n${otherLines[2]}\n`;
      assert.deepStrictEqual(
        releaseSignature.verifyChecksumsSignature(checksumsText, badPqEnvelope, pubBundle),
        { valid: false, reason: 'mldsa65-signature-mismatch' }
      );

      // Tampered Ed25519 + valid ML-DSA-65 must fail
      const badEdEnvelope = `${lines[0]}\n${otherLines[1]}\n${lines[2]}\n`;
      assert.deepStrictEqual(
        releaseSignature.verifyChecksumsSignature(checksumsText, badEdEnvelope, pubBundle),
        { valid: false, reason: 'ed25519-signature-mismatch' }
      );

      // Downgrade attack: legacy Ed25519-only signature against hybrid public keys must fail
      const legacySig = releaseSignature.signChecksumsBuffer(checksumsText, bundle.ed25519PrivateKeyPem);
      assert.deepStrictEqual(
        releaseSignature.verifyChecksumsSignature(checksumsText, legacySig, pubBundle),
        { valid: false, reason: 'downgrade-rejected' }
      );

      // Incomplete pinned public key bundle must fail closed
      assert.deepStrictEqual(
        releaseSignature.verifyChecksumsSignature(checksumsText, sigText, {
          ed25519PublicKeyPem: bundle.ed25519PublicKeyPem,
          mldsa65PublicKeyPem: ''
        }),
        { valid: false, reason: 'hybrid-public-key-incomplete' }
      );

      // Encrypted hybrid key bundle roundtrip + wrong passphrase rejection
      const encBundleJson = await releaseSignature.encryptReleaseKeyBundleForDisk(privBundle, 'StrongHybridPass!2026');
      const parsedBundle = JSON.parse(encBundleJson);
      assert.strictEqual(parsedBundle.format, 'fuin-release-key-v2');
      assert.strictEqual(parsedBundle.kdf, 'argon2id-128m-4t-1p');
      assert.strictEqual(parsedBundle.cipher, 'aes-256-gcm');

      const decryptedBundle = await releaseSignature.decryptReleaseKeyBundleFromDisk(encBundleJson, 'StrongHybridPass!2026');
      assert.deepStrictEqual(decryptedBundle, privBundle);
      await assert.rejects(
        () => releaseSignature.decryptReleaseKeyBundleFromDisk(encBundleJson, 'WrongHybridPass!2026')
      );

      // parsePublicKeyInput supports both hybrid JSON and legacy PEM
      assert.deepStrictEqual(
        signReleaseCli.parsePublicKeyInput(JSON.stringify(pubBundle)),
        pubBundle
      );
      assert.strictEqual(
        signReleaseCli.parsePublicKeyInput(bundle.ed25519PublicKeyPem),
        bundle.ed25519PublicKeyPem
      );
    });

    await runTest('8. fetchExpectedSha256FromChecksumsUrl enforces hybrid Ed25519 + ML-DSA-65 signature (>4KB) & exposes crypto-info', async () => {
      const bundle = releaseSignature.generateHybridReleaseKeypair();
      const publicKeys = {
        ed25519PublicKeyPem: bundle.ed25519PublicKeyPem,
        mldsa65PublicKeyPem: bundle.mldsa65PublicKeyPem
      };
      const privateKeys = {
        ed25519PrivateKeyPem: bundle.ed25519PrivateKeyPem,
        mldsa65PrivateKeyPem: bundle.mldsa65PrivateKeyPem
      };

      const expectedHash = crypto.createHash('sha256').update('FUIN-HYBRID-SIGNED-BINARY').digest('hex');
      const checksumsText = `${expectedHash}  Fuin-1.0.0.dmg\n`;
      const validHybridSig = releaseSignature.signChecksumsBuffer(checksumsText, privateKeys);
      const legacySig = releaseSignature.signChecksumsBuffer(checksumsText, bundle.ed25519PrivateKeyPem);

      const otherBundle = releaseSignature.generateHybridReleaseKeypair();
      const otherHybridSig = releaseSignature.signChecksumsBuffer(checksumsText, {
        ed25519PrivateKeyPem: otherBundle.ed25519PrivateKeyPem,
        mldsa65PrivateKeyPem: otherBundle.mldsa65PrivateKeyPem
      });
      const validLines = validHybridSig.trim().split('\n');
      const otherLines = otherHybridSig.trim().split('\n');
      const tamperedPqSig = `${validLines[0]}\n${validLines[1]}\n${otherLines[2]}\n`;

      const checksumUrl = 'https://github.com/Sombooo/Fuin/releases/download/v1.0.0/SHA256SUMS.txt';
      const checksumSigUrl = 'https://github.com/Sombooo/Fuin/releases/download/v1.0.0/SHA256SUMS.txt.sig';
      const origFetch = global.fetch;
      let serveSig = validHybridSig;

      global.fetch = async (reqUrl) => ({
        ok: true,
        status: 200,
        url: reqUrl === checksumUrl
          ? 'https://objects.githubusercontent.com/assets/SHA256SUMS.txt'
          : 'https://objects.githubusercontent.com/assets/SHA256SUMS.txt.sig',
        headers: { get: () => null },
        text: async () => (reqUrl === checksumUrl ? checksumsText : serveSig)
      });

      try {
        // Missing signature fails closed
        await assert.rejects(
          () => mainMod.fetchExpectedSha256FromChecksumsUrl(checksumUrl, 'Fuin-1.0.0.dmg', { publicKeys }),
          /signature-missing/
        );

        // Downgrade to Ed25519-only fails closed
        serveSig = legacySig;
        await assert.rejects(
          () => mainMod.fetchExpectedSha256FromChecksumsUrl(checksumUrl, 'Fuin-1.0.0.dmg', { publicKeys, checksumSigUrl }),
          /downgrade-rejected/
        );

        // Tampered ML-DSA-65 fails closed
        serveSig = tamperedPqSig;
        await assert.rejects(
          () => mainMod.fetchExpectedSha256FromChecksumsUrl(checksumUrl, 'Fuin-1.0.0.dmg', { publicKeys, checksumSigUrl }),
          /mldsa65-signature-mismatch/
        );

        // Valid hybrid signature (>4KB envelope) succeeds and returns expected SHA-256
        serveSig = validHybridSig;
        const resolved = await mainMod.fetchExpectedSha256FromChecksumsUrl(checksumUrl, 'Fuin-1.0.0.dmg', {
          publicKeys,
          checksumSigUrl
        });
        assert.strictEqual(resolved, expectedHash);
      } finally {
        global.fetch = origFetch;
      }

      const cryptoInfo = await mainHandlers['crypto-info'](trustedEvent);
      assert.strictEqual(cryptoInfo.postQuantumNative, true);
      assert.strictEqual(cryptoInfo.releaseSigMode, 'Ed25519 + ML-DSA-65');
      assert.strictEqual(cryptoInfo.releaseSigEnforced, true);
    });
  } finally {
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
  }

  console.log(`\nSummary: ${passes} passed, ${failures} failed.`);
  if (failures > 0) process.exit(1);
})();
