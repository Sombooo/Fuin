'use strict';

/**
 * FUIN — Electron Fuses & Modular Main Process Verification Suite
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { FuseVersion, FuseV1Options } = require('@electron/fuses');
const afterPack = require('../../build/afterPack.js');

const ROOT = path.resolve(__dirname, '..', '..');

let passes = 0;
let failures = 0;

function check(label, fn) {
  try {
    fn();
    console.log(`  ✓ [PASS] ${label}`);
    passes++;
  } catch (err) {
    console.error(`  ✗ [FAIL] ${label}: ${err.message}`);
    failures++;
  }
}

console.log('═══════════════════════════════════════════════════════════════════');
console.log('FUIN ELECTRON FUSES & MODULAR MAIN.JS VERIFICATION');
console.log('═══════════════════════════════════════════════════════════════════\n');

check('1. getElectronFuseConfig enforces all hardening fuses and documents RunAsNode', () => {
  const cfg = afterPack.getElectronFuseConfig();
  assert.strictEqual(cfg.version, FuseVersion.V1, 'Fuse version must be V1');
  assert.strictEqual(cfg[FuseV1Options.EnableNodeOptionsEnvironmentVariable], false);
  assert.strictEqual(cfg[FuseV1Options.EnableNodeCliInspectArguments], false);
  assert.strictEqual(cfg[FuseV1Options.EnableEmbeddedAsarIntegrityValidation], true);
  assert.strictEqual(cfg[FuseV1Options.OnlyLoadAppFromAsar], true);
  assert.strictEqual(cfg[FuseV1Options.EnableCookieEncryption], true);
  // Permanently disabled now that standalone Rust fuin-native-host binary is used
  assert.strictEqual(cfg[FuseV1Options.RunAsNode], false);
});

check('2. build/afterPack.js flips fuses BEFORE macOS ad-hoc codesign', () => {
  const src = fs.readFileSync(path.join(ROOT, 'build', 'afterPack.js'), 'utf8');
  const flipIdx = src.indexOf('await flipFuses(');
  const signIdx = src.indexOf("execFileSync('codesign'");
  assert.ok(flipIdx !== -1, 'afterPack.js must call flipFuses');
  assert.ok(signIdx !== -1, 'afterPack.js must call codesign on darwin');
  assert.ok(flipIdx < signIdx, 'flipFuses must execute BEFORE codesign so macOS signature remains valid');
});

check('3. resolveElectronBinaryPath maps darwin, win32, and linux targets accurately', () => {
  const ctx = (electronPlatformName) => ({
    appOutDir: '/out',
    electronPlatformName,
    packager: { executableName: 'fuin', appInfo: { productFilename: 'Fuin' } },
  });
  assert.strictEqual(afterPack.resolveElectronBinaryPath(ctx('darwin')), path.join('/out', 'Fuin.app'));
  assert.strictEqual(afterPack.resolveElectronBinaryPath(ctx('win32')), path.join('/out', 'Fuin.exe'));
  assert.strictEqual(afterPack.resolveElectronBinaryPath(ctx('linux')), path.join('/out', 'fuin'));
});

check('4. Modular main/* architecture keeps main.js concise and all 6 modules present', () => {
  const mainLines = fs.readFileSync(path.join(ROOT, 'main.js'), 'utf8').split('\n').length;
  assert.ok(mainLines < 1100, `Expected modular main.js < 1100 lines, got ${mainLines}`);

  const requiredModules = [
    'main/vaultStorage.js',
    'main/updater.js',
    'main/ipc/cryptoIpc.js',
    'main/ipc/lanSyncIpc.js',
    'main/ipc/sshPasskeyIpc.js',
    'main/ipc/fileKdbxIpc.js',
  ];
  for (const rel of requiredModules) {
    assert.ok(fs.existsSync(path.join(ROOT, rel)), `Missing modular file: ${rel}`);
  }
});

check('5. main.js preserves all 22 legacy module.exports symbols', () => {
  const src = fs.readFileSync(path.join(ROOT, 'main.js'), 'utf8');
  const exportStart = src.indexOf('module.exports = {');
  assert.ok(exportStart !== -1, 'main.js must export helper symbols');
  const exportBlock = src.slice(exportStart);
  const expectedSymbols = [
    'validateRecoveryPayload',
    'writeAndFsyncSync',
    'safeRenameSync',
    'cleanupOrphanRecoveryTransactions',
    'saveRecoveryPairSync',
    'backupFile',
    'loadBackupLog',
    'recoverZeroByteFile',
    'listVaultBackups',
    'KNOWN_EXTENSION_IDS',
    'autoInstallNativeMessagingHosts',
    'writeNativeHostManifest',
    'registerWindowsRegistryKey',
    'initLanSync',
    'getPairingManager',
    'getEphemeralLanServer',
    'getSavedSyncMode',
    'isValidSha256Hex',
    'isTrustedUpdateRedirectUrl',
    'parseSha256FromChecksumsText',
    'fetchExpectedSha256FromChecksumsUrl',
    'buildContextMenuTemplate',
  ];
  for (const sym of expectedSymbols) {
    assert.ok(exportBlock.includes(sym), `main.js module.exports missing symbol: ${sym}`);
  }
});

console.log(`\nSUMMARY: ${passes} PASSED, ${failures} FAILED`);
if (failures > 0) process.exit(1);
