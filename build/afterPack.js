'use strict';

const { execFileSync } = require('child_process');
const path = require('path');
const { flipFuses, FuseVersion, FuseV1Options } = require('@electron/fuses');

function resolveElectronBinaryPath(context) {
  const { appOutDir, electronPlatformName, packager } = context;
  const productFilename = packager.appInfo.productFilename;
  if (electronPlatformName === 'darwin' || electronPlatformName === 'mas') {
    return path.join(appOutDir, `${productFilename}.app`);
  }
  if (electronPlatformName === 'win32') {
    return path.join(appOutDir, `${productFilename}.exe`);
  }
  return path.join(appOutDir, packager.executableName || productFilename.toLowerCase());
}

function getElectronFuseConfig() {
  return {
    version: FuseVersion.V1,
    // Standalone zero-dependency Rust fuin-native-host binary replaces
    // ELECTRON_RUN_AS_NODE=1 wrapper, so RunAsNode is permanently disabled.
    [FuseV1Options.RunAsNode]: false,
    [FuseV1Options.EnableCookieEncryption]: true,
    [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,
    [FuseV1Options.EnableNodeCliInspectArguments]: false,
    [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: true,
    [FuseV1Options.OnlyLoadAppFromAsar]: true,
  };
}

exports.default = async function (context) {
  const fs = require('fs');
  const binName = context.electronPlatformName === 'win32' ? 'fuin-native-host.exe' : 'fuin-native-host';
  const expectedHostBin = path.join(__dirname, '..', 'native-host', 'bin', binName);
  if (!fs.existsSync(expectedHostBin)) {
    throw new Error(
      `[afterPack] Missing standalone Rust native host binary for ${context.electronPlatformName}: ${expectedHostBin}. ` +
      'Run `node scripts/build-native-host.js` before packaging because FuseV1Options.RunAsNode is false.'
    );
  }
  const electronBinaryPath = resolveElectronBinaryPath(context);
  console.log(`[afterPack] Flipping Electron fuses on: ${electronBinaryPath}`);
  await flipFuses(electronBinaryPath, {
    ...getElectronFuseConfig(),
    resetAdHocDarwinSignature: false,
  });
  console.log('[afterPack] Electron fuses successfully applied.');

  // On macOS, flipFuses mutates the binary, so ad-hoc codesign MUST run AFTER flipFuses.
  if (context.electronPlatformName === 'darwin') {
    console.log(`[afterPack] Applying ad-hoc code signature to: ${electronBinaryPath}`);
    try {
      execFileSync('codesign', ['--force', '--deep', '--sign', '-', electronBinaryPath], { stdio: 'inherit' });
      console.log('[afterPack] Ad-hoc signature successfully applied.');
    } catch (err) {
      console.error('[afterPack] Failed to apply ad-hoc signature:', err);
      throw err;
    }
  }
};

exports.resolveElectronBinaryPath = resolveElectronBinaryPath;
exports.getElectronFuseConfig = getElectronFuseConfig;
