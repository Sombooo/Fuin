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
    // ARCHITECTURAL INVARIANT: RunAsNode MUST remain true while main/extensionBridge.js
    // launches resources/native-host/host.js via ELECTRON_RUN_AS_NODE=1 (fuin-host.sh/.bat)
    // for Chrome/Edge/Firefox Native Messaging on machines without a system Node.js runtime.
    // Flip to false only after native-host/host.js is replaced with a standalone compiled binary.
    [FuseV1Options.RunAsNode]: true,
    [FuseV1Options.EnableCookieEncryption]: true,
    [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,
    [FuseV1Options.EnableNodeCliInspectArguments]: false,
    [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: true,
    [FuseV1Options.OnlyLoadAppFromAsar]: true,
  };
}

exports.default = async function (context) {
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
