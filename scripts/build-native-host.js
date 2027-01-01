#!/usr/bin/env node
'use strict';

/**
 * Build standalone zero-dependency Rust Native Messaging Host binary.
 * Outputs: native-host/bin/fuin-native-host (or .exe on Windows)
 */

const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const SRC = path.join(ROOT, 'native-host', 'fuin-native-host.rs');
const OUT_DIR = path.join(ROOT, 'native-host', 'bin');
const BIN_NAME = process.platform === 'win32' ? 'fuin-native-host.exe' : 'fuin-native-host';
const OUT_PATH = path.join(OUT_DIR, BIN_NAME);

function buildNativeHost() {
  if (!fs.existsSync(SRC)) {
    throw new Error(`Missing Rust source: ${SRC}`);
  }
  let rustcVer;
  try {
    rustcVer = execFileSync('rustc', ['--version'], { encoding: 'utf8' }).trim();
  } catch (err) {
    throw new Error(`rustc is required to build fuin-native-host (install Rust via rustup): ${err.message}`);
  }
  console.log(`[build-native-host] Using ${rustcVer}`);
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const args = ['-O', '-C', 'strip=symbols', SRC, '-o', OUT_PATH];
  console.log(`[build-native-host] rustc ${args.join(' ')}`);
  execFileSync('rustc', args, { stdio: 'inherit', cwd: ROOT });
  if (process.platform !== 'win32') {
    fs.chmodSync(OUT_PATH, 0o700);
  }
  const stat = fs.statSync(OUT_PATH);
  console.log(`[build-native-host] Built ${OUT_PATH} (${stat.size} bytes)`);
  return OUT_PATH;
}

if (require.main === module) {
  try {
    buildNativeHost();
  } catch (err) {
    console.error(`[build-native-host] FAILED: ${err.message}`);
    process.exit(1);
  }
}

module.exports = { buildNativeHost, OUT_PATH, BIN_NAME };
