#!/usr/bin/env node
'use strict';

/**
 * FUIN — Deterministic Browser Extension ZIP Builder
 *
 * Packages `browser-extension/` into:
 *   - fuin-extension-firefox.zip (full manifest with background.scripts & browser_specific_settings)
 *   - fuin-extension-chrome.zip  (Chrome Web Store MV3 clean: strips background.scripts & browser_specific_settings)
 *   - fuin-extension.zip         (unified archive matching fuin-extension-firefox.zip)
 *
 * Excludes non-runtime files such as README.md and OS metadata (.DS_Store).
 */

const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const ROOT_DIR = path.resolve(__dirname, '..');
const EXT_DIR = path.join(ROOT_DIR, 'browser-extension');

const EXTENSION_ASSETS = [
  'background.js',
  'content.js',
  'passkey-bridge.js',
  'popup.html',
  'popup.js',
  'icons/icon16.png',
  'icons/icon32.png',
  'icons/icon48.png',
  'icons/icon128.png',
];

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Builds a standard ZIP buffer from `{ name, data }[]` entries using DEFLATE compression.
 */
function createZipBuffer(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const rawBuf = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data, 'utf8');
    const compressedBuf = zlib.deflateRawSync(rawBuf, { level: 9 });
    const useStore = compressedBuf.length >= rawBuf.length;
    const payload = useStore ? rawBuf : compressedBuf;
    const method = useStore ? 0 : 8;
    const crc = crc32(rawBuf);

    // Local file header (30 bytes + filename)
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);           // version needed
    lfh.writeUInt16LE(0x0800, 6);       // UTF-8 filename flag
    lfh.writeUInt16LE(method, 8);       // compression method
    lfh.writeUInt16LE(0, 10);           // mod time
    lfh.writeUInt16LE(0x5421, 12);      // mod date (fixed deterministic)
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(payload.length, 18);
    lfh.writeUInt32LE(rawBuf.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);           // extra length

    localParts.push(lfh, nameBuf, payload);

    // Central directory header (46 bytes + filename)
    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4);           // version made by
    cdh.writeUInt16LE(20, 6);           // version needed
    cdh.writeUInt16LE(0x0800, 8);       // UTF-8 filename flag
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(0, 12);
    cdh.writeUInt16LE(0x5421, 14);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(payload.length, 20);
    cdh.writeUInt32LE(rawBuf.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30);           // extra len
    cdh.writeUInt16LE(0, 32);           // comment len
    cdh.writeUInt16LE(0, 34);           // disk start
    cdh.writeUInt16LE(0, 36);           // internal attrs
    cdh.writeUInt32LE(0, 38);           // external attrs
    cdh.writeUInt32LE(offset, 42);

    centralParts.push(cdh, nameBuf);
    offset += lfh.length + nameBuf.length + payload.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDir, eocd]);
}

function buildChromeManifest(rawManifestText) {
  const manifest = JSON.parse(rawManifestText);
  if (manifest.background && typeof manifest.background === 'object') {
    delete manifest.background.scripts;
  }
  delete manifest.browser_specific_settings;
  return Buffer.from(JSON.stringify(manifest, null, 2) + '\n', 'utf8');
}

function buildExtensionZips() {
  const rawManifestBuf = fs.readFileSync(path.join(EXT_DIR, 'manifest.json'));
  const chromeManifestBuf = buildChromeManifest(rawManifestBuf.toString('utf8'));

  const commonEntries = EXTENSION_ASSETS.map((relPath) => ({
    name: relPath,
    data: fs.readFileSync(path.join(EXT_DIR, relPath)),
  }));

  const firefoxZipBuf = createZipBuffer([
    { name: 'manifest.json', data: rawManifestBuf },
    ...commonEntries,
  ]);

  const chromeZipBuf = createZipBuffer([
    { name: 'manifest.json', data: chromeManifestBuf },
    ...commonEntries,
  ]);

  fs.writeFileSync(path.join(ROOT_DIR, 'fuin-extension-firefox.zip'), firefoxZipBuf);
  fs.writeFileSync(path.join(ROOT_DIR, 'fuin-extension-chrome.zip'), chromeZipBuf);
  fs.writeFileSync(path.join(ROOT_DIR, 'fuin-extension.zip'), firefoxZipBuf);

  return {
    firefoxBytes: firefoxZipBuf.length,
    chromeBytes: chromeZipBuf.length,
    filesCount: commonEntries.length + 1,
  };
}

if (require.main === module) {
  const res = buildExtensionZips();
  console.log(`Built extension ZIPs (${res.filesCount} entries each): firefox=${res.firefoxBytes}B, chrome=${res.chromeBytes}B`);
}

module.exports = { buildExtensionZips, buildChromeManifest, createZipBuffer, EXTENSION_ASSETS };
