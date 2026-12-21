'use strict';

/**
 * FUIN - Signed In-App Update Verification, Download & Launch Manager
 * Extracted from main.js (zero behavioral change).
 */

const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const defaultReleaseSignature = require('../services/releaseSignature.js');

const MAX_CHECKSUMS_FILE_BYTES = 64 * 1024;
const MAX_CHECKSUMS_SIG_BYTES = 16 * 1024;
const CHECKSUM_FETCH_TIMEOUT_MS = 8000;

function isValidSha256Hex(v) {
  return typeof v === 'string' && /^[0-9a-f]{64}$/i.test(v.trim());
}

function isTrustedUpdateRedirectUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return false;
  let finalUrl;
  try {
    finalUrl = new URL(rawUrl.trim());
  } catch {
    return false;
  }
  if (finalUrl.protocol !== 'https:' || finalUrl.username || finalUrl.password) {
    return false;
  }
  return (
    finalUrl.hostname === 'github.com' ||
    finalUrl.hostname.endsWith('.github.com') ||
    finalUrl.hostname === 'githubusercontent.com' ||
    finalUrl.hostname.endsWith('.githubusercontent.com') ||
    finalUrl.hostname.endsWith('.amazonaws.com') ||
    finalUrl.hostname.endsWith('.blob.core.windows.net')
  );
}

function normalizeUpdateAssetName(name) {
  const normalizedPath = String(name || '').trim().replace(/\\/g, '/');
  return path.basename(normalizedPath).toLowerCase().replace(/[\s.]+/g, '.');
}

function parseSha256FromChecksumsText(text, targetFilename) {
  if (typeof text !== 'string' || !text.trim() || typeof targetFilename !== 'string' || !targetFilename.trim()) {
    return null;
  }
  const targetBase = path.basename(targetFilename.trim().replace(/\\/g, '/')).toLowerCase();
  const targetNorm = normalizeUpdateAssetName(targetFilename);
  const lines = text.split(/\r?\n/);

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    // Standard shasum / sha256sum format: "<64-hex>  [*]filename"
    const stdMatch = line.match(/^([0-9a-f]{64})[ \t]+(\S.*)$/i);
    if (stdMatch) {
      const hash = stdMatch[1].toLowerCase();
      const rawName = stdMatch[2].startsWith('*') ? stdMatch[2].slice(1) : stdMatch[2];
      const entryName = rawName.trim().replace(/^["'`]|["'`]$/g, '').replace(/\\/g, '/');
      const entryBase = path.basename(entryName).toLowerCase();
      if (entryBase === targetBase || normalizeUpdateAssetName(entryBase) === targetNorm) {
        return hash;
      }
      continue;
    }

    // BSD shasum format: "SHA256 (filename) = <64-hex>"
    const bsdPrefix = line.match(/^SHA-?256[ \t]*\(/i);
    if (bsdPrefix) {
      const closeIdx = line.lastIndexOf(')');
      if (closeIdx > bsdPrefix[0].length) {
        const tailMatch = line.slice(closeIdx + 1).match(/^[ \t]*=[ \t]*([0-9a-f]{64})$/i);
        if (tailMatch) {
          const entryName = line.slice(bsdPrefix[0].length, closeIdx).trim().replace(/\\/g, '/');
          const hash = tailMatch[1].toLowerCase();
          const entryBase = path.basename(entryName).toLowerCase();
          if (entryBase === targetBase || normalizeUpdateAssetName(entryBase) === targetNorm) {
            return hash;
          }
        }
      }
    }
  }
  return null;
}

async function fetchBoundedGitHubReleaseAssetBytes(assetUrl, maxBytes, label = 'checksum') {
  if (!assetUrl || typeof assetUrl !== 'string') {
    throw new Error(`Invalid ${label} URL`);
  }
  let parsedUrl;
  try {
    parsedUrl = new URL(assetUrl.trim());
  } catch {
    throw new Error(`Malformed ${label} URL`);
  }
  if (
    parsedUrl.protocol !== 'https:' ||
    parsedUrl.username ||
    parsedUrl.password ||
    parsedUrl.hostname !== 'github.com' ||
    !parsedUrl.pathname.startsWith('/Sombooo/Fuin/releases/download/')
  ) {
    throw new Error(`Unauthorized ${label} source`);
  }

  const controller = new AbortController();
  const timer = setTimeout(() => {
    try { controller.abort(); } catch {}
  }, CHECKSUM_FETCH_TIMEOUT_MS);

  try {
    const res = await fetch(parsedUrl.href, {
      signal: controller.signal,
      headers: { 'User-Agent': 'Fuin-Desktop-Updater' }
    });
    if (!res.ok) {
      throw new Error(`${label} HTTP error ${res.status}`);
    }
    if (!isTrustedUpdateRedirectUrl(res.url)) {
      throw new Error(`Untrusted redirect host during ${label} download`);
    }

    const sizeLabel = label === 'checksum' ? 'Checksums file' : label;
    const declaredBytes = parseInt(res.headers?.get?.('content-length') || '0', 10);
    if (declaredBytes > maxBytes) {
      throw new Error(`${sizeLabel} exceeds maximum allowed size`);
    }

    if (res.body && typeof res.body.getReader === 'function') {
      const reader = res.body.getReader();
      const chunks = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const chunkBuf = Buffer.from(value);
        total += chunkBuf.length;
        if (total > maxBytes) {
          try { await reader.cancel(); } catch {}
          throw new Error(`${sizeLabel} exceeds maximum allowed size`);
        }
        chunks.push(chunkBuf);
      }
      return Buffer.concat(chunks, total);
    }

    const text = await res.text();
    const buf = Buffer.from(text, 'utf8');
    if (buf.length > maxBytes) {
      throw new Error(`${sizeLabel} exceeds maximum allowed size`);
    }
    return buf;
  } finally {
    clearTimeout(timer);
  }
}

async function fetchExpectedSha256FromChecksumsUrl(checksumUrl, safeFilename, opts = {}, injectedReleaseSignature = null) {
  const releaseSignature = injectedReleaseSignature || defaultReleaseSignature;
  const checksumsBuf = await fetchBoundedGitHubReleaseAssetBytes(checksumUrl, MAX_CHECKSUMS_FILE_BYTES, 'checksum');
  const effectivePubKeys = (opts && opts.publicKeys && typeof opts.publicKeys === 'object')
    ? opts.publicKeys
    : (opts && typeof opts.publicKeyPem === 'string'
      ? opts.publicKeyPem
      : releaseSignature.getPinnedReleasePublicKeys());

  if (releaseSignature.isReleaseSignatureEnforced(effectivePubKeys)) {
    const sigUrl = opts && opts.checksumSigUrl;
    if (!sigUrl || typeof sigUrl !== 'string') {
      throw new Error('Release checksum signature is required (signature-missing)');
    }
    const sigBuf = await fetchBoundedGitHubReleaseAssetBytes(sigUrl, MAX_CHECKSUMS_SIG_BYTES, 'checksum signature');
    const ver = releaseSignature.verifyChecksumsSignature(checksumsBuf, sigBuf.toString('utf8'), effectivePubKeys);
    if (!ver.valid) {
      throw new Error(`Release checksum signature verification failed (${ver.reason})`);
    }
  }

  return parseSha256FromChecksumsText(checksumsBuf.toString('utf8'), safeFilename);
}

function registerUpdaterIpc({
  ipcMain,
  app,
  shell,
  assertTrustedIpcSender,
  ensurePrivateUserDataDir,
  releaseSignature = defaultReleaseSignature,
}) {
  const _verifiedUpdateDownloads = new Map();

  function getPrivateUpdatesDir() {
    const userDataDir = app.getPath('userData');
    ensurePrivateUserDataDir(userDataDir);
    const updatesDir = path.join(userDataDir, 'updates');
    ensurePrivateUserDataDir(updatesDir);
    return updatesDir;
  }

  ipcMain.handle('download-update', async (event, { url, filename, expectedSha256, checksumUrl, checksumSigUrl } = {}) => {
    assertTrustedIpcSender(event);
    if (!url || typeof url !== 'string') throw new Error('Invalid download URL');
    let parsedUrl;
    try {
      parsedUrl = new URL(url);
    } catch {
      throw new Error('Malformed download URL');
    }
    if (
      parsedUrl.protocol !== 'https:' ||
      parsedUrl.username ||
      parsedUrl.password ||
      parsedUrl.hostname !== 'github.com' ||
      !parsedUrl.pathname.startsWith('/Sombooo/Fuin/releases/download/')
    ) {
      throw new Error('Unauthorized download source');
    }

    const safeFilename = path.basename(filename || '').replace(/[^a-zA-Z0-9_.-]/g, '');
    if (!safeFilename || safeFilename !== filename) {
      throw new Error('Invalid download filename');
    }
    const validExts = ['.dmg', '.zip', '.exe', '.appimage', '.deb', '.rpm', '.tar.gz'];
    if (!validExts.some(ext => safeFilename.toLowerCase().endsWith(ext))) {
      throw new Error('Unsupported installer format');
    }

    if (expectedSha256 !== undefined && expectedSha256 !== null && expectedSha256 !== '') {
      if (!isValidSha256Hex(expectedSha256)) {
        throw new Error('Invalid SHA-256 checksum format');
      }
    }

    let resolvedExpectedSha256 = null;
    if (releaseSignature.isReleaseSignatureEnforced()) {
      if (!checksumUrl || !checksumSigUrl) {
        return {
          success: false,
          verified: false,
          error: 'signature-missing'
        };
      }
      resolvedExpectedSha256 = await fetchExpectedSha256FromChecksumsUrl(checksumUrl, safeFilename, {
        checksumSigUrl
      }, releaseSignature);
      if (expectedSha256 !== undefined && expectedSha256 !== null && expectedSha256 !== '') {
        if (resolvedExpectedSha256) {
          const callerBuf = Buffer.from(expectedSha256.trim().toLowerCase(), 'utf8');
          const signedBuf = Buffer.from(resolvedExpectedSha256, 'utf8');
          if (callerBuf.length !== signedBuf.length || !crypto.timingSafeEqual(callerBuf, signedBuf)) {
            throw new Error('Unsigned checksum does not match signed SHA256SUMS.txt');
          }
        }
      }
    } else if (expectedSha256 !== undefined && expectedSha256 !== null && expectedSha256 !== '') {
      resolvedExpectedSha256 = expectedSha256.trim().toLowerCase();
    } else if (checksumUrl !== undefined && checksumUrl !== null && checksumUrl !== '') {
      resolvedExpectedSha256 = await fetchExpectedSha256FromChecksumsUrl(checksumUrl, safeFilename, {
        checksumSigUrl
      }, releaseSignature);
    }

    // UPD-01: Fail CLOSED when expected SHA-256 cannot be resolved
    if (!resolvedExpectedSha256) {
      return {
        success: false,
        verified: false,
        error: 'sha256-missing'
      };
    }

    // UPD-02: Store update packages strictly inside private 0o700 userData/updates directory
    const updatesDir = getPrivateUpdatesDir();
    const destinationPath = path.join(updatesDir, safeFilename);

    const controller = new AbortController();
    const DOWNLOAD_INACTIVITY_MS = 60_000;
    let inactivityTimer = setTimeout(() => {
      try { controller.abort(new Error('Update download timed out')); } catch {}
    }, DOWNLOAD_INACTIVITY_MS);
    const resetInactivityTimer = () => {
      if (inactivityTimer) clearTimeout(inactivityTimer);
      inactivityTimer = setTimeout(() => {
        try { controller.abort(new Error('Update download timed out')); } catch {}
      }, DOWNLOAD_INACTIVITY_MS);
    };

    let res;
    try {
      res = await fetch(parsedUrl.href, {
        signal: controller.signal,
        headers: { 'User-Agent': 'Fuin-Desktop-Updater' }
      });
    } catch (err) {
      if (inactivityTimer) clearTimeout(inactivityTimer);
      throw err;
    }

    if (!res.ok) {
      if (inactivityTimer) clearTimeout(inactivityTimer);
      throw new Error(`Download HTTP error ${res.status}`);
    }

    if (!isTrustedUpdateRedirectUrl(res.url)) {
      if (inactivityTimer) clearTimeout(inactivityTimer);
      throw new Error('Untrusted redirect host during update download');
    }

    const totalBytes = parseInt(res.headers.get('content-length') || '0', 10);
    const MAX_UPDATE_SIZE = 300 * 1024 * 1024;
    if (totalBytes > MAX_UPDATE_SIZE) {
      if (inactivityTimer) clearTimeout(inactivityTimer);
      throw new Error('Update package exceeds maximum allowed size');
    }

    let receivedBytes = 0;
    const partPath = `${destinationPath}.${process.pid}.${Date.now()}.part`;
    const fileStream = fs.createWriteStream(partPath, { mode: 0o600 });
    let streamErr = null;
    fileStream.on('error', (err) => {
      streamErr = err;
      try { controller.abort(err); } catch {}
    });
    const hash = crypto.createHash('sha256');
    let actualSha256 = null;

    try {
      const reader = res.body.getReader();
      while (true) {
        if (streamErr) throw streamErr;
        const { done, value } = await reader.read();
        if (done) break;
        resetInactivityTimer();
        if (streamErr) throw streamErr;
        const chunkBuf = Buffer.from(value);
        receivedBytes += chunkBuf.length;
        if (receivedBytes > MAX_UPDATE_SIZE) {
          throw new Error('Downloaded file exceeded size limit');
        }
        hash.update(chunkBuf);
        fileStream.write(chunkBuf);

        const percent = totalBytes > 0 ? Math.round((receivedBytes / totalBytes) * 100) : 0;
        try {
          event.sender.send('update-download-progress', {
            percent,
            received: receivedBytes,
            total: totalBytes
          });
        } catch {}
      }

      if (streamErr) throw streamErr;
      await new Promise((resolve, reject) => {
        fileStream.end((err) => {
          if (err || streamErr) reject(err || streamErr);
          else resolve();
        });
      });

      if (receivedBytes <= 0 || (totalBytes > 0 && receivedBytes !== totalBytes)) {
        throw new Error('Incomplete update download');
      }

      actualSha256 = hash.digest('hex').toLowerCase();
      if (!resolvedExpectedSha256) {
        try { if (fs.existsSync(partPath)) fs.unlinkSync(partPath); } catch {}
        return {
          success: false,
          verified: false,
          error: 'sha256-missing'
        };
      }

      const actualBuf = Buffer.from(actualSha256, 'utf8');
      const expectedBuf = Buffer.from(resolvedExpectedSha256, 'utf8');
      if (actualBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(actualBuf, expectedBuf)) {
        throw new Error('SHA-256 integrity verification failed');
      }

      if (process.platform === 'darwin' && fs.existsSync(destinationPath)) {
        try {
          require('child_process').execFileSync('hdiutil', ['detach', destinationPath], { stdio: 'ignore', timeout: 5000 });
        } catch {}
      }

      if (process.platform !== 'win32') {
        try { fs.chmodSync(partPath, 0o600); } catch {}
      }
      fs.renameSync(partPath, destinationPath);
      if (process.platform !== 'win32') {
        try { fs.chmodSync(destinationPath, 0o600); } catch {}
      }

      const realDestPath = fs.realpathSync(destinationPath);
      _verifiedUpdateDownloads.set(realDestPath, {
        filePath: realDestPath,
        sha256: actualSha256,
        verifiedAt: Date.now()
      });
    } catch (err) {
      try { fileStream.destroy(); } catch {}
      try { if (fs.existsSync(partPath)) fs.unlinkSync(partPath); } catch {}
      throw err;
    } finally {
      if (inactivityTimer) {
        clearTimeout(inactivityTimer);
        inactivityTimer = null;
      }
    }

    return {
      success: true,
      filePath: destinationPath,
      sha256: actualSha256,
      verified: true
    };
  });

  ipcMain.handle('install-update', async (event, { filePath } = {}) => {
    assertTrustedIpcSender(event);
    if (!filePath || typeof filePath !== 'string') return false;
    const updatesDir = getPrivateUpdatesDir();
    const realUpdatesDir = fs.realpathSync(updatesDir);
    const resolvedPath = path.resolve(filePath);
    if (!resolvedPath.startsWith(updatesDir + path.sep) && !resolvedPath.startsWith(realUpdatesDir + path.sep)) {
      throw new Error('Unauthorized installer path');
    }
    if (!fs.existsSync(resolvedPath)) {
      throw new Error('Installer file not found');
    }
    const stat = fs.lstatSync(resolvedPath);
    if (!stat.isFile() || stat.isSymbolicLink()) throw new Error('Not a valid file');

    const realPath = fs.realpathSync(resolvedPath);
    if (!realPath.startsWith(realUpdatesDir + path.sep)) {
      throw new Error('Unauthorized installer path');
    }

    // UPD-01 & UPD-02: Require prior verified download record AND re-verify SHA-256 right before opening
    const verifiedRecord = _verifiedUpdateDownloads.get(realPath);
    if (!verifiedRecord || !isValidSha256Hex(verifiedRecord.sha256)) {
      throw new Error('Installer has not passed SHA-256 verification');
    }

    const currentSha256 = await new Promise((resolve, reject) => {
      const h = crypto.createHash('sha256');
      const stream = fs.createReadStream(realPath);
      stream.on('data', (chunk) => h.update(chunk));
      stream.on('end', () => resolve(h.digest('hex').toLowerCase()));
      stream.on('error', reject);
    });
    const actualBuf = Buffer.from(currentSha256, 'utf8');
    const expectedBuf = Buffer.from(verifiedRecord.sha256.toLowerCase(), 'utf8');
    if (actualBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(actualBuf, expectedBuf)) {
      _verifiedUpdateDownloads.delete(realPath);
      throw new Error('SHA-256 integrity verification failed before install');
    }

    const openError = await shell.openPath(realPath);
    if (openError) {
      throw new Error(openError);
    }
    return true;
  });
}

module.exports = {
  isValidSha256Hex,
  isTrustedUpdateRedirectUrl,
  normalizeUpdateAssetName,
  parseSha256FromChecksumsText,
  fetchBoundedGitHubReleaseAssetBytes,
  fetchExpectedSha256FromChecksumsUrl,
  registerUpdaterIpc,
};
