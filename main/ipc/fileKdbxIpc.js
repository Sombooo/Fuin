'use strict';

/**
 * FUIN - File Dialogs & Bidirectional KDBX 4.0 Import/Export IPC Handlers
 * Extracted from main.js (zero behavioral change).
 */

const path = require('path');
const fs = require('fs');
const keyfileService = require('../../services/importers/keyfileService');
const onePuxImporter = require('../../services/importers/onePuxImporter');
const attachmentService = require('../../services/attachmentService');

function decodeImportedTextBuffer(buf) {
  if (!Buffer.isBuffer(buf) || buf.length === 0) return '';
  if (buf.length >= 3 && buf[0] === 0xEF && buf[1] === 0xBB && buf[2] === 0xBF) {
    return buf.subarray(3).toString('utf8');
  }
  if (buf.length >= 2 && buf[0] === 0xFF && buf[1] === 0xFE) {
    return buf.subarray(2).toString('utf16le');
  }
  if (buf.length >= 2 && buf[0] === 0xFE && buf[1] === 0xFF) {
    const swapped = Buffer.from(buf.subarray(2));
    for (let i = 0; i + 1 < swapped.length; i += 2) {
      const tmp = swapped[i];
      swapped[i] = swapped[i + 1];
      swapped[i + 1] = tmp;
    }
    return swapped.toString('utf16le');
  }

  // Heuristic for BOM-less UTF-16LE (often produced by Windows tools)
  const sampleLen = Math.min(buf.length - (buf.length % 2), 64);
  if (sampleLen >= 4) {
    let oddZero = 0;
    let evenZero = 0;
    for (let i = 0; i < sampleLen; i += 2) {
      if (buf[i] === 0) evenZero++;
      if (buf[i + 1] === 0) oddZero++;
    }
    if (oddZero > sampleLen / 4 && evenZero === 0) {
      return buf.toString('utf16le');
    }
  }

  const utf8Str = buf.toString('utf8');
  if (utf8Str.includes('\uFFFD')) {
    try {
      return new TextDecoder('windows-1254', { fatal: false }).decode(buf);
    } catch {
      return buf.toString('latin1');
    }
  }
  return utf8Str;
}

function readValidatedKeyfileBuffer(filePath) {
  const flags = fs.constants.O_RDONLY | (typeof fs.constants.O_NOFOLLOW === 'number' ? fs.constants.O_NOFOLLOW : 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) {
      throw new Error('invalid-keyfile');
    }
    if (stat.size === 0 || stat.size > keyfileService.MAX_KEYFILE_BYTES) {
      throw new Error('keyfile-size-limit');
    }
    return fs.readFileSync(fd);
  } finally {
    try { fs.closeSync(fd); } catch {}
  }
}

function registerFileKdbxIpc({
  ipcMain,
  dialog,
  kdbxService,
  assertTrustedIpcSender,
  writeAtomicSync,
  getMainWindow,
  getIsUnlocked,
  getPendingKdbxImportPath,
  setPendingKdbxImportPath,
}) {
  let _pendingKdbxKeyfilePath = null;

  function clearPendingKdbxKeyfile() {
    _pendingKdbxKeyfilePath = null;
  }
  // ── IPC: Dosya dialogları ─────────────────────────────────────────
  ipcMain.handle('export-file', async (event, { content, defaultName, filters }) => {
    assertTrustedIpcSender(event);
    if (typeof content !== 'string' || content.length > 100 * 1024 * 1024) return false;
    const { filePath } = await dialog.showSaveDialog(getMainWindow(), { defaultPath: defaultName, filters });
    if (filePath) {
      writeAtomicSync(filePath, content, { encoding: 'utf8', mode: 0o600 });
      return true;
    }
    return false;
  });

  ipcMain.handle('import-file', async (event, { filters }) => {
    assertTrustedIpcSender(event);
    const { filePaths } = await dialog.showOpenDialog(getMainWindow(), { filters, properties: ['openFile'] });
    if (filePaths?.[0]) {
      try {
        const stat = fs.lstatSync(filePaths[0]);
        if (!stat.isFile() || stat.isSymbolicLink()) return null;
        if (stat.size > 50 * 1024 * 1024) throw new Error('File exceeds maximum size limit');
        return decodeImportedTextBuffer(fs.readFileSync(filePaths[0]));
      } catch {
        return null;
      }
    }
    return null;
  });

  ipcMain.handle('import-1pux-file', async (event) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) throw new Error('Vault is locked');
    const { canceled, filePaths } = await dialog.showOpenDialog(getMainWindow(), {
      filters: [{ name: '1Password Export (.1pux)', extensions: ['1pux'] }],
      properties: ['openFile'],
    });
    if (canceled || !filePaths?.[0]) {
      return { ok: false, canceled: true };
    }
    const flags = fs.constants.O_RDONLY | (typeof fs.constants.O_NOFOLLOW === 'number' ? fs.constants.O_NOFOLLOW : 0);
    let fd = -1;
    let buf = null;
    try {
      fd = fs.openSync(filePaths[0], flags);
      const stat = fs.fstatSync(fd);
      if (!stat.isFile()) {
        return { ok: false, error: 'invalid-file' };
      }
      if (stat.size === 0 || stat.size > onePuxImporter.MAX_TOTAL_ARCHIVE_BYTES) {
        return { ok: false, error: 'file-size-limit' };
      }
      buf = fs.readFileSync(fd);
      const res = onePuxImporter.importOnePuxBuffer(buf);
      return {
        ok: true,
        format: res.format,
        entries: res.entries,
        categories: res.categories,
        count: res.count,
        skippedCount: res.skippedCount,
      };
    } catch (err) {
      return { ok: false, error: err && err.message ? err.message : 'import-failed' };
    } finally {
      if (fd !== -1) { try { fs.closeSync(fd); } catch {} }
      if (buf) buf.fill(0);
    }
  });

  // ── IPC: Çift Yönlü KDBX 4.0 (KeePass) İçe / Dışa Aktarım ──────────
  ipcMain.handle('kdbx-select-import-file', async (event) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) throw new Error('Vault is locked');
    const { canceled, filePaths } = await dialog.showOpenDialog(getMainWindow(), {
      filters: [{ name: 'KeePass Database (.kdbx)', extensions: ['kdbx'] }],
      properties: ['openFile'],
    });
    if (canceled || !filePaths?.[0]) {
      return { ok: false, canceled: true };
    }
    try {
      const selectedPath = filePaths[0];
      const stat = fs.lstatSync(selectedPath);
      if (!stat.isFile() || stat.isSymbolicLink()) {
        return { ok: false, error: 'invalid-file' };
      }
      if (stat.size > 50 * 1024 * 1024) {
        return { ok: false, error: 'file-too-large' };
      }
      setPendingKdbxImportPath(selectedPath);
      return { ok: true, fileName: path.basename(selectedPath) };
    } catch (err) {
      return { ok: false, error: err && err.message ? err.message : 'read-failed' };
    }
  });

  ipcMain.handle('kdbx-select-keyfile', async (event) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) throw new Error('Vault is locked');
    const { canceled, filePaths } = await dialog.showOpenDialog(getMainWindow(), {
      filters: [
        { name: 'KeyFile (.keyx, .key)', extensions: ['keyx', 'key'] },
        { name: 'All Files', extensions: ['*'] },
      ],
      properties: ['openFile'],
    });
    if (canceled || !filePaths?.[0]) {
      return { ok: false, canceled: true };
    }
    let parsed = null;
    let rawBuf = null;
    try {
      const selectedPath = filePaths[0];
      rawBuf = readValidatedKeyfileBuffer(selectedPath);
      parsed = keyfileService.parseKeyfileBuffer(rawBuf);
      _pendingKdbxKeyfilePath = selectedPath;
      return { ok: true, fileName: path.basename(selectedPath), hashHint: parsed.hashHint, format: parsed.format };
    } catch (err) {
      return { ok: false, error: err && err.message ? err.message : 'invalid-keyfile' };
    } finally {
      if (rawBuf) keyfileService.zeroBuffer(rawBuf);
      if (parsed && parsed.keyBytes) keyfileService.zeroBuffer(parsed.keyBytes);
    }
  });

  ipcMain.handle('kdbx-clear-keyfile', (event) => {
    assertTrustedIpcSender(event);
    clearPendingKdbxKeyfile();
    return true;
  });

  ipcMain.handle('keyfile-generate-and-save', async (event, { defaultName } = {}) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) throw new Error('Vault is locked');
    const safeName = attachmentService.sanitizeAttachmentName(
      (typeof defaultName === 'string' && defaultName.trim()) ? defaultName.trim() : 'fuin-keyfile.keyx'
    );
    const finalName = safeName.endsWith('.keyx') ? safeName : `${safeName}.keyx`;
    const { canceled, filePath } = await dialog.showSaveDialog(getMainWindow(), {
      defaultPath: finalName,
      filters: [{ name: 'KeePass KeyFile (.keyx)', extensions: ['keyx'] }],
    });
    if (canceled || !filePath) {
      return { ok: false, canceled: true };
    }
    const generated = keyfileService.generateKeyxXml();
    try {
      writeAtomicSync(filePath, generated.xml, { encoding: 'utf8', mode: 0o600 });
      _pendingKdbxKeyfilePath = filePath;
      return { ok: true, fileName: path.basename(filePath), hashHint: generated.hashHint };
    } finally {
      keyfileService.zeroBuffer(generated.keyBytes);
    }
  });

  ipcMain.handle('kdbx-decrypt-selected', async (event, { password } = {}) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) throw new Error('Vault is locked');
    const pendingPath = getPendingKdbxImportPath();
    if (!pendingPath) {
      return { ok: false, error: 'no-pending-file' };
    }
    const pw = typeof password === 'string' ? password : '';
    if (pw.length > 1024) {
      return { ok: false, error: 'invalid-password' };
    }
    if (!pw && !_pendingKdbxKeyfilePath) {
      return { ok: false, error: 'invalid-password' };
    }
    let keyFileBuf = null;
    try {
      const stat = fs.lstatSync(pendingPath);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 50 * 1024 * 1024) {
        setPendingKdbxImportPath(null);
        clearPendingKdbxKeyfile();
        return { ok: false, error: 'invalid-file' };
      }
      if (_pendingKdbxKeyfilePath) {
        keyFileBuf = readValidatedKeyfileBuffer(_pendingKdbxKeyfilePath);
      }
      const buf = fs.readFileSync(pendingPath);
      const res = await kdbxService.importKdbxBuffer(buf, pw, keyFileBuf ? { keyFileBuffer: keyFileBuf } : {});
      setPendingKdbxImportPath(null);
      clearPendingKdbxKeyfile();
      return { ok: true, format: 'kdbx', entries: res.entries, count: res.count, skippedCount: res.skippedCount };
    } catch (err) {
      const msg = err && err.message ? err.message : String(err);
      const code = /Unsupported KDBX version/i.test(msg) ? 'unsupported-version' : 'decrypt-failed';
      return { ok: false, error: code, message: msg };
    } finally {
      if (keyFileBuf) keyfileService.zeroBuffer(keyFileBuf);
    }
  });

  ipcMain.handle('kdbx-clear-pending-import', (event) => {
    assertTrustedIpcSender(event);
    setPendingKdbxImportPath(null);
    clearPendingKdbxKeyfile();
    return true;
  });

  ipcMain.handle('export-kdbx-file', async (event, { entries, password, defaultName } = {}) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) throw new Error('Vault is locked');
    if (!Array.isArray(entries)) throw new Error('Invalid entries array');
    const pw = typeof password === 'string' ? password : '';
    if (pw.length > 1024 || (!pw && !_pendingKdbxKeyfilePath)) {
      throw new Error('Invalid password');
    }
    const safeName = (typeof defaultName === 'string' && defaultName.trim())
      ? path.basename(defaultName.trim())
      : 'fuin-vault.kdbx';
    const { canceled, filePath } = await dialog.showSaveDialog(getMainWindow(), {
      defaultPath: safeName.endsWith('.kdbx') ? safeName : `${safeName}.kdbx`,
      filters: [{ name: 'KeePass Database (.kdbx)', extensions: ['kdbx'] }],
    });
    if (canceled || !filePath) {
      return { ok: false, canceled: true };
    }
    let keyFileBuf = null;
    try {
      if (_pendingKdbxKeyfilePath) {
        keyFileBuf = readValidatedKeyfileBuffer(_pendingKdbxKeyfilePath);
      }
      const kdbxBuf = await kdbxService.exportKdbxBuffer(
        entries,
        pw,
        keyFileBuf ? { keyFileBuffer: keyFileBuf } : {}
      );
      writeAtomicSync(filePath, kdbxBuf, { mode: 0o600 });
      clearPendingKdbxKeyfile();
      return { ok: true };
    } finally {
      if (keyFileBuf) keyfileService.zeroBuffer(keyFileBuf);
    }
  });

  // ── Encrypted File Attachments IPC (512 KB cap, O_NOFOLLOW, SHA-256 verified) ──
  ipcMain.handle('attachment-pick-file', async (event) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) throw new Error('Vault is locked');
    const { canceled, filePaths } = await dialog.showOpenDialog(getMainWindow(), {
      properties: ['openFile'],
    });
    if (canceled || !filePaths?.[0]) {
      return { ok: false, canceled: true };
    }
    const selectedPath = filePaths[0];
    const flags = fs.constants.O_RDONLY | (typeof fs.constants.O_NOFOLLOW === 'number' ? fs.constants.O_NOFOLLOW : 0);
    let fd = -1;
    let rawBuf = null;
    try {
      fd = fs.openSync(selectedPath, flags);
      const stat = fs.fstatSync(fd);
      if (!stat.isFile()) {
        return { ok: false, error: 'invalid-file' };
      }
      if (stat.size === 0) {
        return { ok: false, error: 'empty' };
      }
      if (stat.size > attachmentService.MAX_ATTACHMENT_BYTES) {
        return { ok: false, error: 'too-large' };
      }
      rawBuf = fs.readFileSync(fd);
      if (rawBuf.length === 0) return { ok: false, error: 'empty' };
      if (rawBuf.length > attachmentService.MAX_ATTACHMENT_BYTES) return { ok: false, error: 'too-large' };
      const att = attachmentService.buildAttachmentFromBuffer(path.basename(selectedPath), rawBuf);
      return { ok: true, attachment: att };
    } catch (err) {
      const msg = err && err.message ? err.message : 'invalid-file';
      return { ok: false, error: (msg === 'empty' || msg === 'too-large') ? msg : 'invalid-file' };
    } finally {
      if (fd !== -1) { try { fs.closeSync(fd); } catch {} }
      if (rawBuf) rawBuf.fill(0);
    }
  });

  ipcMain.handle('attachment-save-file', async (event, { name, dataBase64, expectedSha256 } = {}) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) throw new Error('Vault is locked');
    const decodedLen = attachmentService.decodedBase64ByteLength(dataBase64);
    if (decodedLen <= 0 || decodedLen > attachmentService.MAX_ATTACHMENT_BYTES) {
      return { ok: false, error: 'invalid-data' };
    }
    const cleanB64 = String(dataBase64).replace(/\s+/g, '');
    const rawBuf = Buffer.from(cleanB64, 'base64');
    try {
      if (rawBuf.length === 0 || rawBuf.length > attachmentService.MAX_ATTACHMENT_BYTES) {
        return { ok: false, error: 'invalid-data' };
      }
      if (expectedSha256 && !attachmentService.verifySha256Hex(rawBuf, expectedSha256)) {
        return { ok: false, error: 'hash-mismatch' };
      }
      const safeName = attachmentService.sanitizeAttachmentName(name);
      const { canceled, filePath } = await dialog.showSaveDialog(getMainWindow(), {
        defaultPath: safeName,
      });
      if (canceled || !filePath) {
        return { ok: false, canceled: true };
      }
      writeAtomicSync(filePath, rawBuf, { mode: 0o600 });
      return { ok: true, fileName: path.basename(filePath) };
    } catch {
      return { ok: false, error: 'save-failed' };
    } finally {
      rawBuf.fill(0);
    }
  });

  return { clearPendingKdbxKeyfile };
}

module.exports = { decodeImportedTextBuffer, registerFileKdbxIpc };
