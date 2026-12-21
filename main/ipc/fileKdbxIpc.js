'use strict';

/**
 * FUIN - File Dialogs & Bidirectional KDBX 4.0 Import/Export IPC Handlers
 * Extracted from main.js (zero behavioral change).
 */

const path = require('path');
const fs = require('fs');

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

  ipcMain.handle('kdbx-decrypt-selected', async (event, { password } = {}) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) throw new Error('Vault is locked');
    const pendingPath = getPendingKdbxImportPath();
    if (!pendingPath) {
      return { ok: false, error: 'no-pending-file' };
    }
    if (typeof password !== 'string' || password.length === 0 || password.length > 1024) {
      return { ok: false, error: 'invalid-password' };
    }
    try {
      const stat = fs.lstatSync(pendingPath);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 50 * 1024 * 1024) {
        setPendingKdbxImportPath(null);
        return { ok: false, error: 'invalid-file' };
      }
      const buf = fs.readFileSync(pendingPath);
      const res = await kdbxService.importKdbxBuffer(buf, password);
      setPendingKdbxImportPath(null);
      return { ok: true, format: 'kdbx', entries: res.entries, count: res.count, skippedCount: res.skippedCount };
    } catch (err) {
      const msg = err && err.message ? err.message : String(err);
      const code = /Unsupported KDBX version/i.test(msg) ? 'unsupported-version' : 'decrypt-failed';
      return { ok: false, error: code, message: msg };
    }
  });

  ipcMain.handle('kdbx-clear-pending-import', (event) => {
    assertTrustedIpcSender(event);
    setPendingKdbxImportPath(null);
    return true;
  });

  ipcMain.handle('export-kdbx-file', async (event, { entries, password, defaultName } = {}) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) throw new Error('Vault is locked');
    if (!Array.isArray(entries)) throw new Error('Invalid entries array');
    if (typeof password !== 'string' || password.length === 0 || password.length > 1024) {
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
    const kdbxBuf = await kdbxService.exportKdbxBuffer(entries, password);
    writeAtomicSync(filePath, kdbxBuf, { mode: 0o600 });
    return { ok: true };
  });
}

module.exports = { decodeImportedTextBuffer, registerFileKdbxIpc };
