'use strict';

/**
 * FUIN - LAN P2P Sync & Sync V2 Session IPC Handlers
 * Extracted from main.js (zero behavioral change).
 */

const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

function createLanSyncIpc({
  ipcMain,
  app,
  syncLan,
  syncV2,
  DATA_FILE,
  assertTrustedIpcSender,
  writeAtomicSync,
  safeCompare,
  getMainWindow,
  getIsUnlocked,
  getAuthoritativeVaultSession,
}) {
  // ── IPC: Sync V2 session ──────────────────────────────────────────
  //
  // 'open-sync-window': V2 entry point.
  //
  // Caller contract (from renderer/app.js openSyncWindow):
  //   password     = Vault Password (used to decrypt vault via decryptData)
  //   syncPassword = Sync Password (feeds deriveSyncKey — MUST be separate)
  //   entries      = plaintext vault entries already decrypted in renderer
  //
  // SECURITY NOTE:
  //   The renderer already decrypts the vault and passes plaintext entries.
  //   This is consistent with the existing architecture where the renderer
  //   calls api.openSyncWindow(master, jsonStr) with already-plaintext data.
  //   Phase 4 keeps this boundary unchanged: renderer passes entries,
  //   main.js runs the V2 crypto pipeline.
  //
  //   Vault Password (password) is NOT passed to deriveSyncKey().
  //   Only syncPassword feeds the Sync Key derivation (INV-01).
  //
  ipcMain.handle('open-sync-window', async (event, { syncPassword, entries }) => {
    assertTrustedIpcSender(event);
    const mainWindow = getMainWindow();
    const sendToWindow = (channel, data) => {
      try { event?.sender?.send(channel, data); } catch {}
      try {
        if (mainWindow?.webContents && mainWindow.webContents !== event?.sender) {
          mainWindow.webContents.send(channel, data);
        }
      } catch {}
    };

    const authoritativeVaultSession = getAuthoritativeVaultSession();
    if (!getIsUnlocked() || !authoritativeVaultSession || !authoritativeVaultSession.unlocked || !authoritativeVaultSession.binding) {
      sendToWindow('sync-error', 'SYNC_V2: Vault is locked or no authoritative vault session active');
      return false;
    }
    let effectivePassword = syncPassword;
    if (!effectivePassword || effectivePassword === '__PAIRED_DEVICE__' || effectivePassword === 'paired') {
      try {
        const pm = getPairingManager();
        if (pm && Array.isArray(pm.pairedDevices) && pm.pairedDevices.length > 0 && pm.pairedDevices[0].pairKeyHex) {
          effectivePassword = pm.pairedDevices[0].pairKeyHex;
        }
      } catch {}
    }
    if (!effectivePassword || typeof effectivePassword !== 'string' || effectivePassword.trim().length === 0) {
      sendToWindow('sync-error', 'SYNC_V2: syncPassword is required and must be non-empty');
      return false;
    }
    if (!entries) {
      sendToWindow('sync-error', 'SYNC_V2: entries array is required');
      return false;
    }

    // ADV-01: Invariant Enforcement via Cryptographic Binding
    try {
      const entryArray = typeof entries === 'string' ? JSON.parse(entries) : entries;
      if (!Array.isArray(entryArray) || entryArray.length === 0) {
        throw new Error('SYNC_V2: entries must be a non-empty array representing full vault');
      }

      // Check 1: Entry count must strictly match authoritative session count
      if (entryArray.length !== authoritativeVaultSession.entryCount) {
        throw new Error(`SYNC_V2: Entry count mismatch — received ${entryArray.length}, authoritative vault contains ${authoritativeVaultSession.entryCount}`);
      }

      // Check 2: Verify disk state consistency if hash is recorded
      if (authoritativeVaultSession.dataFileHash && fs.existsSync(DATA_FILE)) {
        try {
          const currentDiskHash = crypto.createHash('sha256').update(fs.readFileSync(DATA_FILE)).digest('hex');
          if (!safeCompare(currentDiskHash, authoritativeVaultSession.dataFileHash)) {
            throw new Error('SYNC_V2: Authoritative vault file on disk does not match active session state');
          }
        } catch (diskErr) {
          throw new Error(`SYNC_V2: Failed to verify disk state: ${diskErr.message}`);
        }
      }

      // Check 3: Cryptographic snapshot binding verification (SHA-256 of Canonical CBOR)
      const candidateBinding = syncV2.computeSnapshotHash(entryArray);
      if (!candidateBinding || candidateBinding.length !== 32) {
        throw new Error('SYNC_V2: Failed to compute candidate snapshot hash');
      }

      if (!crypto.timingSafeEqual(candidateBinding, authoritativeVaultSession.binding)) {
        throw new Error('SYNC_V2: Integrity violation — submitted entries do not match authoritative vault snapshot');
      }

      const result = await syncV2.buildV2QRChunks(entryArray, effectivePassword);
      sendToWindow('sync-chunks-ready', {
        // Send V2 QR strings. The renderer renders each string directly as QR.
        chunks: result.qrChunks.map((qr, i) => ({
          // V2 QR string in protocol format: FUIN|2|...|index/total|crc|base45
          qrString:   qr,
          index:      i + 1,
          total:      result.total,
          sessionId:  result.sessionIdHex,
          v2:         true,
        })),
        sessionIdHex: result.sessionIdHex,
        generation:   result.generation,
        total:        result.total,
        // encryptedB64 is null for V2 — not used
        encryptedB64: null,
      });
      return true;
    } catch (e) {
      console.error('[open-sync-window] Error:', e.stack || e.message);
      sendToWindow('sync-error', e.message);
      return false;
    }
  });

  ipcMain.handle('clear-sync-key', () => {
    syncV2.cancelSyncSession();
    return true;
  });

  // ── IPC: LAN Sync & Pairing (Hybrid Sync R1, R2, R4) ───────────────
  let _pairingManager = null;
  let _ephemeralLanServer = null;
  let _activeLanEntries = null;

  function initLanSync(userDataPath) {
    if (_pairingManager) return;
    _pairingManager = new syncLan.PairingManager(userDataPath);
    _ephemeralLanServer = new syncLan.EphemeralServer({
      pairingManager: _pairingManager,
      getVaultEntries: () => _activeLanEntries || [],
      applyMergedEntries: (mergedEntries, stats) => {
        const mainWindow = getMainWindow();
        if (mainWindow?.webContents) {
          mainWindow.webContents.send('lan-sync-applied', { entries: mergedEntries, stats });
        }
      },
      onDevicePaired: (device) => {
        const mainWindow = getMainWindow();
        if (mainWindow?.webContents) {
          mainWindow.webContents.send('lan-device-paired', device);
        }
      }
    });

    _ephemeralLanServer.onClosed((reason) => {
      if (Array.isArray(_activeLanEntries)) {
        _activeLanEntries.length = 0;
      }
      _activeLanEntries = null;
      const mainWindow = getMainWindow();
      if (mainWindow?.webContents) {
        mainWindow.webContents.send('lan-sync-closed', { reason });
      }
    });
  }

  function getPairingManager() {
    if (!_pairingManager) {
      initLanSync(app.getPath('userData'));
    }
    return _pairingManager;
  }

  function getEphemeralLanServer() {
    if (!_ephemeralLanServer) {
      initLanSync(app.getPath('userData'));
    }
    return _ephemeralLanServer;
  }

  function getSavedSyncMode() {
    try {
      const p = path.join(app.getPath('userData'), 'fuin.sync-mode');
      if (fs.existsSync(p)) {
        const mode = fs.readFileSync(p, 'utf8').trim();
        if (mode === 'airgap' || mode === 'lan') return mode;
      }
    } catch {}
    return 'lan'; // Default (R4)
  }

  function stopLanServerIfRunning(reason) {
    if (_ephemeralLanServer) {
      try { _ephemeralLanServer.stop(reason); } catch {}
    }
  }

  function clearPairedDevices() {
    if (_pairingManager && typeof _pairingManager.clearAll === 'function') {
      try { _pairingManager.clearAll(); } catch {}
    }
  }

  ipcMain.handle('lan-get-sync-mode', () => getSavedSyncMode());

  ipcMain.handle('lan-set-sync-mode', (_, mode) => {
    const targetMode = mode === 'airgap' ? 'airgap' : 'lan';
    try {
      const p = path.join(app.getPath('userData'), 'fuin.sync-mode');
      writeAtomicSync(p, targetMode, { mode: 0o600 });
    } catch {}
    if (targetMode === 'airgap' && _ephemeralLanServer) {
      _ephemeralLanServer.stop('mode-switched-to-airgap');
    }
    return targetMode;
  });

  ipcMain.handle('lan-generate-pairing-qr', (event, opts) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) {
      throw new Error('SYNC_LAN: Vault is locked');
    }
    const mode = getSavedSyncMode();
    if (mode === 'airgap') {
      throw new Error('SYNC_LAN: Air-Gap mode is active; network transport disabled');
    }
    const pm = getPairingManager();
    const server = getEphemeralLanServer();
    const effectiveOpts = Object.assign({}, opts);
    if (!effectiveOpts.port && server && server.isListening() && server.getPort()) {
      effectiveOpts.port = server.getPort();
    }
    return pm.generatePairingData(effectiveOpts);
  });

  ipcMain.handle('lan-get-paired-devices', () => {
    const pm = getPairingManager();
    return pm.getPairedDevices();
  });

  ipcMain.handle('lan-revoke-paired-device', (event, deviceId) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) {
      throw new Error('Vault is locked');
    }
    const pm = getPairingManager();
    return pm.removePairedDevice(deviceId);
  });

  ipcMain.handle('lan-start-sync', async (event, { entries }) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) {
      throw new Error('SYNC_LAN: Vault is locked');
    }
    const mode = getSavedSyncMode();
    if (mode === 'airgap') {
      throw new Error('SYNC_LAN: Air-Gap mode is active; network transport disabled');
    }

    const server = getEphemeralLanServer();
    _activeLanEntries = Array.isArray(entries) ? entries : [];

    const res = await server.start();
    return {
      port: res.port,
      addresses: res.addresses,
      timeoutSec: 120
    };
  });

  ipcMain.handle('lan-stop-sync', async () => {
    if (_ephemeralLanServer) {
      await _ephemeralLanServer.stop('user-cancelled');
    }
    return true;
  });

  ipcMain.handle('lan-status', () => {
    if (!_ephemeralLanServer) return { active: false, remainingSec: 0 };
    return _ephemeralLanServer.getStatus();
  });

  return {
    initLanSync,
    getPairingManager,
    getEphemeralLanServer,
    getSavedSyncMode,
    stopLanServerIfRunning,
    clearPairedDevices,
  };
}

module.exports = { createLanSyncIpc };
