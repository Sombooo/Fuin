'use strict';

const { app, BrowserWindow, ipcMain, dialog, clipboard, powerMonitor, shell, Tray, Menu, nativeImage, systemPreferences, safeStorage, Notification } = require('electron');
const path   = require('path');
const fs     = require('fs');
const crypto = require('crypto');
const { pathToFileURL } = require('url');
const syncV2 = require('./sync-v2.js'); // Phase 4 orchestration
const syncLan = require('./sync-lan.js'); // Hybrid LAN Sync
const releaseSignature = require('./services/releaseSignature.js');
const kdbxService = require('./services/importers/kdbxService.js');
const secureMemory = require('./services/secureMemory.js');
const sshKeyEngine = require('./services/sshKeyEngine.js');
const { createSshAgentServer } = require('./main/sshAgent.js');
const passkeyEngine = require('./services/passkeyEngine.js');
const passkeyApprovalStore = passkeyEngine.createPasskeyApprovalStore({ ttlMs: 15000, maxPending: 16 });

if (app.isPackaged) {
  console.log = () => {};
  console.error = () => {};
  console.warn = () => {};
}

let argon2, zxcvbn;
try { argon2 = require('argon2'); } catch { argon2 = null; }
try { zxcvbn = require('zxcvbn'); } catch { zxcvbn = null; }

// --- FAZ 3: Hardware & RAM Security ---
let machineId = null;
try {
  const { machineIdSync } = require('node-machine-id');
  machineId = machineIdSync();
} catch {
  const idFile = path.join(app.getPath('userData'), 'fuin.machine-id');
  if (fs.existsSync(idFile)) {
    machineId = fs.readFileSync(idFile, 'utf8').trim();
  } else {
    machineId = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(idFile, machineId, { mode: 0o600 });
  }
}

let sodium = null;
try { sodium = require('sodium-native'); } catch { sodium = null; }

function secureBuffer(buf) {
  return secureMemory.lockBuffer(buf);
}
function unsecureBuffer(buf) {
  return secureMemory.unlockBuffer(buf);
}
function zeroBuffer(buf) {
  secureMemory.zeroBuffer(buf);
}
// --------------------------------------

const DATA_FILE        = path.join(app.getPath('userData'), 'fuin.enc');
const RECOVERY_FILE    = path.join(app.getPath('userData'), 'fuin.recovery');
const MASTER_ENC_FILE  = path.join(app.getPath('userData'), 'fuin.master.enc');
const RECOVERY_STATUS_FILE = path.join(app.getPath('userData'), 'fuin.recovery-status');
const BACKUP_LOG_FILE  = path.join(app.getPath('userData'), 'fuin.backup-log.json');

let mainWindow;
let tray = null;
let isQuitting = false;

// ── Pencereler ────────────────────────────────────────────────────
const RENDERER_CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src https://api.github.com https://api.pwnedpasswords.com; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'none';";
const TRUSTED_RENDERER_URL = pathToFileURL(path.join(__dirname, 'renderer', 'index.html')).href;

function assertTrustedIpcSender(event) {
  if (event == null) return;
  if (event.senderFrame === null) {
    throw new Error('Unauthorized IPC sender');
  }
  let rawUrl = null;
  if (event.senderFrame && typeof event.senderFrame.url === 'string') {
    rawUrl = event.senderFrame.url;
  } else if (event.sender && typeof event.sender.getURL === 'function') {
    rawUrl = event.sender.getURL();
  } else if (event.senderFrame !== undefined) {
    throw new Error('Unauthorized IPC sender');
  } else {
    return;
  }
  const cleanUrl = String(rawUrl).split('#')[0].split('?')[0];
  const matches = process.platform === 'win32'
    ? cleanUrl.toLowerCase() === TRUSTED_RENDERER_URL.toLowerCase()
    : cleanUrl === TRUSTED_RENDERER_URL;
  if (!matches) {
    throw new Error('Unauthorized IPC sender');
  }
}

function ensurePrivateUserDataDir(dirPath) {
  if (!dirPath || typeof dirPath !== 'string') return;
  try {
    fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
    if (process.platform !== 'win32') {
      const resolved = path.resolve(dirPath);
      const tmpRoot = path.resolve(require('os').tmpdir());
      if (resolved !== tmpRoot && resolved !== '/tmp' && resolved !== '/private/tmp') {
        const st = fs.lstatSync(dirPath);
        if (!st.isSymbolicLink() && st.isDirectory()) {
          fs.chmodSync(dirPath, 0o700);
        }
      }
    }
  } catch {}
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1100, height: 750, minWidth: 860, minHeight: 600,
    frame: false, backgroundColor: '#f5f0e8',
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      webviewTag: false,
      navigateOnDragDrop: false,
      preload: path.join(__dirname, 'preload.js'),
    },
  });
  // Ekran koruması: Varsayılan olarak tam koruma etkindir (true).
  // Yalnızca pazarlama/dokümantasyon ekran görüntüsü için --dev-allow-screenshots bayrağı ile geçici devre dışı bırakılabilir.
  const allowDevScreenshots = !app.isPackaged && (process.argv.includes('--dev-allow-screenshots') || process.env.FUIN_DEV_SCREENSHOTS === '1');
  mainWindow.setContentProtection(!allowDevScreenshots);
  mainWindow.webContents?.on?.('will-navigate', (e) => e.preventDefault());
  mainWindow.webContents?.on?.('will-redirect', (e) => e.preventDefault());
  mainWindow.webContents?.on?.('will-attach-webview', (e) => e.preventDefault());
  mainWindow.webContents?.setWindowOpenHandler?.(() => ({ action: 'deny' }));
  mainWindow.webContents?.on?.('context-menu', (_event, params) => {
    try {
      if (!Menu || typeof Menu.buildFromTemplate !== 'function') return;
      const lang = typeof trayManager?.getLanguage === 'function' ? trayManager.getLanguage() : 'tr';
      const template = buildContextMenuTemplate(params, lang);
      if (template.length > 0) {
        Menu.buildFromTemplate(template).popup({ window: mainWindow });
      }
    } catch {}
  });
  mainWindow.loadFile(path.join(__dirname, 'renderer', 'index.html'));
  
  mainWindow.on('focus', () => {
    powerMonitorManager.recordActivity();
  });

  mainWindow.on('minimize', () => {
    // Pencere simge durumuna küçüldüğünde kasayı zorla kilitleme;
    // otomatik kilitlenme sayacı (powerMonitor) arka planda işlemeye devam eder.
  });

  mainWindow.on('close', (e) => {
    if (!isQuitting) {
      e.preventDefault();
      // Pencere kapatıldığında arka planda sessizce açık kalır;
      // kasa yalnızca boşta kalma süresi (idle) dolunca veya ekran kilitlenince kilitlenir.
      mainWindow.hide();
    }
  });
  
  mainWindow.on('closed', () => { mainWindow = null; });
}

app.on?.('web-contents-created', (_, contents) => {
  contents?.on?.('will-navigate', (e) => e.preventDefault());
  contents?.on?.('will-redirect', (e) => e.preventDefault());
  contents?.on?.('will-attach-webview', (e) => e.preventDefault());
  contents?.setWindowOpenHandler?.(() => ({ action: 'deny' }));
});

app.whenReady().then(() => {
  ensurePrivateUserDataDir(app.getPath('userData'));
  if (process.platform === 'win32') {
    try { app.setAppUserModelId('com.fuin.app'); } catch {}
  }
  const { session } = require('electron');
  // Ek Güvenlik: Kamera, mikrofon, bildirim, konum gibi cihaz izinlerini tamamen reddet
  if (typeof session?.defaultSession?.setPermissionRequestHandler === 'function') {
    session.defaultSession.setPermissionRequestHandler((webContents, permission, callback) => {
      callback(false);
    });
  }
  if (typeof session?.defaultSession?.setPermissionCheckHandler === 'function') {
    session.defaultSession.setPermissionCheckHandler(() => false);
  }

  if (typeof session?.defaultSession?.webRequest?.onHeadersReceived === 'function') {
    session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
      const existingHeaders = (details && details.responseHeaders && typeof details.responseHeaders === 'object')
        ? details.responseHeaders
        : {};
      const isLocalFile = !details?.url || String(details.url).startsWith('file://');
      let responseHeaders;
      if (isLocalFile) {
        responseHeaders = {
          ...existingHeaders,
          'Content-Security-Policy': [RENDERER_CSP],
          'X-Content-Type-Options': ['nosniff'],
          'X-Frame-Options': ['DENY'],
        };
      } else {
        const hasNoSniff = Object.keys(existingHeaders).some(k => k.toLowerCase() === 'x-content-type-options');
        responseHeaders = hasNoSniff
          ? existingHeaders
          : { ...existingHeaders, 'X-Content-Type-Options': ['nosniff'] };
      }
      callback({ responseHeaders });
    });
  }
  createWindow();
  createTray();
  app.on('activate', () => {
    if (!mainWindow) createWindow();
    else mainWindow.show();
  });
  powerMonitorManager.initPowerMonitor({
    getIsUnlocked: () => isUnlocked,
    onForceLock: (reason) => triggerForceLock(reason),
    onWarning: (remaining) => mainWindow?.webContents?.send('auto-lock-warning', remaining),
    onWarningCancel: () => mainWindow?.webContents?.send('auto-lock-warning-cancel'),
    getMainWindow: () => mainWindow
  });
  startExtensionBridge({
    app,
    getMainWindow: () => mainWindow,
    getIsUnlocked: () => isUnlocked,
    onActivity: () => powerMonitorManager.recordActivity()
  });
  autoInstallNativeMessagingHosts();

  // Cleanup any orphaned recovery transactions from crashes (Task R1)
  cleanupOrphanRecoveryTransactions(app.getPath('userData'));

  // ── Phase 4: Initialize Sync V2 orchestration ─────────────────────────────
  syncV2.initGenerationManager(app.getPath('userData'));
  syncV2.onSessionExpiry(() => {
    mainWindow?.webContents.send('sync-key-expired');
  });

  // ── Hybrid LAN Sync initialization ────────────────────────────────────────
  initLanSync(app.getPath('userData'));

  // ── SSH Agent initialization ────────────────────────────────────────────
  initSshAgent();
});
app.on('window-all-closed', () => { if (process.platform !== 'darwin' && isQuitting) app.quit(); });
app.on('before-quit', () => {
  isQuitting = true;
  stopExtensionBridge();
  if (sshAgentServer) {
    try { sshAgentServer.stop(); } catch {}
  }
  if (_ephemeralLanServer) {
    try { _ephemeralLanServer.stop('quitting'); } catch {}
  }
  clearManagedClipboard({ notifyIfInactive: false });
});

const trayManager = require('./main/trayManager');
const powerMonitorManager = require('./main/powerMonitor');

function createTray() {
  tray = trayManager.initTray({
    Menu,
    Tray,
    Notification,
    nativeImage,
    baseDir: __dirname,
    getMainWindow: () => mainWindow,
    onLock: () => triggerForceLock('tray'),
    onQuit: () => {
      isQuitting = true;
      app.quit();
    }
  });
}

let isUnlocked = false;
let _pendingKdbxImportPath = null;

// ── ADV-01: Authoritative Vault Snapshot Binding ─────────────────────────────
// Cryptographic binding tracking the active authoritative vault snapshot.
// Plaintext entries are NEVER stored long-lived in main process.
// Only a 32-byte canonical CBOR SHA-256 digest + metadata is maintained.
let _authoritativeVaultSession = null;

function setAuthoritativeVaultSession(entries, dataCiphertext) {
  if (!Array.isArray(entries) || entries.length === 0) {
    _authoritativeVaultSession = null;
    return;
  }
  const binding = syncV2.computeSnapshotHash(entries);
  let dataFileHash = null;
  try {
    if (dataCiphertext) {
      dataFileHash = crypto.createHash('sha256').update(String(dataCiphertext)).digest('hex');
    } else if (fs.existsSync(DATA_FILE)) {
      dataFileHash = crypto.createHash('sha256').update(fs.readFileSync(DATA_FILE)).digest('hex');
    }
  } catch {}

  _authoritativeVaultSession = {
    binding,
    entryCount: entries.length,
    dataFileHash,
    timestamp: Date.now(),
    unlocked: true,
  };
}

function clearAuthoritativeVaultSession() {
  _authoritativeVaultSession = null;
}

function isWindowInactive() {
  if (!mainWindow || (typeof mainWindow.isDestroyed === 'function' && mainWindow.isDestroyed())) return true;
  if (typeof mainWindow.isVisible === 'function' && !mainWindow.isVisible()) return true;
  if (typeof mainWindow.isMinimized === 'function' && mainWindow.isMinimized()) return true;
  if (typeof mainWindow.isFocused === 'function' && !mainWindow.isFocused()) return true;
  return false;
}

function clearManagedClipboard({ notifyIfInactive = false } = {}) {
  if (clipboardTimer) {
    clearTimeout(clipboardTimer);
    clipboardTimer = null;
  }
  try {
    const current = clipboard.readText();
    const currentHash = crypto.createHash('sha256').update(String(current)).digest('hex');
    if (lastCopiedHash && safeCompare(currentHash, lastCopiedHash)) {
      clipboard.writeText('');
      if (notifyIfInactive && isWindowInactive()) {
        trayManager.showNotification('clipboardCleared');
      }
    }
  } catch {}
  lastCopiedHash = null;
}

function triggerForceLock(reason) {
  powerMonitorManager.stopIdleWatcher();
  isUnlocked = false;
  _pendingKdbxImportPath = null;
  passkeyApprovalStore.clear();
  if (sshAgentServer) {
    try { sshAgentServer.wipeKeys(); } catch {}
  }
  clearAuthoritativeVaultSession();
  clearManagedClipboard({ notifyIfInactive: false });
  if (_ephemeralLanServer) {
    try { _ephemeralLanServer.stop('vault-locked'); } catch {}
  }
  mainWindow?.webContents?.send('force-lock', reason);
  if (reason === 'idle' || reason === 'tray' || reason === 'lock-screen' || reason === 'suspend') {
    if (isWindowInactive()) {
      trayManager.showNotification('vaultLocked');
    }
  }
}

// Renderer, lock() olduğunda bu state'i main process'e bildirir.
// CRYPTO-02: Renderer asla yetkisiz şekilde isUnlocked = true yapamaz;
// kilit açma yalnızca main process'te on-disk DATA_FILE şifre çözümü veya ilk kasa kurulumuyla gerçekleşir.
ipcMain.handle('set-unlock-state', (event, unlocked) => {
  assertTrustedIpcSender(event);
  if (unlocked) {
    if (isUnlocked) {
      powerMonitorManager.startIdleWatcher();
    }
    return isUnlocked;
  }
  isUnlocked = false;
  _pendingKdbxImportPath = null;
  passkeyApprovalStore.clear();
  if (sshAgentServer) {
    try { sshAgentServer.wipeKeys(); } catch {}
  }
  clearAuthoritativeVaultSession();
  clearManagedClipboard({ notifyIfInactive: true });

  if (_ephemeralLanServer) {
    try { _ephemeralLanServer.stop('vault-locked'); } catch {}
  }
  powerMonitorManager.stopIdleWatcher();
  return true;
});

ipcMain.handle('set-idle-lock', (_, seconds) => {
  powerMonitorManager.setIdleLockSeconds(seconds);
});

ipcMain.on('user-activity', () => {
  powerMonitorManager.recordActivity();
});

ipcMain.handle('set-language', (_, lang) => {
  const clean = (lang === 'en' ? 'en' : 'tr');
  trayManager.updateLanguage(clean);
  return true;
});

ipcMain.handle('get-language', () => {
  return trayManager.getLanguage();
});

// ===================================================================
// ATOMIC WRITE HELPER (FIX-05)
// ===================================================================
function writeAtomicSync(targetPath, data, options = {}) {
  const mode = options.mode || 0o600;
  const encoding = options.encoding || 'utf8';
  const dir = path.dirname(targetPath);

  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }

  const rand = crypto.randomBytes(6).toString('hex');
  const tempPath = path.join(dir, `.${path.basename(targetPath)}.${process.pid}.${Date.now()}.${rand}.tmp`);

  let fd;
  try {
    fd = fs.openSync(tempPath, 'w', mode);
    if (process.platform !== 'win32') {
      try { fs.fchmodSync(fd, mode); } catch {}
    }

    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data, encoding);
    let offset = 0;
    while (offset < buf.length) {
      offset += fs.writeSync(fd, buf, offset, buf.length - offset);
    }
    fs.fsyncSync(fd);
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch {}
    }
  }

  try {
    fs.renameSync(tempPath, targetPath);
  } catch (renameErr) {
    if (process.platform === 'win32' && (renameErr.code === 'EPERM' || renameErr.code === 'EBUSY' || renameErr.code === 'EACCES')) {
      let succeeded = false;
      for (let attempt = 1; attempt <= 5; attempt++) {
        try {
          const start = Date.now();
          while (Date.now() - start < attempt * 10) { /* spin-wait */ }
          fs.renameSync(tempPath, targetPath);
          succeeded = true;
          break;
        } catch {}
      }
      if (!succeeded) {
        try { fs.unlinkSync(tempPath); } catch {}
        throw renameErr;
      }
    } else {
      try { fs.unlinkSync(tempPath); } catch {}
      throw renameErr;
    }
  }
}

// ===================================================================
// ATOMIC RECOVERY PAIR PERSISTENCE (TASK R1)
// ===================================================================

function validateRecoveryPayload(val, name) {
  if (val === undefined || val === null) {
    throw new Error(`Invalid recovery payload: ${name} is required`);
  }
  if (typeof val !== 'string' && !Buffer.isBuffer(val)) {
    throw new Error(`Invalid recovery payload: ${name} must be a string or Buffer`);
  }
  if (typeof val === 'string' && val.trim().length === 0) {
    throw new Error(`Invalid recovery payload: ${name} cannot be empty`);
  }
  if (Buffer.isBuffer(val) && val.length === 0) {
    throw new Error(`Invalid recovery payload: ${name} cannot be an empty buffer`);
  }
}

function writeAndFsyncSync(filePath, data, mode = 0o600) {
  let fd;
  try {
    fd = fs.openSync(filePath, 'w', mode);
    if (process.platform !== 'win32') {
      try { fs.fchmodSync(fd, mode); } catch {}
    }
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
    let offset = 0;
    while (offset < buf.length) {
      offset += fs.writeSync(fd, buf, offset, buf.length - offset);
    }
    fs.fsyncSync(fd);
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch {}
    }
  }
}

function safeRenameSync(sourcePath, targetPath) {
  try {
    fs.renameSync(sourcePath, targetPath);
  } catch (renameErr) {
    if (process.platform === 'win32' && (renameErr.code === 'EPERM' || renameErr.code === 'EBUSY' || renameErr.code === 'EACCES')) {
      let succeeded = false;
      for (let attempt = 1; attempt <= 5; attempt++) {
        try {
          const start = Date.now();
          while (Date.now() - start < attempt * 10) { /* spin-wait */ }
          fs.renameSync(sourcePath, targetPath);
          succeeded = true;
          break;
        } catch {}
      }
      if (!succeeded) throw renameErr;
    } else {
      throw renameErr;
    }
  }
}

function cleanupOrphanRecoveryTransactions(userDataDir) {
  if (!userDataDir || !fs.existsSync(userDataDir)) return;
  try {
    const files = fs.readdirSync(userDataDir);
    const recoveryFile = path.join(userDataDir, 'fuin.recovery');
    const masterFile = path.join(userDataDir, 'fuin.master.enc');

    // Process orphan rollback files for both fuin.recovery and fuin.master.enc
    const rollbackFiles = files.filter(f => f.startsWith('.fuin.recovery.') && f.endsWith('.rollback'));
    for (const rf of rollbackFiles) {
      const rollbackPath = path.join(userDataDir, rf);
      const txId = rf.slice('.fuin.recovery.'.length, -'.rollback'.length);
      const rollbackMasterPath = path.join(userDataDir, `.fuin.master.enc.${txId}.rollback`);
      const commitMarkerPath = path.join(userDataDir, `.fuin.recovery.${txId}.commit`);

      if (fs.existsSync(commitMarkerPath)) {
        // Window 5 crash: Stage 2 succeeded and was committed!
        // Complete forward: discard rollback files and commit marker
        try { fs.unlinkSync(rollbackPath); } catch {}
        try { if (fs.existsSync(rollbackMasterPath)) fs.unlinkSync(rollbackMasterPath); } catch {}
        try { fs.unlinkSync(commitMarkerPath); } catch {}
      } else {
        // Window 3 or 4 crash: Stage 2 failed or was not reached
        // Roll back: restore original recovery and master.enc files coherently
        try {
          safeRenameSync(rollbackPath, recoveryFile);
        } catch {
          try { fs.unlinkSync(rollbackPath); } catch {}
        }
        if (fs.existsSync(rollbackMasterPath)) {
          try {
            safeRenameSync(rollbackMasterPath, masterFile);
          } catch {
            try { fs.unlinkSync(rollbackMasterPath); } catch {}
          }
        }
      }
    }

    // Process any remaining orphan master.enc rollback files
    const masterRollbackFiles = fs.readdirSync(userDataDir)
      .filter(f => f.startsWith('.fuin.master.enc.') && f.endsWith('.rollback'));
    for (const mrf of masterRollbackFiles) {
      const rbMasterPath = path.join(userDataDir, mrf);
      const txId = mrf.slice('.fuin.master.enc.'.length, -'.rollback'.length);
      const commitMarkerPath = path.join(userDataDir, `.fuin.recovery.${txId}.commit`);
      if (fs.existsSync(commitMarkerPath)) {
        try { fs.unlinkSync(rbMasterPath); } catch {}
      } else {
        try {
          safeRenameSync(rbMasterPath, masterFile);
        } catch {
          try { fs.unlinkSync(rbMasterPath); } catch {}
        }
      }
    }

    // Clean up any dangling commit markers that have no rollback file
    const commitFiles = files.filter(f => f.startsWith('.fuin.recovery.') && f.endsWith('.commit'));
    for (const cf of commitFiles) {
      try { fs.unlinkSync(path.join(userDataDir, cf)); } catch {}
    }

    // Clean up stale temporary and staging files older than 60 seconds
    const now = Date.now();
    const staleTmpFiles = files.filter(f =>
      (f.startsWith('.fuin.recovery.') || f.startsWith('.fuin.master.enc.')) &&
      (f.endsWith('.tmp') || f.endsWith('.stage'))
    );
    for (const tf of staleTmpFiles) {
      const tmpPath = path.join(userDataDir, tf);
      try {
        const stat = fs.statSync(tmpPath);
        if (now - stat.mtimeMs > 60000) {
          fs.unlinkSync(tmpPath);
        }
      } catch {}
    }
  } catch (e) {
    console.error('Cleanup orphan recovery error:', e);
  }
}

function saveRecoveryPairSync(arg1, arg2, arg3, arg4) {
  let userDataDir, recoveryData, masterEncData, hooks;
  if (arguments.length >= 3 && typeof arg1 === 'string' && (path.isAbsolute(arg1) || arg1.includes(path.sep) || fs.existsSync(arg1))) {
    userDataDir = arg1;
    recoveryData = arg2;
    masterEncData = arg3;
    hooks = arg4 || {};
  } else {
    userDataDir = (typeof app !== 'undefined' && app.getPath) ? app.getPath('userData') : null;
    recoveryData = arg1;
    masterEncData = arg2;
    hooks = arg3 || {};
  }

  validateRecoveryPayload(recoveryData, 'recoveryData');
  validateRecoveryPayload(masterEncData, 'masterEncData');

  if (!userDataDir) {
    throw new Error('userData directory is not configured');
  }

  if (!fs.existsSync(userDataDir)) {
    fs.mkdirSync(userDataDir, { recursive: true, mode: 0o700 });
  }

  const targetRecovery = path.join(userDataDir, 'fuin.recovery');
  const targetMasterEnc = path.join(userDataDir, 'fuin.master.enc');
  const targetStatus = path.join(userDataDir, 'fuin.recovery-status');

  const txId = `${process.pid}.${Date.now()}.${crypto.randomBytes(16).toString('hex')}`;
  const tempRecovery = path.join(userDataDir, `.${path.basename(targetRecovery)}.${txId}.tmp`);
  const tempMasterEnc = path.join(userDataDir, `.${path.basename(targetMasterEnc)}.${txId}.tmp`);
  const rollbackRecovery = path.join(userDataDir, `.${path.basename(targetRecovery)}.${txId}.rollback`);
  const rollbackRecoveryStage = `${rollbackRecovery}.stage`;
  const rollbackMasterEnc = path.join(userDataDir, `.${path.basename(targetMasterEnc)}.${txId}.rollback`);
  const rollbackMasterStage = `${rollbackMasterEnc}.stage`;
  const commitMarker = path.join(userDataDir, `.${path.basename(targetRecovery)}.${txId}.commit`);

  const originalRecoveryExists = fs.existsSync(targetRecovery);
  let originalRecoveryData = null;
  if (originalRecoveryExists) {
    try { originalRecoveryData = fs.readFileSync(targetRecovery); } catch {}
  }

  const originalMasterExists = fs.existsSync(targetMasterEnc);
  let originalMasterData = null;
  if (originalMasterExists) {
    try { originalMasterData = fs.readFileSync(targetMasterEnc); } catch {}
  }

  let recoveryPublished = false;
  let masterEncPublished = false;

  try {
    // 1. Write and fsync temporary files with mode 0o600
    writeAndFsyncSync(tempRecovery, recoveryData, 0o600);
    if (hooks && hooks.failAfterRecoveryTempWrite) {
      throw new Error('SIMULATED_FAIL_AFTER_RECOVERY_TEMP_WRITE');
    }

    writeAndFsyncSync(tempMasterEnc, masterEncData, 0o600);
    if (hooks && hooks.failAfterMasterTempWrite) {
      throw new Error('SIMULATED_FAIL_AFTER_MASTER_TEMP_WRITE');
    }

    // 2. Stage atomic rollback copies if existing files are present
    if (originalRecoveryExists) {
      fs.copyFileSync(targetRecovery, rollbackRecoveryStage);
      if (process.platform !== 'win32') {
        try { fs.chmodSync(rollbackRecoveryStage, 0o600); } catch {}
      }
      safeRenameSync(rollbackRecoveryStage, rollbackRecovery);
    }
    if (originalMasterExists) {
      fs.copyFileSync(targetMasterEnc, rollbackMasterStage);
      if (process.platform !== 'win32') {
        try { fs.chmodSync(rollbackMasterStage, 0o600); } catch {}
      }
      safeRenameSync(rollbackMasterStage, rollbackMasterEnc);
    }

    // 3. Atomically publish recovery file
    if (hooks && hooks.failBeforeRecoveryRename) {
      throw new Error('SIMULATED_FAIL_BEFORE_RECOVERY_RENAME');
    }
    safeRenameSync(tempRecovery, targetRecovery);
    recoveryPublished = true;

    // 4. Atomically publish master.enc file
    if (hooks && hooks.failBeforeMasterRename) {
      throw new Error('SIMULATED_FAIL_BEFORE_MASTER_RENAME');
    }
    safeRenameSync(tempMasterEnc, targetMasterEnc);
    masterEncPublished = true;

    // 4.5 Commit marker: signals transaction completed forward (Window 5 fix)
    writeAndFsyncSync(commitMarker, JSON.stringify({ committedAt: Date.now(), txId }), 0o600);
    if (hooks && hooks.failAfterCommitMarker) {
      throw new Error('SIMULATED_FAIL_AFTER_COMMIT_MARKER');
    }

    // 5. Cleanup rollback staging
    if (fs.existsSync(rollbackRecovery)) {
      try { fs.unlinkSync(rollbackRecovery); } catch {}
    }
    if (fs.existsSync(rollbackMasterEnc)) {
      try { fs.unlinkSync(rollbackMasterEnc); } catch {}
    }

    // 5.5 Cleanup commit marker
    if (fs.existsSync(commitMarker)) {
      try { fs.unlinkSync(commitMarker); } catch {}
    }

    // 6. Update recovery status coherently
    if (typeof app !== 'undefined' && app.getPath && userDataDir === app.getPath('userData')) {
      setRecoveryLegacyBound(false);
      backupFile(targetRecovery, 'recovery-rotation');
      backupFile(targetMasterEnc, 'recovery-rotation');
    } else {
      const statusData = JSON.stringify({ version: 1, legacyBound: false, updatedAt: Date.now() });
      const tempStatus = path.join(userDataDir, `.${path.basename(targetStatus)}.${txId}.tmp`);
      writeAndFsyncSync(tempStatus, statusData, 0o600);
      safeRenameSync(tempStatus, targetStatus);
    }

    return true;
  } catch (err) {
    // Clean up temporary and staging files
    try { if (fs.existsSync(tempRecovery)) fs.unlinkSync(tempRecovery); } catch {}
    try { if (fs.existsSync(tempMasterEnc)) fs.unlinkSync(tempMasterEnc); } catch {}
    try { if (fs.existsSync(rollbackRecoveryStage)) fs.unlinkSync(rollbackRecoveryStage); } catch {}
    try { if (fs.existsSync(rollbackMasterStage)) fs.unlinkSync(rollbackMasterStage); } catch {}

    // Rollback logic: if recovery was published but master.enc failed (or commit failed after both)
    if (recoveryPublished && !masterEncPublished) {
      try {
        if (originalRecoveryExists && fs.existsSync(rollbackRecovery)) {
          safeRenameSync(rollbackRecovery, targetRecovery);
        } else if (originalRecoveryExists && originalRecoveryData !== null) {
          writeAndFsyncSync(targetRecovery, originalRecoveryData, 0o600);
        } else {
          try { if (fs.existsSync(targetRecovery)) fs.unlinkSync(targetRecovery); } catch {}
        }
      } catch (rollbackErr) {
        console.error('[saveRecoveryPairSync] CRITICAL: Rollback failed:', rollbackErr);
      }
    } else if (recoveryPublished && masterEncPublished && (!hooks || !hooks.failAfterCommitMarker)) {
      try {
        if (originalRecoveryExists && fs.existsSync(rollbackRecovery)) {
          safeRenameSync(rollbackRecovery, targetRecovery);
        } else if (originalRecoveryExists && originalRecoveryData !== null) {
          writeAndFsyncSync(targetRecovery, originalRecoveryData, 0o600);
        } else {
          try { if (fs.existsSync(targetRecovery)) fs.unlinkSync(targetRecovery); } catch {}
        }
        if (originalMasterExists && fs.existsSync(rollbackMasterEnc)) {
          safeRenameSync(rollbackMasterEnc, targetMasterEnc);
        } else if (originalMasterExists && originalMasterData !== null) {
          writeAndFsyncSync(targetMasterEnc, originalMasterData, 0o600);
        } else {
          try { if (fs.existsSync(targetMasterEnc)) fs.unlinkSync(targetMasterEnc); } catch {}
        }
      } catch (rollbackErr) {
        console.error('[saveRecoveryPairSync] CRITICAL: Full pair rollback failed:', rollbackErr);
      }
    }

    // Always clean up rollback files if they still exist (unless simulating Window 5 crash)
    if (!hooks || !hooks.failAfterCommitMarker) {
      try { if (fs.existsSync(rollbackRecovery)) fs.unlinkSync(rollbackRecovery); } catch {}
      try { if (fs.existsSync(rollbackMasterEnc)) fs.unlinkSync(rollbackMasterEnc); } catch {}
      try { if (fs.existsSync(commitMarker)) fs.unlinkSync(commitMarker); } catch {}
    }

    throw err;
  }
}

// FAZ 3 — TOUCH ID & SAFE STORAGE
let lastTouchIdError = null;

function buildContextMenuTemplate(params, lang = 'tr') {
  const p = params && typeof params === 'object' ? params : {};
  const isEn = lang === 'en';
  const flags = p.editFlags && typeof p.editFlags === 'object' ? p.editFlags : {};
  const hasSelection = typeof p.selectionText === 'string' && p.selectionText.trim().length > 0;
  const template = [];

  if (p.isEditable) {
    const isPassword = p.inputFieldType === 'password';
    if (!isPassword) {
      template.push(
        { label: isEn ? 'Cut' : 'Kes', role: 'cut', enabled: flags.canCut !== undefined ? Boolean(flags.canCut) : hasSelection },
        { label: isEn ? 'Copy' : 'Kopyala', role: 'copy', enabled: flags.canCopy !== undefined ? Boolean(flags.canCopy) : hasSelection }
      );
    }
    template.push(
      { label: isEn ? 'Paste' : 'Yapıştır', role: 'paste', enabled: flags.canPaste !== undefined ? Boolean(flags.canPaste) : true },
      { type: 'separator' },
      { label: isEn ? 'Select All' : 'Tümünü Seç', role: 'selectAll', enabled: flags.canSelectAll !== undefined ? Boolean(flags.canSelectAll) : true }
    );
  } else if (hasSelection) {
    template.push({ label: isEn ? 'Copy' : 'Kopyala', role: 'copy' });
  }
  return template;
}

ipcMain.handle('check-touchid-available', () => {
  if (process.platform !== 'darwin') return false;
  if (!safeStorage.isEncryptionAvailable()) return false;
  try {
    if (!systemPreferences.canPromptTouchID()) return false;
    const p = path.join(app.getPath('userData'), 'fuin.touchid.enc');
    return fs.existsSync(p);
  } catch (e) {
    return false;
  }
});

ipcMain.handle('get-touchid-status', (event) => {
  assertTrustedIpcSender(event);
  const supported = process.platform === 'darwin';
  let encryptionAvailable = false;
  let canPrompt = false;
  let keySaved = false;
  try { encryptionAvailable = Boolean(safeStorage?.isEncryptionAvailable?.()); } catch {}
  try { canPrompt = supported && Boolean(systemPreferences?.canPromptTouchID?.()); } catch {}
  try { keySaved = fs.existsSync(path.join(app.getPath('userData'), 'fuin.touchid.enc')); } catch {}
  return { supported, canPrompt, encryptionAvailable, keySaved, lastError: lastTouchIdError };
});

ipcMain.handle('touchid-unlock', async (event) => {
  assertTrustedIpcSender(event);
  if (process.platform !== 'darwin') {
    lastTouchIdError = 'unsupported-platform';
    return null;
  }
  try {
    // 1. Önce biyometrik doğrula — başarısızsa anahtar asla okunmaz
    await systemPreferences.promptTouchID('Fuin kasanızı açmak için Touch ID kullanın');
  } catch (e) {
    lastTouchIdError = 'biometric-canceled';
    return null;
  }
  try {
    // 2. Sadece biyometrik başarılıysa anahtarı oku
    const p = path.join(app.getPath('userData'), 'fuin.touchid.enc');
    if (!fs.existsSync(p)) {
      lastTouchIdError = 'missing-key-file';
      return null;
    }
    const buf = fs.readFileSync(p);
    const decrypted = safeStorage.decryptString(buf);
    lastTouchIdError = null;
    return decrypted;
  } catch (e) {
    lastTouchIdError = 'keychain-denied';
    return null; // Anahtar Zinciri erişimi reddedildi veya bozuk
  }
});

ipcMain.handle('save-touchid-key', (event, key) => {
  assertTrustedIpcSender(event);
  if (!isUnlocked) {
    lastTouchIdError = 'locked';
    throw new Error('Vault is locked');
  }
  if (process.platform !== 'darwin') {
    lastTouchIdError = 'unsupported-platform';
    return false;
  }
  if (!safeStorage.isEncryptionAvailable()) {
    lastTouchIdError = 'safe-storage-unavailable';
    return false;
  }
  try {
    if (!systemPreferences.canPromptTouchID()) {
      lastTouchIdError = 'touchid-unavailable';
      return false;
    }
    if (typeof key !== 'string' || key.length === 0) {
      lastTouchIdError = 'invalid-key';
      return false;
    }
    const buf = safeStorage.encryptString(key);
    const p = path.join(app.getPath('userData'), 'fuin.touchid.enc');
    writeAtomicSync(p, buf, { mode: 0o600 });
    lastTouchIdError = null;
    return true;
  } catch (e) {
    lastTouchIdError = 'keychain-denied';
    return false;
  }
});

ipcMain.handle('clear-touchid-key', (event) => {
  assertTrustedIpcSender(event);
  try {
    const p = path.join(app.getPath('userData'), 'fuin.touchid.enc');
    if (fs.existsSync(p)) fs.unlinkSync(p);
    lastTouchIdError = null;
    return true;
  } catch (e) {
    return false;
  }
});

ipcMain.on('win-minimize', () => mainWindow?.minimize());
ipcMain.on('win-maximize', () => mainWindow?.isMaximized() ? mainWindow.unmaximize() : mainWindow?.maximize());
ipcMain.on('win-close',    () => mainWindow?.close());
ipcMain.on('sync-win-close', () => syncV2.cancelSyncSession());

// ═══════════════════════════════════════════════════════════════════
// CRYPTO CORE
// ═══════════════════════════════════════════════════════════════════

// vaultKey ve syncKey FARKLI salt'larla türetilir.
// İki salt: biri vault dosyasına gömülü (encryptData'dan gelir),
// diğeri syncSalt — her sync oturumu için ayrı üretilir.
// Böylece vaultKey ↔ syncKey arasında hiçbir matematiksel ilişki kalmaz.

async function deriveVaultKey(passwordStr, vaultSalt, bindHardware = false) {
  if (typeof passwordStr !== 'string' || passwordStr.length > 1024) throw new Error('Invalid password length');
  const pwBuf = Buffer.from(passwordStr, 'utf8');
  secureBuffer(pwBuf);
  
  let actualSalt = vaultSalt;
  if (bindHardware && machineId) {
    actualSalt = Buffer.concat([vaultSalt, Buffer.from(machineId, 'utf8')]);
  }

  let key;

  if (!argon2) {
    unsecureBuffer(pwBuf);
    zeroBuffer(pwBuf);
    throw new Error('CRITICAL: Argon2 native module is unavailable; refusing insecure KDF downgrade.');
  }

  try {
    const raw = await argon2.hash(pwBuf, {
      type: argon2.argon2id, salt: actualSalt,
      memoryCost: 131072, timeCost: 4, parallelism: 1,
      hashLength: 32, raw: true,
    });
    key = Buffer.from(raw);
    secureBuffer(key);
    zeroBuffer(raw);
  } catch (err) {
    unsecureBuffer(pwBuf);
    zeroBuffer(pwBuf);
    throw new Error(`Argon2id key derivation failed: ${err.message}`);
  }

  unsecureBuffer(pwBuf);
  zeroBuffer(pwBuf);
  return key; // caller'ın zeroBuffer ve unsecureBuffer sorumluluğu
}

// AES-256-GCM şifreleme — vaultKey ile
async function encryptData(plaintext, passwordStr) {
  if ((isUnlocked || !fs.existsSync(DATA_FILE)) && plaintext && plaintext.type === 'fuin/vault' && Array.isArray(plaintext.entries)) {
    setAuthoritativeVaultSession(plaintext.entries, null);
  }
  const vaultSalt = crypto.randomBytes(32);
  const iv        = crypto.randomBytes(12);
  let vaultKey    = null;
  let jsonBuf     = null;

  try {
    vaultKey = await deriveVaultKey(passwordStr, vaultSalt, false);
    jsonBuf  = Buffer.from(JSON.stringify(plaintext), 'utf8');
    secureBuffer(jsonBuf);
    
    const cipher  = crypto.createCipheriv('aes-256-gcm', vaultKey, iv);
    const enc1    = cipher.update(jsonBuf);
    const enc2    = cipher.final();
    const tag     = cipher.getAuthTag();

    return Buffer.concat([vaultSalt, iv, tag, enc1, enc2]).toString('base64');
  } finally {
    if (vaultKey) {
      unsecureBuffer(vaultKey);
      zeroBuffer(vaultKey);
      vaultKey.fill(0);
    }
    if (jsonBuf) {
      unsecureBuffer(jsonBuf);
      zeroBuffer(jsonBuf);
      jsonBuf.fill(0);
    }
  }
}

// Güvenlik: Brute-force rate limiting — başarısız denemelerden sonra üstel gecikme
function loadLockoutState() {
  const p = path.join(app.getPath('userData'), 'fuin.lockout');
  if (!fs.existsSync(p)) return { count: 0, until: 0 };
  try {
    const raw = JSON.parse(fs.readFileSync(p, 'utf8'));
    if (!raw.data || !raw.hmac) return { count: 0, until: 0 }; // If corrupted or old format, just reset. Penalizing here causes legitimate users to be locked out if they update from old version!
    const hmac = crypto.createHmac('sha256', machineId || 'fallback').update(raw.data).digest('hex');
    const hmacBuf = Buffer.from(hmac, 'utf8');
    const rawHmacBuf = Buffer.from(String(raw.hmac), 'utf8');
    if (hmacBuf.length !== rawHmacBuf.length || !crypto.timingSafeEqual(hmacBuf, rawHmacBuf)) return { count: 0, until: 0 };
    const data = JSON.parse(raw.data);
    return { count: data.count || 0, until: data.until || 0 };
  } catch { return { count: 0, until: 0 }; }
}

function saveLockoutState(count, until) {
  try {
    const p = path.join(app.getPath('userData'), 'fuin.lockout');
    const dataStr = JSON.stringify({ count, until });
    const hmac = crypto.createHmac('sha256', machineId || 'fallback').update(dataStr).digest('hex');
    writeAtomicSync(p, JSON.stringify({ data: dataStr, hmac }), { encoding: 'utf8', mode: 0o600 });
  } catch {}
}

// ADV-03: Recovery material migration status tracking
function getRecoveryStatus() {
  const exists = fs.existsSync(RECOVERY_FILE);
  if (!exists) {
    return { exists: false, legacyBound: false };
  }
  if (!fs.existsSync(RECOVERY_STATUS_FILE)) {
    return { exists: true, legacyBound: false, statusUnknown: true };
  }
  try {
    const raw = JSON.parse(fs.readFileSync(RECOVERY_STATUS_FILE, 'utf8'));
    return { exists: true, legacyBound: !!raw.legacyBound, updatedAt: raw.updatedAt || null };
  } catch {
    return { exists: true, legacyBound: false };
  }
}

function setRecoveryLegacyBound(bound) {
  try {
    const data = JSON.stringify({ version: 1, legacyBound: !!bound, updatedAt: Date.now() });
    writeAtomicSync(RECOVERY_STATUS_FILE, data, { encoding: 'utf8', mode: 0o600 });
  } catch (err) {
    console.error('Failed to save recovery status:', err);
  }
}

// CRYPTO-02: Serialize all vault/backup decryption attempts via an async mutex queue
// so concurrent IPC calls cannot race lockout counters.
let _decryptMutexChain = Promise.resolve();
function runSerializedDecrypt(fn) {
  const run = _decryptMutexChain.then(fn, fn);
  _decryptMutexChain = run.then(() => {}, () => {});
  return run;
}

function isOnDiskVaultCiphertext(b64Str) {
  if (typeof b64Str !== 'string') return false;
  const candidate = b64Str.trim();
  if (!candidate || !fs.existsSync(DATA_FILE)) return false;
  try {
    const diskRaw = fs.readFileSync(DATA_FILE, 'utf8').trim();
    if (!diskRaw) return false;
    return safeCompare(candidate, diskRaw);
  } catch {
    return false;
  }
}

// AES-256-GCM şifre çözme — vaultKey ile
async function decryptData(b64Str, passwordStr) {
  return runSerializedDecrypt(async () => {
    // Girdi ve boyut doğrulaması (fuzzing ve bellek taşması koruması)
    if (typeof b64Str !== 'string' || b64Str.length < 80) {
      throw new Error('Invalid vault packet format: payload too short or invalid type');
    }
    if (b64Str.length > 50 * 1024 * 1024) {
      throw new Error('Invalid vault packet format: payload exceeds maximum allowable size (50MB)');
    }

    // Brute-force koruması: üstel geri çekilme
    const lockout = loadLockoutState();
    const now = Date.now();
    if (now < lockout.until) {
      const waitSec = Math.ceil((lockout.until - now) / 1000);
      throw new Error(`Too many attempts. Wait ${waitSec}s`);
    }

    const buf       = Buffer.from(b64Str, 'base64');
    const vaultSalt = buf.slice(0, 32);
    const iv        = buf.slice(32, 44);
    const tag       = buf.slice(44, 60);
    const data      = buf.slice(60);
    
    let vaultKey;
    
    // FIX-04 Pass 1: Try portable standard key first (no machineId)
    try {
      vaultKey = await deriveVaultKey(passwordStr, vaultSalt, false);
      const decipher = crypto.createDecipheriv('aes-256-gcm', vaultKey, iv);
      decipher.setAuthTag(tag);
      let dec1 = decipher.update(data);
      let dec2 = decipher.final();
      
      unsecureBuffer(vaultKey);
      zeroBuffer(vaultKey);
      
      secureBuffer(dec1); secureBuffer(dec2);
      const jsonStr = Buffer.concat([dec1, dec2]).toString('utf8');
      unsecureBuffer(dec1); unsecureBuffer(dec2);
      zeroBuffer(dec1); zeroBuffer(dec2);
      
      const matchedOnDiskVault = isOnDiskVaultCiphertext(b64Str);
      const parsedVault = JSON.parse(jsonStr);
      if (matchedOnDiskVault) {
        saveLockoutState(0, 0); // başarılı on-disk vault çözümü — sayacı sıfırla
        isUnlocked = true;
        powerMonitorManager.startIdleWatcher();
        if (parsedVault && parsedVault.type === 'fuin/vault' && Array.isArray(parsedVault.entries)) {
          setAuthoritativeVaultSession(parsedVault.entries, b64Str);
        }
      }
      return parsedVault;
    } catch (e) {
      if (vaultKey) { unsecureBuffer(vaultKey); zeroBuffer(vaultKey); }
      
      // FIX-04 Pass 2: Backward compatibility for existing hardware-bound vaults
      if (machineId) {
        try {
          vaultKey = await deriveVaultKey(passwordStr, vaultSalt, true);
          const decipher = crypto.createDecipheriv('aes-256-gcm', vaultKey, iv);
          decipher.setAuthTag(tag);
          let dec1 = decipher.update(data);
          let dec2 = decipher.final();
          
          unsecureBuffer(vaultKey);
          zeroBuffer(vaultKey);
          
          secureBuffer(dec1); secureBuffer(dec2);
          const jsonStr = Buffer.concat([dec1, dec2]).toString('utf8');
          unsecureBuffer(dec1); unsecureBuffer(dec2);
          zeroBuffer(dec1); zeroBuffer(dec2);
          
          const matchedOnDiskVault = isOnDiskVaultCiphertext(b64Str);
          console.log('[decryptData] Decrypted with legacy hardware-bound key (ready for portable re-encryption)');

          // ADV-03: If recovery material exists, record that it remains bound to legacy hardware
          if (matchedOnDiskVault && (fs.existsSync(RECOVERY_FILE) || fs.existsSync(MASTER_ENC_FILE))) {
            setRecoveryLegacyBound(true);
          }

          const parsedVault = JSON.parse(jsonStr);
          if (matchedOnDiskVault) {
            saveLockoutState(0, 0);
            isUnlocked = true;
            powerMonitorManager.startIdleWatcher();
            if (parsedVault && parsedVault.type === 'fuin/vault' && Array.isArray(parsedVault.entries)) {
              setAuthoritativeVaultSession(parsedVault.entries, b64Str);
            }
          }
          return parsedVault;
        } catch (e2) {
          if (vaultKey) { unsecureBuffer(vaultKey); vaultKey.fill(0); }
        }
      }
      
      lockout.count++;
      const delay = Math.min(1000 * Math.pow(2, lockout.count), 300000); // max 5 dk
      saveLockoutState(lockout.count, Date.now() + delay);
      throw new Error('Decryption failed');
    }
  });
}

function safeCompare(a, b) {
  const key = crypto.randomBytes(32);
  const h1 = crypto.createHmac('sha256', key).update(String(a)).digest();
  const h2 = crypto.createHmac('sha256', key).update(String(b)).digest();
  return crypto.timingSafeEqual(h1, h2);
}

ipcMain.on('open-url', (e, url) => {
  assertTrustedIpcSender(e);
  // Güvenlik: URL'yi doğrula — yalnızca https:// ve http:// kabul et
  try {
    const parsed = new URL(url);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      if (!parsed.username && !parsed.password) {
        shell.openExternal(parsed.href);
      }
    }
  } catch { /* geçersiz URL — yoksay */ }
});

// ── IPC: Temel crypto ─────────────────────────────────────────────
ipcMain.handle('encrypt',      async (event, { data, password }) => {
  assertTrustedIpcSender(event);
  return encryptData(data, password);
});
ipcMain.handle('decrypt',      async (event, { b64, password })  => {
  assertTrustedIpcSender(event);
  return decryptData(b64, password);
});

// Standalone backup decryption (supports Desktop 128MB & Mobile 64MB Argon2id profiles without altering vault unlock KDF)
async function decryptBackupPacket(b64Str, passwordStr, kdfTag) {
  if (!isUnlocked) {
    throw new Error('Vault is locked');
  }
  if (!argon2) {
    throw new Error('CRITICAL: Argon2 native module is unavailable; refusing insecure KDF downgrade.');
  }
  if (typeof b64Str !== 'string' || b64Str.length < 80 || b64Str.length > 70 * 1024 * 1024) {
    throw new Error('Invalid backup data');
  }
  if (typeof passwordStr !== 'string' || passwordStr.length > 1024) {
    throw new Error('Invalid password length');
  }

  const kdfPresets = {
    'argon2id-64m-3t-1p':  { memoryCost: 65536,  timeCost: 3, parallelism: 1 },
    'argon2id-128m-4t-1p': { memoryCost: 131072, timeCost: 4, parallelism: 1 },
  };
  const kdfOpts = (typeof kdfTag === 'string' && Object.prototype.hasOwnProperty.call(kdfPresets, kdfTag))
    ? kdfPresets[kdfTag]
    : kdfPresets['argon2id-128m-4t-1p'];

  const buf = Buffer.from(b64Str, 'base64');
  if (buf.length < 60) throw new Error('Invalid backup packet');
  const salt = buf.subarray(0, 32);
  const iv = buf.subarray(32, 44);
  const tag = buf.subarray(44, 60);
  const data = buf.subarray(60);

  const pwBuf = Buffer.from(passwordStr, 'utf8');
  secureBuffer(pwBuf);
  let key = null;
  let dec1 = null;
  let dec2 = null;

  try {
    const raw = await argon2.hash(pwBuf, {
      type: argon2.argon2id,
      salt,
      memoryCost: kdfOpts.memoryCost,
      timeCost: kdfOpts.timeCost,
      parallelism: kdfOpts.parallelism,
      hashLength: 32,
      raw: true,
    });
    key = Buffer.from(raw);
    secureBuffer(key);
    raw.fill(0);

    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    dec1 = decipher.update(data);
    dec2 = decipher.final();
    secureBuffer(dec1);
    secureBuffer(dec2);
    const jsonStr = Buffer.concat([dec1, dec2]).toString('utf8');
    return JSON.parse(jsonStr);
  } finally {
    unsecureBuffer(pwBuf);
    zeroBuffer(pwBuf);
    if (key) { unsecureBuffer(key); zeroBuffer(key); }
    if (dec1) { unsecureBuffer(dec1); zeroBuffer(dec1); }
    if (dec2) { unsecureBuffer(dec2); zeroBuffer(dec2); }
  }
}

ipcMain.handle('decrypt-backup', async (event, { b64, password, kdf } = {}) => {
  assertTrustedIpcSender(event);
  return runSerializedDecrypt(async () => {
    if (!isUnlocked) {
      throw new Error('Vault is locked');
    }
    const lockout = loadLockoutState();
    const now = Date.now();
    if (now < lockout.until) {
      const waitSec = Math.ceil((lockout.until - now) / 1000);
      throw new Error(`Too many attempts. Wait ${waitSec}s`);
    }
    try {
      return await decryptBackupPacket(b64, password, kdf);
    } catch (err) {
      if (err && err.message !== 'Vault is locked') {
        lockout.count++;
        const delay = Math.min(1000 * Math.pow(2, lockout.count), 300000);
        saveLockoutState(lockout.count, Date.now() + delay);
      }
      throw err;
    }
  });
});
ipcMain.handle('safe-compare', (_,    { a, b })              => safeCompare(a, b));

ipcMain.handle('zxcvbn', (_, password) => {
  if (!zxcvbn) return null;
  const r = zxcvbn(String(password || '').slice(0, 100));
  return {
    score: r.score,
    crackTime: r.crack_times_display.offline_slow_hashing_1e4_per_second,
    warning: r.feedback?.warning || '',
    suggestions: r.feedback?.suggestions || [],
  };
});

ipcMain.handle('crypto-info', () => ({
  argon2:      !!argon2,
  zxcvbn:      !!zxcvbn,
  dualKey:     true,
  separateSalts: true,
  // Vault KDF (portable-first, legacy fallback)
  vaultKdf:    argon2 ? 'Argon2id (128MB, 4 iter, portable-first)' : 'PBKDF2-SHA512 (310k iter)',
  kdf:         argon2 ? 'Argon2id (128MB, 4 iter, portable-first)' : 'PBKDF2-SHA512 (310k iter)',
  // Sync V2 KDF — Argon2id ONLY, PBKDF2 fallback yok
  syncKdf:     argon2 ? 'Argon2id V2 (64MB, t=3, p=4) — XChaCha20-Poly1305' : null,
  syncV2Ready: !!argon2, // Argon2 yoksa Sync V2 başlatılamaz
  argon2Warning: !argon2, // Renderer'da uyarı göstermek için
  guardedMemory: secureMemory.hasNativeGuard,
  postQuantumNative: releaseSignature.supportsNativeMlDsa65(),
  releaseSigMode: 'Ed25519 + ML-DSA-65',
  releaseSigEnforced: releaseSignature.isReleaseSignatureEnforced(),
}));

ipcMain.handle('get-app-version', () => app.getVersion());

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
  const sendToWindow = (channel, data) => {
    try { event?.sender?.send(channel, data); } catch {}
    try {
      if (mainWindow?.webContents && mainWindow.webContents !== event?.sender) {
        mainWindow.webContents.send(channel, data);
      }
    } catch {}
  };

  if (!isUnlocked || !_authoritativeVaultSession || !_authoritativeVaultSession.unlocked || !_authoritativeVaultSession.binding) {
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
    if (entryArray.length !== _authoritativeVaultSession.entryCount) {
      throw new Error(`SYNC_V2: Entry count mismatch — received ${entryArray.length}, authoritative vault contains ${_authoritativeVaultSession.entryCount}`);
    }

    // Check 2: Verify disk state consistency if hash is recorded
    if (_authoritativeVaultSession.dataFileHash && fs.existsSync(DATA_FILE)) {
      try {
        const currentDiskHash = crypto.createHash('sha256').update(fs.readFileSync(DATA_FILE)).digest('hex');
        if (!safeCompare(currentDiskHash, _authoritativeVaultSession.dataFileHash)) {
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

    if (!crypto.timingSafeEqual(candidateBinding, _authoritativeVaultSession.binding)) {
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
      if (mainWindow?.webContents) {
        mainWindow.webContents.send('lan-sync-applied', { entries: mergedEntries, stats });
      }
    },
    onDevicePaired: (device) => {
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
  if (!isUnlocked) {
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
  if (!isUnlocked) {
    throw new Error('Vault is locked');
  }
  const pm = getPairingManager();
  return pm.removePairedDevice(deviceId);
});

ipcMain.handle('lan-start-sync', async (event, { entries }) => {
  assertTrustedIpcSender(event);
  if (!isUnlocked) {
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

// ── IPC: Pano (Akıllı Hash Kontrollü & Kilit Korumalı) ────────────────
let clipboardTimer = null;
let lastCopiedHash = null;

ipcMain.handle('copy-secure', (event, text, durationMs = 30000) => {
  assertTrustedIpcSender(event);
  const str = String(text || '');
  clipboard.writeText(str);
  lastCopiedHash = crypto.createHash('sha256').update(str).digest('hex');
  if (clipboardTimer) clearTimeout(clipboardTimer);
  const safeDuration = Math.min(Math.max(Number(durationMs) || 30000, 1000), 120000);
  clipboardTimer = setTimeout(() => {
    try {
      const current = clipboard.readText();
      const currentHash = crypto.createHash('sha256').update(String(current)).digest('hex');
      if (lastCopiedHash && safeCompare(currentHash, lastCopiedHash)) {
        clipboard.writeText('');
        if (isWindowInactive()) {
          trayManager.showNotification('clipboardCleared');
        }
      }
    } catch {}
    clipboardTimer = null;
    lastCopiedHash = null;
    mainWindow?.webContents.send('clipboard-cleared');
  }, safeDuration);
  return true;
});

ipcMain.handle('cancel-clipboard-clear', () => {
  if (clipboardTimer) { clearTimeout(clipboardTimer); clipboardTimer = null; }
  try {
    const current = clipboard.readText();
    const currentHash = crypto.createHash('sha256').update(String(current)).digest('hex');
    if (lastCopiedHash && safeCompare(currentHash, lastCopiedHash)) {
      clipboard.writeText('');
    }
  } catch {}
  lastCopiedHash = null;
});

const MAX_BACKUP_SNAPSHOTS = 20;

function loadBackupLog(userDataDir = app.getPath('userData')) {
  const logPath = path.join(userDataDir, 'fuin.backup-log.json');
  if (!fs.existsSync(logPath)) {
    return { version: 1, entries: [], lastAutoHeal: null };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(logPath, 'utf8'));
    return {
      version: 1,
      entries: Array.isArray(parsed.entries) ? parsed.entries : [],
      lastAutoHeal: parsed.lastAutoHeal || null,
    };
  } catch {
    return { version: 1, entries: [], lastAutoHeal: null };
  }
}

function saveBackupLog(logObj, userDataDir = app.getPath('userData')) {
  try {
    const logPath = path.join(userDataDir, 'fuin.backup-log.json');
    const clean = {
      version: 1,
      entries: Array.isArray(logObj.entries) ? logObj.entries.slice(0, 100) : [],
      lastAutoHeal: logObj.lastAutoHeal || null,
    };
    writeAtomicSync(logPath, JSON.stringify(clean, null, 2), { encoding: 'utf8', mode: 0o600 });
  } catch (e) {
    console.error('Backup log save error:', e);
  }
}

function backupFile(sourcePath, reason = 'auto-save') {
  if (!fs.existsSync(sourcePath)) return null;
  try {
    const srcStat = fs.statSync(sourcePath);
    if (srcStat.size === 0) return null; // Never back up a 0-byte file

    const srcBuf = fs.readFileSync(sourcePath);
    const sha256 = crypto.createHash('sha256').update(srcBuf).digest('hex');

    const userDataDir = app.getPath('userData');
    const backupDir = path.join(userDataDir, 'backups');
    if (!fs.existsSync(backupDir)) fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });

    const ext = path.extname(sourcePath);
    const base = path.basename(sourcePath, ext);
    const targetName = `${base}${ext}`;
    const prefix = `${targetName}.`;

    const existingBefore = fs.readdirSync(backupDir)
      .filter(f => f.startsWith(prefix) && f.endsWith('.bak'))
      .map(f => ({ name: f, time: fs.statSync(path.join(backupDir, f)).mtime.getTime() }))
      .sort((a, b) => b.time - a.time);

    // Avoid redundant snapshots if newest backup already has identical SHA-256
    if (reason !== 'manual-snapshot' && existingBefore.length > 0) {
      try {
        const latestBuf = fs.readFileSync(path.join(backupDir, existingBefore[0].name));
        const latestSha = crypto.createHash('sha256').update(latestBuf).digest('hex');
        if (latestSha === sha256) {
          return { skipped: true, file: existingBefore[0].name, sha256, size: srcStat.size, reason };
        }
      } catch {}
    }

    const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
    let backupName = `${targetName}.${timestamp}.bak`;
    let backupPath = path.join(backupDir, backupName);
    let collisionIdx = 1;
    while (fs.existsSync(backupPath)) {
      backupName = `${targetName}.${timestamp}-${collisionIdx}.bak`;
      backupPath = path.join(backupDir, backupName);
      collisionIdx++;
    }

    fs.copyFileSync(sourcePath, backupPath);
    if (process.platform !== 'win32') {
      try { fs.chmodSync(backupPath, 0o600); } catch {}
    }

    const files = fs.readdirSync(backupDir)
      .filter(f => f.startsWith(prefix) && f.endsWith('.bak'))
      .map(f => ({ name: f, time: fs.statSync(path.join(backupDir, f)).mtime.getTime() }))
      .sort((a, b) => b.time - a.time);

    const removedNames = new Set();
    if (files.length > MAX_BACKUP_SNAPSHOTS) {
      for (let i = MAX_BACKUP_SNAPSHOTS; i < files.length; i++) {
        removedNames.add(files[i].name);
        try { fs.unlinkSync(path.join(backupDir, files[i].name)); } catch {}
      }
    }

    const log = loadBackupLog(userDataDir);
    const entry = {
      file: backupName,
      target: targetName,
      timestamp: Date.now(),
      iso: new Date().toISOString(),
      size: srcStat.size,
      sha256,
      reason: String(reason || 'auto-save'),
    };
    log.entries = [
      entry,
      ...log.entries.filter(e => e && e.file !== backupName && !removedNames.has(e.file)),
    ];
    saveBackupLog(log, userDataDir);
    return entry;
  } catch (e) {
    console.error('Backup error:', e);
    return null;
  }
}

function recoverZeroByteFile(targetFile, prefix) {
  const userDataDir = app.getPath('userData');
  const backupDir = path.join(userDataDir, 'backups');
  if (!fs.existsSync(backupDir)) return null;

  const files = fs.readdirSync(backupDir)
    .filter(f => f.startsWith(prefix) && f.endsWith('.bak'))
    .map(f => {
      try {
        const p = path.join(backupDir, f);
        return { name: f, path: p, stat: fs.lstatSync(p) };
      } catch {
        return null;
      }
    })
    .filter(f => f && f.stat.isFile() && !f.stat.isSymbolicLink() && f.stat.size > 0 && f.stat.size <= 50 * 1024 * 1024)
    .sort((a, b) => b.stat.mtime.getTime() - a.stat.mtime.getTime());

  if (files.length === 0) return null;

  const log = loadBackupLog(userDataDir);
  for (const candidate of files) {
    try {
      const recovered = fs.readFileSync(candidate.path, 'utf8');
      if (!recovered) continue;
      const actualSha = crypto.createHash('sha256').update(Buffer.from(recovered, 'utf8')).digest('hex');
      const logEntry = log.entries.find(e => e && e.file === candidate.name);
      if (logEntry && logEntry.sha256 && logEntry.sha256 !== actualSha) {
        console.warn(`[auto-heal] Skipping backup ${candidate.name}: SHA-256 mismatch`);
        continue;
      }
      console.warn(`[auto-heal] Recovered ${path.basename(targetFile)} from backup: ${candidate.name}`);
      writeAtomicSync(targetFile, recovered, { mode: 0o600 });
      log.lastAutoHeal = {
        target: path.basename(targetFile),
        recoveredFrom: candidate.name,
        timestamp: Date.now(),
        iso: new Date().toISOString(),
        sha256: actualSha,
      };
      saveBackupLog(log, userDataDir);
      return recovered;
    } catch {}
  }
  return null;
}

// ── IPC: Veri dosyası ─────────────────────────────────────────────
ipcMain.handle('load-data', () => {
  if (!fs.existsSync(DATA_FILE)) return null;
  const stat = fs.statSync(DATA_FILE);
  if (stat.size === 0) {
    console.warn('[load-data] DATA_FILE is 0 bytes. Attempting recovery from latest backup...');
    const recovered = recoverZeroByteFile(DATA_FILE, 'fuin.enc.');
    if (recovered !== null) return recovered;
  }
  return fs.readFileSync(DATA_FILE, 'utf8');
});
ipcMain.handle('save-data', (event, enc) => { 
  assertTrustedIpcSender(event);
  if (!isUnlocked && fs.existsSync(DATA_FILE)) {
    throw new Error('Vault is locked');
  }
  isUnlocked = true;
  powerMonitorManager.startIdleWatcher();
  backupFile(DATA_FILE, 'auto-save');
  writeAtomicSync(DATA_FILE, enc, { encoding: 'utf8', mode: 0o600 }); 
  if (_authoritativeVaultSession) {
    try {
      _authoritativeVaultSession.dataFileHash = crypto.createHash('sha256').update(String(enc)).digest('hex');
    } catch {}
  }
  return true; 
});
ipcMain.handle('data-exists', () => fs.existsSync(DATA_FILE));

// ── IPC: Recovery ─────────────────────────────────────────────────
ipcMain.handle('save-recovery-pair', (event, payload, maybeMasterEnc) => {
  assertTrustedIpcSender(event);
  if (!isUnlocked && fs.existsSync(DATA_FILE)) {
    throw new Error('Vault is locked');
  }
  let recoveryData, masterEncData;
  if (payload && typeof payload === 'object' && !Buffer.isBuffer(payload)) {
    recoveryData = payload.recovery || payload.recoveryData;
    masterEncData = payload.masterEnc || payload.masterEncData;
  } else {
    recoveryData = payload;
    masterEncData = maybeMasterEnc;
  }
  return saveRecoveryPairSync(recoveryData, masterEncData);
});
// DEPRECATED (IPC-IPC-01): Standalone recovery/master handlers are deprecated and removed
// from preload.js to prevent split-write desynchronization. Retained strictly for test harness compatibility.
ipcMain.handle('save-recovery', (event, d) => { 
  assertTrustedIpcSender(event);
  if (!isUnlocked && fs.existsSync(DATA_FILE)) {
    throw new Error('Vault is locked');
  }
  backupFile(RECOVERY_FILE, 'recovery-save');
  writeAtomicSync(RECOVERY_FILE, d, { encoding: 'utf8', mode: 0o600 }); 
  setRecoveryLegacyBound(false);
  return true; 
});
ipcMain.handle('load-recovery', () => {
  if (!fs.existsSync(RECOVERY_FILE)) return null;
  const stat = fs.statSync(RECOVERY_FILE);
  if (stat.size === 0) {
    console.warn('[load-recovery] RECOVERY_FILE is 0 bytes. Attempting recovery from latest backup...');
    const recovered = recoverZeroByteFile(RECOVERY_FILE, 'fuin.recovery.');
    if (recovered !== null) return recovered;
  }
  return fs.readFileSync(RECOVERY_FILE, 'utf8');
});
ipcMain.handle('recovery-exists', () => fs.existsSync(RECOVERY_FILE));
ipcMain.handle('get-recovery-status', () => getRecoveryStatus());

// DEPRECATED (IPC-IPC-01): Standalone master.enc writer is deprecated and removed
// from preload.js to prevent split-write desynchronization. Retained strictly for test harness compatibility.
// master.enc — şifre değiştirmek için vault'u yeniden şifrelemede kullanılır
// localStorage yerine bu dosya kullanılır; renderer erişemez, yalnızca IPC üzerinden
ipcMain.handle('save-master-enc', (event, d) => { 
  assertTrustedIpcSender(event);
  if (!isUnlocked && fs.existsSync(DATA_FILE)) {
    throw new Error('Vault is locked');
  }
  backupFile(MASTER_ENC_FILE, 'master-enc-save');
  writeAtomicSync(MASTER_ENC_FILE, d, { encoding: 'utf8', mode: 0o600 }); 
  return true; 
});
ipcMain.handle('load-master-enc', () => {
  if (!fs.existsSync(MASTER_ENC_FILE)) return null;
  const stat = fs.statSync(MASTER_ENC_FILE);
  if (stat.size === 0) {
    console.warn('[load-master-enc] MASTER_ENC_FILE is 0 bytes. Attempting recovery from latest backup...');
    const recovered = recoverZeroByteFile(MASTER_ENC_FILE, 'fuin.master.enc.');
    if (recovered !== null) return recovered;
  }
  return fs.readFileSync(MASTER_ENC_FILE, 'utf8');
});

// ── IPC: Tam sıfırlama ────────────────────────────────────────────
ipcMain.handle('full-reset', async (event) => {
  assertTrustedIpcSender(event);
  if (dialog && typeof dialog.showMessageBox === 'function') {
    const lang = (typeof trayManager !== 'undefined' && trayManager && typeof trayManager.getLanguage === 'function')
      ? trayManager.getLanguage()
      : 'tr';
    const isEn = lang === 'en';
    const res = await dialog.showMessageBox(mainWindow || undefined, {
      type: 'warning',
      buttons: isEn ? ['Cancel', 'Erase All Data'] : ['Vazgeç', 'Tüm Verileri Sil'],
      defaultId: 0,
      cancelId: 0,
      noLink: true,
      title: isEn ? 'Confirm Vault Reset' : 'Kasa Sıfırlama Onayı',
      message: isEn
        ? 'All passwords, recovery keys, and local backups will be permanently erased.'
        : 'Tüm parolalar, kurtarma anahtarları ve yerel yedekler kalıcı olarak silinecek.',
      detail: isEn
        ? 'This action cannot be undone. Proceed only if you intend to wipe Fuin.'
        : 'Bu işlem geri alınamaz. Yalnızca Fuin verilerini tamamen sıfırlamak istiyorsanız devam edin.',
    });
    if (!res || res.response !== 1) {
      return false;
    }
  }
  isUnlocked = false;
  passkeyApprovalStore.clear();
  powerMonitorManager.stopIdleWatcher();
  syncV2.cancelSyncSession();
  clearAuthoritativeVaultSession();
  if (_ephemeralLanServer) {
    try { _ephemeralLanServer.stop('full-reset'); } catch {}
  }
  if (_pairingManager && typeof _pairingManager.clearAll === 'function') {
    try { _pairingManager.clearAll(); } catch {}
  }
  const userDataDir = app.getPath('userData');
  try { if (fs.existsSync(DATA_FILE))       fs.unlinkSync(DATA_FILE);       } catch {}
  try { if (fs.existsSync(RECOVERY_FILE))   fs.unlinkSync(RECOVERY_FILE);   } catch {}
  try { if (fs.existsSync(MASTER_ENC_FILE)) fs.unlinkSync(MASTER_ENC_FILE); } catch {}
  try { if (fs.existsSync(RECOVERY_STATUS_FILE)) fs.unlinkSync(RECOVERY_STATUS_FILE); } catch {}
  try { if (fs.existsSync(BACKUP_LOG_FILE)) fs.unlinkSync(BACKUP_LOG_FILE); } catch {}
  try {
    const touchIdFile = path.join(userDataDir, 'fuin.touchid.enc');
    if (fs.existsSync(touchIdFile)) fs.unlinkSync(touchIdFile);
  } catch {}
  try {
    const lockoutFile = path.join(userDataDir, 'fuin.lockout');
    if (fs.existsSync(lockoutFile)) fs.unlinkSync(lockoutFile);
  } catch {}
  try {
    const backupDir = path.join(userDataDir, 'backups');
    if (fs.existsSync(backupDir)) fs.rmSync(backupDir, { recursive: true, force: true });
  } catch {}
  return true;
});

// ── IPC: Yedek Klasörü & Yedek Geçmişi ────────────────────────────
function listVaultBackups(userDataDir = app.getPath('userData')) {
  const backupDir = path.join(userDataDir, 'backups');
  const log = loadBackupLog(userDataDir);
  if (!fs.existsSync(backupDir)) {
    return { ok: true, backups: [], snapshots: [], lastAutoHeal: log.lastAutoHeal || null, totalCount: 0 };
  }
  const files = fs.readdirSync(backupDir)
    .filter(f => f.startsWith('fuin.enc.') && f.endsWith('.bak'))
    .map(f => {
      try {
        const fullPath = path.join(backupDir, f);
        const stat = fs.lstatSync(fullPath);
        if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 50 * 1024 * 1024) return null;
        const logEntry = log.entries.find(e => e && e.file === f);
        let actualSha = '';
        if (stat.size > 0) {
          try {
            actualSha = crypto.createHash('sha256').update(fs.readFileSync(fullPath)).digest('hex');
          } catch {}
        }
        const verified = stat.size > 0 && (!!actualSha) && (!logEntry || !logEntry.sha256 || logEntry.sha256 === actualSha);
        return {
          file: f,
          filename: f,
          timestamp: logEntry?.timestamp || stat.mtime.getTime(),
          iso: logEntry?.iso || stat.mtime.toISOString(),
          size: stat.size,
          sha256: actualSha ? actualSha.slice(0, 12) : '',
          fullSha256: actualSha,
          reason: logEntry?.reason || 'auto-save',
          verified,
          integrityOk: verified,
        };
      } catch {
        return null;
      }
    })
    .filter(Boolean)
    .sort((a, b) => b.timestamp - a.timestamp);

  return {
    ok: true,
    backups: files,
    snapshots: files,
    lastAutoHeal: log.lastAutoHeal || null,
    totalCount: files.length,
  };
}

ipcMain.handle('open-backup-folder', async () => {
  const backupDir = path.join(app.getPath('userData'), 'backups');
  if (!fs.existsSync(backupDir)) fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });
  await shell.openPath(backupDir);
  return true;
});

ipcMain.handle('get-backup-list', () => {
  return listVaultBackups();
});

ipcMain.handle('create-manual-backup', (event) => {
  assertTrustedIpcSender(event);
  if (!isUnlocked) {
    return { ok: false, error: 'vault-locked' };
  }
  const bData = backupFile(DATA_FILE, 'manual-snapshot');
  if (fs.existsSync(RECOVERY_FILE)) backupFile(RECOVERY_FILE, 'manual-snapshot');
  if (fs.existsSync(MASTER_ENC_FILE)) backupFile(MASTER_ENC_FILE, 'manual-snapshot');
  return {
    ok: !!bData,
    backup: bData,
    ...listVaultBackups(),
  };
});

ipcMain.handle('restore-backup-snapshot', (event, payload) => {
  assertTrustedIpcSender(event);
  const filename = payload && typeof payload === 'object' ? payload.filename : payload;
  if (!filename || typeof filename !== 'string') {
    return { ok: false, error: 'invalid-filename' };
  }
  if (path.basename(filename) !== filename || !/^fuin\.enc\.[0-9A-Za-z_-]+\.bak$/.test(filename)) {
    return { ok: false, error: 'invalid-filename' };
  }
  if (!isUnlocked) {
    return { ok: false, error: 'vault-locked' };
  }
  const userDataDir = app.getPath('userData');
  const backupDir = path.join(userDataDir, 'backups');
  const fullPath = path.join(backupDir, filename);
  if (!fs.existsSync(fullPath)) {
    return { ok: false, error: 'not-found' };
  }
  let stat;
  try {
    stat = fs.lstatSync(fullPath);
  } catch {
    return { ok: false, error: 'not-found' };
  }
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size <= 0 || stat.size > 50 * 1024 * 1024) {
    return { ok: false, error: 'corrupted-backup' };
  }
  const ciphertext = fs.readFileSync(fullPath, 'utf8');
  if (typeof ciphertext !== 'string' || ciphertext.trim().length === 0) {
    return { ok: false, error: 'corrupted-backup' };
  }
  const actualSha = crypto.createHash('sha256').update(Buffer.from(ciphertext, 'utf8')).digest('hex');
  const log = loadBackupLog(userDataDir);
  const logEntry = log.entries.find(e => e && e.file === filename);
  if (logEntry && logEntry.sha256 && logEntry.sha256 !== actualSha) {
    return { ok: false, error: 'integrity-mismatch' };
  }
  // Take a protective pre-restore snapshot of current DATA_FILE
  if (fs.existsSync(DATA_FILE)) {
    backupFile(DATA_FILE, 'pre-restore');
  }
  writeAtomicSync(DATA_FILE, ciphertext, { encoding: 'utf8', mode: 0o600 });
  if (_authoritativeVaultSession) {
    try {
      _authoritativeVaultSession.dataFileHash = actualSha;
    } catch {}
  }
  return { ok: true, ciphertext, sha256: actualSha, file: filename };
});

// ── IPC: Dosya dialogları ─────────────────────────────────────────
ipcMain.handle('export-file', async (event, { content, defaultName, filters }) => {
  assertTrustedIpcSender(event);
  if (typeof content !== 'string' || content.length > 100 * 1024 * 1024) return false;
  const { filePath } = await dialog.showSaveDialog(mainWindow, { defaultPath: defaultName, filters });
  if (filePath) {
    writeAtomicSync(filePath, content, { encoding: 'utf8', mode: 0o600 });
    return true;
  }
  return false;
});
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

ipcMain.handle('import-file', async (event, { filters }) => {
  assertTrustedIpcSender(event);
  const { filePaths } = await dialog.showOpenDialog(mainWindow, { filters, properties: ['openFile'] });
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
  if (!isUnlocked) throw new Error('Vault is locked');
  const { canceled, filePaths } = await dialog.showOpenDialog(mainWindow, {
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
    _pendingKdbxImportPath = selectedPath;
    return { ok: true, fileName: path.basename(selectedPath) };
  } catch (err) {
    return { ok: false, error: err && err.message ? err.message : 'read-failed' };
  }
});

ipcMain.handle('kdbx-decrypt-selected', async (event, { password } = {}) => {
  assertTrustedIpcSender(event);
  if (!isUnlocked) throw new Error('Vault is locked');
  if (!_pendingKdbxImportPath) {
    return { ok: false, error: 'no-pending-file' };
  }
  if (typeof password !== 'string' || password.length === 0 || password.length > 1024) {
    return { ok: false, error: 'invalid-password' };
  }
  try {
    const stat = fs.lstatSync(_pendingKdbxImportPath);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 50 * 1024 * 1024) {
      _pendingKdbxImportPath = null;
      return { ok: false, error: 'invalid-file' };
    }
    const buf = fs.readFileSync(_pendingKdbxImportPath);
    const res = await kdbxService.importKdbxBuffer(buf, password);
    _pendingKdbxImportPath = null;
    return { ok: true, format: 'kdbx', entries: res.entries, count: res.count, skippedCount: res.skippedCount };
  } catch (err) {
    const msg = err && err.message ? err.message : String(err);
    const code = /Unsupported KDBX version/i.test(msg) ? 'unsupported-version' : 'decrypt-failed';
    return { ok: false, error: code, message: msg };
  }
});

ipcMain.handle('kdbx-clear-pending-import', (event) => {
  assertTrustedIpcSender(event);
  _pendingKdbxImportPath = null;
  return true;
});

// ── IPC: SSH Anahtarları & Yerel SSH Agent ────────────────────────
let sshAgentServer = null;

function getSshAgentConfigPath() {
  return path.join(app.getPath('userData'), 'fuin.ssh-agent.json');
}

function loadSshAgentConfig() {
  const defaults = { enabled: false, requireApproval: true };
  try {
    const p = getSshAgentConfigPath();
    if (!fs.existsSync(p)) return defaults;
    const st = fs.lstatSync(p);
    if (st.isSymbolicLink() || !st.isFile()) return defaults;
    const parsed = JSON.parse(fs.readFileSync(p, 'utf8'));
    return {
      enabled: Boolean(parsed && parsed.enabled),
      requireApproval: parsed && typeof parsed.requireApproval === 'boolean' ? parsed.requireApproval : true,
    };
  } catch {
    return defaults;
  }
}

function saveSshAgentConfig(cfg) {
  const clean = {
    enabled: Boolean(cfg && cfg.enabled),
    requireApproval: cfg && typeof cfg.requireApproval === 'boolean' ? cfg.requireApproval : true,
  };
  writeAtomicSync(getSshAgentConfigPath(), JSON.stringify(clean, null, 2), { encoding: 'utf8', mode: 0o600 });
  return clean;
}

function sanitizePromptText(val, maxLen = 128) {
  return String(val || '')
    .replace(/[\u0000-\u001f\u007f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function initSshAgent() {
  if (sshAgentServer) return sshAgentServer;
  sshAgentServer = createSshAgentServer({
    getIsUnlocked: () => isUnlocked,
    onActivity: () => powerMonitorManager.recordActivity(),
    onSignApproval: async ({ title, fingerprint }) => {
      const cfg = loadSshAgentConfig();
      if (!cfg.requireApproval) return true;
      const safeTitle = sanitizePromptText(title || 'SSH Key', 80);
      const safeFp = sanitizePromptText(fingerprint || '', 80);
      if (
        process.platform === 'darwin' &&
        systemPreferences &&
        typeof systemPreferences.canPromptTouchID === 'function' &&
        systemPreferences.canPromptTouchID()
      ) {
        try {
          await systemPreferences.promptTouchID(`SSH imza onayı: ${safeTitle} (${safeFp})`);
          return true;
        } catch {
          return false;
        }
      }
      if (!mainWindow || mainWindow.isDestroyed()) return false;
      const res = await dialog.showMessageBox(mainWindow, {
        type: 'question',
        buttons: ['Reddet', 'İmzala'],
        defaultId: 1,
        cancelId: 0,
        noLink: true,
        title: 'Fuin SSH Agent',
        message: `"${safeTitle}" SSH anahtarı ile imza isteği`,
        detail: `Parmak izi: ${safeFp}`,
      });
      return res.response === 1;
    },
  });
  const cfg = loadSshAgentConfig();
  if (cfg.enabled) {
    sshAgentServer.start().catch(() => {});
  }
  return sshAgentServer;
}

ipcMain.handle('ssh-generate-key', (event, { algorithm, comment } = {}) => {
  assertTrustedIpcSender(event);
  if (!isUnlocked) throw new Error('Vault is locked');
  const res = sshKeyEngine.generateSshKeyPair(algorithm || 'ed25519', comment || 'fuin');
  return {
    algorithm: res.algorithm,
    keyType: res.keyType,
    privateKeyPem: res.privateKeyPem,
    authorizedKey: res.authorizedKey,
    fingerprint: res.fingerprint,
  };
});

ipcMain.handle('ssh-parse-private-key', (event, { privateKeyPem, comment } = {}) => {
  assertTrustedIpcSender(event);
  if (!isUnlocked) throw new Error('Vault is locked');
  const res = sshKeyEngine.parsePrivateKey(privateKeyPem, comment || 'fuin');
  return {
    algorithm: res.algorithm,
    keyType: res.keyType,
    privateKeyPem: res.privateKeyPem,
    authorizedKey: res.authorizedKey,
    fingerprint: res.fingerprint,
  };
});

ipcMain.handle('ssh-agent-get-status', (event) => {
  assertTrustedIpcSender(event);
  const cfg = loadSshAgentConfig();
  const agent = initSshAgent();
  return {
    ...cfg,
    ...agent.getStatus(),
  };
});

ipcMain.handle('ssh-agent-set-config', async (event, nextCfg = {}) => {
  assertTrustedIpcSender(event);
  if (!isUnlocked) throw new Error('Vault is locked');
  const cur = loadSshAgentConfig();
  const updated = saveSshAgentConfig({
    enabled: typeof nextCfg.enabled === 'boolean' ? nextCfg.enabled : cur.enabled,
    requireApproval: typeof nextCfg.requireApproval === 'boolean' ? nextCfg.requireApproval : cur.requireApproval,
  });
  const agent = initSshAgent();
  if (updated.enabled) {
    await agent.start();
  } else {
    await agent.stop();
  }
  return {
    ...updated,
    ...agent.getStatus(),
  };
});

ipcMain.handle('ssh-agent-sync-keys', (event, { keys } = {}) => {
  assertTrustedIpcSender(event);
  const agent = initSshAgent();
  if (!isUnlocked) {
    agent.wipeKeys();
    return { synced: 0 };
  }
  const count = agent.syncKeys(Array.isArray(keys) ? keys : []);
  return { synced: count };
});

// ── IPC: Passkeys (WebAuthn / FIDO2) ──────────────────────────────
let _passkeyApprovalInFlight = false;

function isTouchIdPromptAvailable() {
  return Boolean(
    process.platform === 'darwin' &&
    systemPreferences &&
    typeof systemPreferences.canPromptTouchID === 'function' &&
    systemPreferences.canPromptTouchID()
  );
}

async function promptPasskeyApproval(mode, { rpId, origin, userName } = {}) {
  const safeRp = sanitizePromptText(rpId, 128);
  const safeOrigin = sanitizePromptText(origin, 160);
  const safeUser = sanitizePromptText(userName, 128);
  const lang = (typeof trayManager !== 'undefined' && trayManager && typeof trayManager.getLanguage === 'function')
    ? trayManager.getLanguage()
    : 'tr';
  const isEn = lang === 'en';
  const actionText = mode === 'create'
    ? (isEn
      ? `Create Passkey (${safeRp}${safeUser ? ' — ' + safeUser : ''})`
      : `Passkey oluştur (${safeRp}${safeUser ? ' — ' + safeUser : ''})`)
    : (isEn
      ? `Sign in with Passkey (${safeRp}${safeUser ? ' — ' + safeUser : ''})`
      : `Passkey ile giriş yap (${safeRp}${safeUser ? ' — ' + safeUser : ''})`);
  const fallbackNote = isEn
    ? 'Select "Hand off to Browser" to use your device or hardware security key instead.'
    : 'İsterseniz "Tarayıcıya Devret" seçerek cihazın veya donanım anahtarının yerleşik Passkey akışını kullanabilirsiniz.';
  const originDetail = safeOrigin && safeOrigin !== `https://${safeRp}`
    ? `${isEn ? 'Origin' : 'Kaynak'}: ${safeOrigin}\n\n${fallbackNote}`
    : fallbackNote;

  if (isTouchIdPromptAvailable()) {
    try {
      await systemPreferences.promptTouchID(actionText);
      return true;
    } catch {
      return false;
    }
  }
  if (!mainWindow || mainWindow.isDestroyed()) return false;
  const res = await dialog.showMessageBox(mainWindow, {
    type: 'question',
    buttons: isEn
      ? ['Hand off to Browser', mode === 'create' ? 'Create Passkey' : 'Sign In']
      : ['Tarayıcıya Devret', mode === 'create' ? 'Passkey Oluştur' : 'Giriş Yap'],
    defaultId: 1,
    cancelId: 0,
    noLink: true,
    title: 'Fuin Passkey',
    message: actionText,
    detail: originDetail,
  });
  return res.response === 1;
}

async function promptPasskeyAccountChoice({ rpId, origin, candidates } = {}) {
  if (!mainWindow || mainWindow.isDestroyed()) return null;
  if (!Array.isArray(candidates) || candidates.length === 0) return null;
  const shown = candidates.slice(0, 6);
  const safeRp = sanitizePromptText(rpId, 128);
  const safeOrigin = sanitizePromptText(origin, 160);
  const lang = (typeof trayManager !== 'undefined' && trayManager && typeof trayManager.getLanguage === 'function')
    ? trayManager.getLanguage()
    : 'tr';
  const isEn = lang === 'en';
  const labels = shown.map((c, idx) => {
    const u = sanitizePromptText(c && c.userName, 64);
    const r = sanitizePromptText(c && c.rpName, 48);
    if (u) return u;
    if (r && r.toLowerCase() !== safeRp.toLowerCase()) return r;
    return `Passkey #${idx + 1}`;
  });
  const cancelLabel = isEn ? 'Hand off to Browser' : 'Tarayıcıya Devret';
  const buttons = [...labels, cancelLabel];
  const cancelId = buttons.length - 1;
  const detailLines = [];
  if (safeOrigin && safeOrigin !== `https://${safeRp}`) {
    detailLines.push(`${isEn ? 'Origin' : 'Kaynak'}: ${safeOrigin}`);
  }
  detailLines.push(
    isEn
      ? 'Choose which Passkey account to sign in with. Private keys remain encrypted until you approve.'
      : 'Giriş yapmak istediğiniz Passkey hesabını seçin. Özel anahtarlar siz onaylayana kadar şifreli kalır.'
  );
  const res = await dialog.showMessageBox(mainWindow, {
    type: 'question',
    buttons,
    defaultId: 0,
    cancelId,
    noLink: true,
    title: 'Fuin Passkey',
    message: isEn ? `Choose Passkey for ${safeRp}` : `${safeRp} için Passkey seçin`,
    detail: detailLines.join('\n\n'),
  });
  if (!res || res.response < 0 || res.response >= shown.length) {
    return null;
  }
  return shown[res.response];
}

ipcMain.handle('passkey-create-crypto', async (event, req = {}) => {
  assertTrustedIpcSender(event);
  if (!isUnlocked) return { ok: false, fallback: true, error: 'locked' };
  if (_passkeyApprovalInFlight) return { ok: false, fallback: true, error: 'busy' };
  _passkeyApprovalInFlight = true;
  try {
    const validated = passkeyEngine.resolveAndValidateRpId(req.rpId, req.origin);
    passkeyEngine.selectSupportedAlg(req.pubKeyCredParams);
    const approved = await promptPasskeyApproval('create', {
      rpId: validated.rpId,
      origin: validated.origin,
      userName: req.userName || req.userDisplayName || '',
    });
    if (!approved) return { ok: false, fallback: true, error: 'user-declined' };
    const created = passkeyEngine.createPasskeyCredential(req);
    return { ok: true, ...created };
  } catch (err) {
    return { ok: false, fallback: true, error: err && err.message ? err.message : 'create-failed' };
  } finally {
    _passkeyApprovalInFlight = false;
  }
});

// Pre-decryption Passkey account selection + OS approval (private keys stay encrypted in renderer until approved)
ipcMain.handle('passkey-approve-get', async (event, req = {}) => {
  assertTrustedIpcSender(event);
  if (!isUnlocked) return { ok: false, fallback: true, error: 'locked' };
  if (_passkeyApprovalInFlight) return { ok: false, fallback: true, error: 'busy' };
  _passkeyApprovalInFlight = true;
  try {
    const validated = passkeyEngine.resolveAndValidateRpId(req && req.rpId, req && req.origin);
    const rawCandidates = Array.isArray(req && req.candidates) ? req.candidates : [];
    const candidates = rawCandidates
      .filter((c) => c && typeof c.id === 'string' && c.id && typeof c.credentialId === 'string' && c.credentialId)
      .slice(0, 16);
    if (candidates.length === 0) {
      return { ok: false, fallback: true, error: 'no-matching-passkey' };
    }

    let chosen = candidates[0];
    if (candidates.length > 1) {
      chosen = await promptPasskeyAccountChoice({
        rpId: validated.rpId,
        origin: validated.origin,
        candidates,
      });
      if (!chosen) return { ok: false, fallback: true, error: 'user-declined' };
      // On macOS with Touch ID, also require biometric UV after choosing the account
      if (isTouchIdPromptAvailable()) {
        const uvOk = await promptPasskeyApproval('get', {
          rpId: validated.rpId,
          origin: validated.origin,
          userName: chosen.userName || chosen.rpName || '',
        });
        if (!uvOk) return { ok: false, fallback: true, error: 'user-declined' };
      }
    } else {
      const approved = await promptPasskeyApproval('get', {
        rpId: validated.rpId,
        origin: validated.origin,
        userName: chosen.userName || chosen.rpName || '',
      });
      if (!approved) return { ok: false, fallback: true, error: 'user-declined' };
    }

    const approvalToken = passkeyApprovalStore.issue({
      rpId: validated.rpId,
      origin: validated.origin,
      candidateId: chosen.id,
      credentialId: chosen.credentialId,
    });
    return { ok: true, selectedId: chosen.id, approvalToken };
  } catch (err) {
    return { ok: false, fallback: true, error: err && err.message ? err.message : 'approval-failed' };
  } finally {
    _passkeyApprovalInFlight = false;
  }
});

ipcMain.handle('passkey-sign-crypto', async (event, { record, req, approvalToken } = {}) => {
  assertTrustedIpcSender(event);
  if (!isUnlocked) return { ok: false, fallback: true, error: 'locked' };
  if (_passkeyApprovalInFlight) return { ok: false, fallback: true, error: 'busy' };
  _passkeyApprovalInFlight = true;
  try {
    const validated = passkeyEngine.resolveAndValidateRpId(req && req.rpId, req && req.origin);
    if (typeof approvalToken === 'string' && approvalToken.length > 0) {
      const consumed = passkeyApprovalStore.consume(approvalToken, {
        rpId: validated.rpId,
        origin: validated.origin,
        credentialId: record && record.passkeyCredentialId ? String(record.passkeyCredentialId) : '',
      });
      if (!consumed) {
        return { ok: false, fallback: true, error: 'invalid-approval-token' };
      }
    } else {
      const approved = await promptPasskeyApproval('get', {
        rpId: validated.rpId,
        origin: validated.origin,
        userName: record && (record.passkeyUserName || record.username) ? (record.passkeyUserName || record.username) : '',
      });
      if (!approved) return { ok: false, fallback: true, error: 'user-declined' };
    }
    const signed = passkeyEngine.signPasskeyAssertion(record, req);
    return { ok: true, ...signed };
  } catch (err) {
    return { ok: false, fallback: true, error: err && err.message ? err.message : 'sign-failed' };
  } finally {
    if (record && typeof record === 'object' && 'passkeyPrivateKey' in record) {
      record.passkeyPrivateKey = '';
    }
    _passkeyApprovalInFlight = false;
  }
});

ipcMain.handle('export-kdbx-file', async (event, { entries, password, defaultName } = {}) => {
  assertTrustedIpcSender(event);
  if (!isUnlocked) throw new Error('Vault is locked');
  if (!Array.isArray(entries)) throw new Error('Invalid entries array');
  if (typeof password !== 'string' || password.length === 0 || password.length > 1024) {
    throw new Error('Invalid password');
  }
  const safeName = (typeof defaultName === 'string' && defaultName.trim())
    ? path.basename(defaultName.trim())
    : 'fuin-vault.kdbx';
  const { canceled, filePath } = await dialog.showSaveDialog(mainWindow, {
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

// ── IPC: Uygulama İçi Güncelleme Yöneticisi ────────────────────────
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
    const stdMatch = line.match(/^([0-9a-f]{64})\s+\*?(.+)$/i);
    if (stdMatch) {
      const hash = stdMatch[1].toLowerCase();
      const entryName = stdMatch[2].trim().replace(/^["'`]|["'`]$/g, '').replace(/\\/g, '/');
      const entryBase = path.basename(entryName).toLowerCase();
      if (entryBase === targetBase || normalizeUpdateAssetName(entryBase) === targetNorm) {
        return hash;
      }
      continue;
    }

    // BSD shasum format: "SHA256 (filename) = <64-hex>"
    const bsdMatch = line.match(/^SHA-?256\s*\((.+)\)\s*=\s*([0-9a-f]{64})$/i);
    if (bsdMatch) {
      const entryName = bsdMatch[1].trim().replace(/\\/g, '/');
      const hash = bsdMatch[2].toLowerCase();
      const entryBase = path.basename(entryName).toLowerCase();
      if (entryBase === targetBase || normalizeUpdateAssetName(entryBase) === targetNorm) {
        return hash;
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

async function fetchExpectedSha256FromChecksumsUrl(checksumUrl, safeFilename, opts = {}) {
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
    });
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
    });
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

// ═══════════════════════════════════════════════════════════════════
// TARAYICI EKLENTİSİ KÖPRÜSÜ
// Mimari: Eklenti (background.js) ⇄ Native Messaging Host (ayrı process,
// stdin/stdout) ⇄ [bu yerel socket] ⇄ main.js ⇄ (IPC) ⇄ renderer.
//
// main.js şifre çözülmüş vault verisini TUTMAZ — sadece köprü görevi
// görür. Gerçek arama/ifşa işlemi renderer'daki `entries` (bellekte,
// sadece kilit açıkken var olan) üzerinde yapılır. Böylece mimari
// prensip korunur: decrypted veri her zaman tek yerde (renderer RAM'i).
//
// Güvenlik notu (bilinçli sınırlama — v1):
// - Socket sadece localhost'ta (unix socket / named pipe), ağa açık değil.
// - Basit paylaşılan token ile eşleşme yapılır (fuin.ext-token dosyası).
//   Bu, "hangi process bağlanıyor" garantisi vermez — aynı kullanıcı
//   hesabındaki başka bir process de token dosyasını okuyup bağlanabilir.
//   Güçlü izolasyon için ileride OS keyring / code-signing doğrulaması
//   eklenmeli. Şimdilik "rastgele internet sitesi bu sokete bağlanamaz"
//   seviyesinde bir koruma sağlıyor, "aynı makinedeki kötü niyetli
//   process" tehdidine karşı tam koruma DEĞİL.
// - `reveal` (gerçek şifreyi açığa çıkarma) her zaman kullanıcıya
//   renderer'da bir onay modalı gösterir — sessizce asla şifre sızdırılmaz.
// ═══════════════════════════════════════════════════════════════════
// FAZ 4 — BROWSER EXTENSION BRIDGE & NATIVE MESSAGING
// Delegated to main/extensionBridge.js
// ═══════════════════════════════════════════════════════════════════
const extensionBridge = require('./main/extensionBridge');

const PUBLISHED_CHROME_EXTENSION_ID = process.env.FUIN_CHROME_EXTENSION_ID || '';
const EXTRA_CHROME_ORIGINS = process.env.FUIN_CHROME_ORIGINS
  ? process.env.FUIN_CHROME_ORIGINS.split(',').map(s => s.trim()).filter(Boolean)
  : [];

const KNOWN_EXTENSION_IDS = {
  chromeOrigins: [
    ...(PUBLISHED_CHROME_EXTENSION_ID ? [`chrome-extension://${PUBLISHED_CHROME_EXTENSION_ID}/`] : []),
    ...EXTRA_CHROME_ORIGINS,
  ],
  firefoxIds: ['fuin-app@sombo.dev', 'fuin@sombo.dev'],
};

function writeNativeHostManifest(targetPath, key, values) {
  return extensionBridge.writeNativeHostManifest(targetPath, key, values, app);
}

function registerWindowsRegistryKey(subKey, manifestPath) {
  return extensionBridge.registerWindowsRegistryKey(subKey, manifestPath);
}

function autoInstallNativeMessagingHosts() {
  const ids = extensionBridge.getKnownExtensionIds(app);
  return extensionBridge.autoInstallNativeMessagingHosts(app, ids);
}

function startExtensionBridge(options = {}) {
  return extensionBridge.startExtensionBridge({
    app,
    getMainWindow: () => mainWindow,
    getIsUnlocked: () => isUnlocked,
    ...options,
  });
}

function stopExtensionBridge() {
  return extensionBridge.stopExtensionBridge();
}

ipcMain.handle('ext-response', (event, { requestId, payload }) => {
  assertTrustedIpcSender(event);
  return extensionBridge.handleExtResponse(requestId, payload);
});

ipcMain.handle('get-ext-token-masked', () => {
  return extensionBridge.getMaskedToken(app);
});

ipcMain.handle('ext-bridge-status', () => {
  return extensionBridge.getExtBridgeStatus(app);
});

ipcMain.handle('register-chrome-ext-id', (event, { extensionId }) => {
  assertTrustedIpcSender(event);
  if (!isUnlocked) {
    throw new Error('Vault is locked');
  }
  return extensionBridge.registerChromeOrigin(app, extensionId);
});

ipcMain.handle('get-extension-status', () => {
  const ids = extensionBridge.getKnownExtensionIds(app);
  const bridgeStatus = extensionBridge.getExtBridgeStatus(app);
  return {
    ...bridgeStatus,
    chromeOrigins: ids.chromeOrigins,
    firefoxIds: ids.firefoxIds,
  };
});


if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    validateRecoveryPayload,
    writeAndFsyncSync,
    safeRenameSync,
    cleanupOrphanRecoveryTransactions,
    saveRecoveryPairSync,
    backupFile,
    loadBackupLog,
    recoverZeroByteFile,
    listVaultBackups,
    KNOWN_EXTENSION_IDS,
    autoInstallNativeMessagingHosts,
    writeNativeHostManifest,
    registerWindowsRegistryKey,
    initLanSync,
    getPairingManager,
    getEphemeralLanServer,
    getSavedSyncMode,
    isValidSha256Hex,
    isTrustedUpdateRedirectUrl,
    parseSha256FromChecksumsText,
    fetchExpectedSha256FromChecksumsUrl,
    buildContextMenuTemplate
  };
}
