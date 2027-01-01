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
const trayManager = require('./main/trayManager');
const powerMonitorManager = require('./main/powerMonitor');
const extensionBridge = require('./main/extensionBridge');
const { createVaultStorage } = require('./main/vaultStorage');
const updater = require('./main/updater');
const { createCryptoIpc } = require('./main/ipc/cryptoIpc');
const { createLanSyncIpc } = require('./main/ipc/lanSyncIpc');
const { createSshPasskeyIpc } = require('./main/ipc/sshPasskeyIpc');
const { registerFileKdbxIpc } = require('./main/ipc/fileKdbxIpc');
const { classifyTouchIdError } = require('./main/touchIdHelper');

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

const DATA_FILE            = path.join(app.getPath('userData'), 'fuin.enc');
const RECOVERY_FILE        = path.join(app.getPath('userData'), 'fuin.recovery');
const MASTER_ENC_FILE      = path.join(app.getPath('userData'), 'fuin.master.enc');
const RECOVERY_STATUS_FILE = path.join(app.getPath('userData'), 'fuin.recovery-status');
const BACKUP_LOG_FILE      = path.join(app.getPath('userData'), 'fuin.backup-log.json');
const KEYFILE_META_FILE    = path.join(app.getPath('userData'), 'fuin.keyfile-meta');

let mainWindow;
let tray = null;
let isQuitting = false;
let isUnlocked = false;
let _pendingKdbxImportPath = null;
let _authoritativeVaultSession = null;
let clipboardTimer = null;
let lastCopiedHash = null;
let lastTouchIdError = null;

// ── Pencereler & IPC Gönderici Doğrulaması ────────────────────────
const RENDERER_CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src https://api.github.com https://api.pwnedpasswords.com; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'none';";
const TRUSTED_RENDERER_URL = pathToFileURL(path.join(__dirname, 'renderer', 'index.html')).href;

function assertTrustedIpcSender(event) {
  if (!event || typeof event !== 'object') {
    throw new Error('Unauthorized IPC sender');
  }
  if (event.senderFrame === null) {
    throw new Error('Unauthorized IPC sender');
  }
  let rawUrl = null;
  if (event.senderFrame && typeof event.senderFrame.url === 'string') {
    rawUrl = event.senderFrame.url;
  } else if (event.sender && typeof event.sender.getURL === 'function') {
    rawUrl = event.sender.getURL();
  } else {
    throw new Error('Unauthorized IPC sender');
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

// ── Modüler Alt Sistemlerin Kurulumu ──────────────────────────────
const vaultStorage = createVaultStorage({
  app,
  machineId,
  RECOVERY_FILE,
  RECOVERY_STATUS_FILE,
});
const {
  writeAtomicSync,
  validateRecoveryPayload,
  writeAndFsyncSync,
  safeRenameSync,
  cleanupOrphanRecoveryTransactions,
  saveRecoveryPairSync,
  loadLockoutState,
  saveLockoutState,
  getRecoveryStatus,
  setRecoveryLegacyBound,
  loadBackupLog,
  backupFile,
  recoverZeroByteFile,
  listVaultBackups,
} = vaultStorage;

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

function persistVaultCiphertext(enc) {
  backupFile(DATA_FILE, 'auto-save');
  writeAtomicSync(DATA_FILE, enc, { encoding: 'utf8', mode: 0o600 });
  if (_authoritativeVaultSession) {
    try {
      _authoritativeVaultSession.dataFileHash = crypto.createHash('sha256').update(String(enc)).digest('hex');
    } catch {}
  }
}

function saveTouchIdWithSecret(key) {
  if (!isUnlocked) {
    lastTouchIdError = 'locked';
    return false;
  }
  if (cryptoIpc && typeof cryptoIpc.isVaultKeyfileEnabled === 'function' && cryptoIpc.isVaultKeyfileEnabled()) {
    lastTouchIdError = 'keyfile-2fa-active';
    return false;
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
}

const cryptoIpc = createCryptoIpc({
  ipcMain,
  dialog,
  argon2,
  zxcvbn,
  secureMemory,
  releaseSignature,
  machineId,
  secureBuffer,
  unsecureBuffer,
  zeroBuffer,
  writeAtomicSync,
  persistVaultCiphertext,
  saveTouchIdWithSecret,
  saveRecoveryPairSync,
  DATA_FILE,
  RECOVERY_FILE,
  MASTER_ENC_FILE,
  KEYFILE_META_FILE,
  getMainWindow: () => mainWindow,
  getIsUnlocked: () => isUnlocked,
  setIsUnlocked: (val) => { isUnlocked = Boolean(val); },
  startIdleWatcher: () => powerMonitorManager.startIdleWatcher(),
  setAuthoritativeVaultSession,
  loadLockoutState,
  saveLockoutState,
  setRecoveryLegacyBound,
  clearTouchIdKey: () => {
    try {
      const p = path.join(app.getPath('userData'), 'fuin.touchid.enc');
      if (fs.existsSync(p)) fs.unlinkSync(p);
      lastTouchIdError = null;
    } catch {}
  },
  assertTrustedIpcSender,
});
const { safeCompare, clearVaultKeyfileMemory, clearVaultSessionSecrets, isVaultKeyfileEnabled } = cryptoIpc;

const lanSyncIpc = createLanSyncIpc({
  ipcMain,
  app,
  syncLan,
  syncV2,
  DATA_FILE,
  assertTrustedIpcSender,
  writeAtomicSync,
  safeCompare,
  getMainWindow: () => mainWindow,
  getIsUnlocked: () => isUnlocked,
  getAuthoritativeVaultSession: () => _authoritativeVaultSession,
});
const {
  initLanSync,
  getPairingManager,
  getEphemeralLanServer,
  getSavedSyncMode,
  stopLanServerIfRunning,
  clearPairedDevices,
} = lanSyncIpc;

const sshPasskeyIpc = createSshPasskeyIpc({
  ipcMain,
  app,
  dialog,
  systemPreferences,
  sshKeyEngine,
  createSshAgentServer,
  passkeyEngine,
  passkeyApprovalStore,
  assertTrustedIpcSender,
  writeAtomicSync,
  getMainWindow: () => mainWindow,
  getIsUnlocked: () => isUnlocked,
  getCurrentLang: () => (typeof trayManager?.getLanguage === 'function' ? trayManager.getLanguage() : 'tr'),
  recordActivity: () => powerMonitorManager.recordActivity(),
});
const { initSshAgent, wipeSshKeys, stopSshAgent } = sshPasskeyIpc;

const fileKdbxIpc = registerFileKdbxIpc({
  ipcMain,
  dialog,
  kdbxService,
  assertTrustedIpcSender,
  writeAtomicSync,
  getMainWindow: () => mainWindow,
  getIsUnlocked: () => isUnlocked,
  getPendingKdbxImportPath: () => _pendingKdbxImportPath,
  setPendingKdbxImportPath: (p) => { _pendingKdbxImportPath = p; },
});
const { clearPendingKdbxKeyfile } = fileKdbxIpc;

updater.registerUpdaterIpc({
  ipcMain,
  app,
  shell,
  assertTrustedIpcSender,
  ensurePrivateUserDataDir,
  releaseSignature,
});

// ── Bağlam Menüsü, Pencere & Yaşam Döngüsü ────────────────────────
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
  clearVaultSessionSecrets();
  clearVaultKeyfileMemory();
  clearPendingKdbxKeyfile();
  passkeyApprovalStore.clear();
  wipeSshKeys();
  clearAuthoritativeVaultSession();
  clearManagedClipboard({ notifyIfInactive: false });
  stopLanServerIfRunning('vault-locked');
  mainWindow?.webContents?.send('force-lock', reason);
  if (reason === 'idle' || reason === 'tray' || reason === 'lock-screen' || reason === 'suspend') {
    if (isWindowInactive()) {
      trayManager.showNotification('vaultLocked');
    }
  }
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

  cleanupOrphanRecoveryTransactions(app.getPath('userData'));

  syncV2.initGenerationManager(app.getPath('userData'));
  syncV2.onSessionExpiry(() => {
    mainWindow?.webContents.send('sync-key-expired');
  });

  initLanSync(app.getPath('userData'));
  initSshAgent();
});

app.on('window-all-closed', () => { if (process.platform !== 'darwin' && isQuitting) app.quit(); });
app.on('before-quit', () => {
  isQuitting = true;
  clearVaultSessionSecrets();
  clearVaultKeyfileMemory();
  clearPendingKdbxKeyfile();
  stopExtensionBridge();
  stopSshAgent();
  stopLanServerIfRunning('quitting');
  clearManagedClipboard({ notifyIfInactive: false });
});

// ── IPC: Oturum, Pencere, Dil & URL ───────────────────────────────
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
  clearVaultSessionSecrets();
  clearVaultKeyfileMemory();
  clearPendingKdbxKeyfile();
  passkeyApprovalStore.clear();
  wipeSshKeys();
  clearAuthoritativeVaultSession();
  clearManagedClipboard({ notifyIfInactive: true });
  stopLanServerIfRunning('vault-locked');
  powerMonitorManager.stopIdleWatcher();
  return true;
});

ipcMain.handle('set-idle-lock', (event, seconds) => { assertTrustedIpcSender(event); powerMonitorManager.setIdleLockSeconds(seconds); });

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

ipcMain.on('win-minimize', () => mainWindow?.minimize());
ipcMain.on('win-maximize', () => mainWindow?.isMaximized() ? mainWindow.unmaximize() : mainWindow?.maximize());
ipcMain.on('win-close',    () => mainWindow?.close());
ipcMain.on('sync-win-close', () => syncV2.cancelSyncSession());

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

ipcMain.handle('get-app-version', () => app.getVersion());

// ── IPC: Touch ID & safeStorage (macOS) ───────────────────────────
ipcMain.handle('check-touchid-available', (event) => {
  assertTrustedIpcSender(event);
  if (process.platform !== 'darwin') return false;
  if (isVaultKeyfileEnabled()) return false;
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
  if (isVaultKeyfileEnabled()) {
    lastTouchIdError = 'keyfile-2fa-active';
    return null;
  }
  if (process.platform !== 'darwin') {
    lastTouchIdError = 'unsupported-platform';
    return null;
  }
  try {
    const lang = (typeof trayManager !== 'undefined' && trayManager && typeof trayManager.getLanguage === 'function')
      ? trayManager.getLanguage()
      : 'tr';
    const promptReason = lang === 'en'
      ? 'Use Touch ID to unlock your Fuin vault'
      : 'Fuin kasanızı açmak için Touch ID kullanın';
    await systemPreferences.promptTouchID(promptReason);
  } catch (e) {
    lastTouchIdError = classifyTouchIdError(e).code;
    return null;
  }
  let fd = -1;
  let buf = null;
  try {
    const p = path.join(app.getPath('userData'), 'fuin.touchid.enc');
    const flags = fs.constants.O_RDONLY | (typeof fs.constants.O_NOFOLLOW === 'number' ? fs.constants.O_NOFOLLOW : 0);
    try {
      fd = fs.openSync(p, flags);
    } catch (openErr) {
      if (openErr && openErr.code === 'ENOENT') {
        lastTouchIdError = 'missing-key-file';
        return null;
      }
      throw openErr;
    }
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size === 0 || stat.size > 65536) {
      lastTouchIdError = 'missing-key-file';
      return null;
    }
    buf = fs.readFileSync(fd);
    const decrypted = safeStorage.decryptString(buf);
    lastTouchIdError = null;
    return decrypted;
  } catch (e) {
    lastTouchIdError = 'keychain-denied';
    return null;
  } finally {
    if (fd !== -1) { try { fs.closeSync(fd); } catch {} }
    if (buf) buf.fill(0);
  }
});

ipcMain.handle('save-touchid-key', (event, key) => {
  assertTrustedIpcSender(event);
  if (!isUnlocked) {
    lastTouchIdError = 'locked';
    throw new Error('Vault is locked');
  }
  if (isVaultKeyfileEnabled()) {
    lastTouchIdError = 'keyfile-2fa-active';
    return false;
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

// ── IPC: Pano (Akıllı Hash Kontrollü & Kilit Korumalı) ────────────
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

ipcMain.handle('cancel-clipboard-clear', (event) => {
  assertTrustedIpcSender(event);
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

// ── IPC: Kasa Verisi, Recovery, Sıfırlama & Yedekler ──────────────
ipcMain.handle('load-data', (event) => {
  assertTrustedIpcSender(event);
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

ipcMain.handle('load-recovery', (event) => {
  assertTrustedIpcSender(event);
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

ipcMain.handle('load-master-enc', (event) => {
  assertTrustedIpcSender(event);
  if (!fs.existsSync(MASTER_ENC_FILE)) return null;
  const stat = fs.statSync(MASTER_ENC_FILE);
  if (stat.size === 0) {
    console.warn('[load-master-enc] MASTER_ENC_FILE is 0 bytes. Attempting recovery from latest backup...');
    const recovered = recoverZeroByteFile(MASTER_ENC_FILE, 'fuin.master.enc.');
    if (recovered !== null) return recovered;
  }
  return fs.readFileSync(MASTER_ENC_FILE, 'utf8');
});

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
  clearVaultSessionSecrets();
  clearVaultKeyfileMemory();
  clearPendingKdbxKeyfile();
  stopLanServerIfRunning('full-reset');
  clearPairedDevices();
  const userDataDir = app.getPath('userData');
  try { if (fs.existsSync(DATA_FILE))       fs.unlinkSync(DATA_FILE);       } catch {}
  try { if (fs.existsSync(KEYFILE_META_FILE)) fs.unlinkSync(KEYFILE_META_FILE); } catch {}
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

ipcMain.handle('open-backup-folder', async (event) => { assertTrustedIpcSender(event); const backupDir = path.join(app.getPath('userData'), 'backups'); if (!fs.existsSync(backupDir)) fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 }); await shell.openPath(backupDir); return true; });

ipcMain.handle('get-backup-list', (event) => { assertTrustedIpcSender(event); return listVaultBackups(); });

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

// ── IPC: Tarayıcı Eklentisi Köprüsü (main/extensionBridge.js) ─────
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
    isValidSha256Hex: updater.isValidSha256Hex,
    isTrustedUpdateRedirectUrl: updater.isTrustedUpdateRedirectUrl,
    parseSha256FromChecksumsText: updater.parseSha256FromChecksumsText,
    fetchExpectedSha256FromChecksumsUrl: updater.fetchExpectedSha256FromChecksumsUrl,
    buildContextMenuTemplate
  };
}
