'use strict';
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('kekkai', {
  platform:            process.platform,
  minimize:            ()               => ipcRenderer.send('win-minimize'),
  maximize:            ()               => ipcRenderer.send('win-maximize'),
  close:               ()               => ipcRenderer.send('win-close'),
  openUrl:             (url)            => ipcRenderer.send('open-url', url),
  openBackupFolder:    ()               => ipcRenderer.invoke('open-backup-folder'),
  getBackupList:       ()               => ipcRenderer.invoke('get-backup-list'),
  createManualBackup:  ()               => ipcRenderer.invoke('create-manual-backup'),
  restoreBackupSnapshot: (filename)     => ipcRenderer.invoke('restore-backup-snapshot', { filename }),
  getAppVersion:       ()               => ipcRenderer.invoke('get-app-version'),
  downloadUpdate:      (opts)           => ipcRenderer.invoke('download-update', opts),
  installUpdate:       (opts)           => ipcRenderer.invoke('install-update', opts),
  onUpdateDownloadProgress: (cb)        => { const h = (_, d) => cb(d); ipcRenderer.on('update-download-progress', h); return () => ipcRenderer.removeListener('update-download-progress', h); },

  encrypt:             (data, password) => ipcRenderer.invoke('encrypt', { data, password }),
  decrypt:             (b64, password)  => ipcRenderer.invoke('decrypt', { b64, password }),
  decryptBackup:       (b64, password, kdf) => ipcRenderer.invoke('decrypt-backup', { b64, password, kdf }),
  safeCompare:         (a, b)           => ipcRenderer.invoke('safe-compare', { a, b }),
  zxcvbn:              (pw)             => ipcRenderer.invoke('zxcvbn', pw),
  cryptoInfo:          ()               => ipcRenderer.invoke('crypto-info'),

  // Vault Format v2 Main-Process Session DEK & Argon2id Calibration
  vaultSessionHasDek:  ()               => ipcRenderer.invoke('vault-session-has-dek'),
  vaultSessionCreate:  (opts)           => ipcRenderer.invoke('vault-session-create', opts),
  vaultSessionSave:    (data)           => ipcRenderer.invoke('vault-session-save', { data }),
  vaultVerifyMaster:   (password)       => ipcRenderer.invoke('vault-verify-master', { password }),
  vaultChangeMasterPw: (opts)           => ipcRenderer.invoke('vault-change-master-pw', opts),
  vaultKdfInfo:        ()               => ipcRenderer.invoke('vault-kdf-info'),
  vaultKdfCalibrate:   (targetMs)       => ipcRenderer.invoke('vault-kdf-calibrate', { targetMs }),
  vaultKdfApply:       (opts)           => ipcRenderer.invoke('vault-kdf-apply', opts),
  vaultSaveTouchIdActive: (currentPassword) => ipcRenderer.invoke('vault-save-touchid-active', { currentPassword }),
  vaultExportEncrypted: (opts)          => ipcRenderer.invoke('vault-export-encrypted', opts),
  vaultDecryptActiveBlob: (b64, password) => ipcRenderer.invoke('vault-decrypt-active-blob', { b64, password }),
  vaultSaveRecoveryActive: (opts)       => ipcRenderer.invoke('vault-save-recovery-active', opts),
  vaultVerifyRecoveryKitActive: (opts)  => ipcRenderer.invoke('vault-verify-recovery-kit-active', opts),
  // V2: Sync Password is separate from Vault Password (Full Vault Snapshot Only)
  openSyncWindowV2:    (syncPw, entries) => ipcRenderer.invoke('open-sync-window', { syncPassword: syncPw, entries }),
  clearSyncKey:        ()               => ipcRenderer.invoke('clear-sync-key'),
  onSyncChunksReady:   (cb)             => { const h = (_, d) => cb(d); ipcRenderer.on('sync-chunks-ready', h); return () => ipcRenderer.removeListener('sync-chunks-ready', h); },
  onSyncError:         (cb)             => { const h = (_, e) => cb(e); ipcRenderer.on('sync-error', h); return () => ipcRenderer.removeListener('sync-error', h); },
  onSyncKeyExpired:    (cb)             => { ipcRenderer.on('sync-key-expired', cb); return () => ipcRenderer.removeListener('sync-key-expired', cb); },
  closeSyncWindow:     ()               => ipcRenderer.send('sync-win-close'),

  // Hybrid LAN Sync (R1, R2, R4)
  getSyncMode:         ()               => ipcRenderer.invoke('lan-get-sync-mode'),
  setSyncMode:         (mode)           => ipcRenderer.invoke('lan-set-sync-mode', mode),
  generatePairingQR:   (opts)           => ipcRenderer.invoke('lan-generate-pairing-qr', opts),
  getPairedDevices:    ()               => ipcRenderer.invoke('lan-get-paired-devices'),
  revokePairedDevice:  (deviceId)       => ipcRenderer.invoke('lan-revoke-paired-device', deviceId),
  startLanSync:        (entries)        => ipcRenderer.invoke('lan-start-sync', { entries }),
  stopLanSync:         ()               => ipcRenderer.invoke('lan-stop-sync'),
  getLanStatus:        ()               => ipcRenderer.invoke('lan-status'),
  onLanSyncApplied:    (cb)             => { const h = (_, d) => cb(d); ipcRenderer.on('lan-sync-applied', h); return () => ipcRenderer.removeListener('lan-sync-applied', h); },
  onLanSyncClosed:     (cb)             => { const h = (_, d) => cb(d); ipcRenderer.on('lan-sync-closed', h); return () => ipcRenderer.removeListener('lan-sync-closed', h); },
  onLanDevicePaired:   (cb)             => { const h = (_, d) => cb(d); ipcRenderer.on('lan-device-paired', h); return () => ipcRenderer.removeListener('lan-device-paired', h); },

  // Pano — main process üzerinden, akıllı hash doğrulamalı ve süreye bağlı temizlik
  copySecure:          (text, durationMs) => ipcRenderer.invoke('copy-secure', text, durationMs),
  cancelClipboardClear:()               => ipcRenderer.invoke('cancel-clipboard-clear'),
  onClipboardCleared:  (cb)             => { ipcRenderer.on('clipboard-cleared', cb); return () => ipcRenderer.removeListener('clipboard-cleared', cb); },

  loadData:            ()               => ipcRenderer.invoke('load-data'),
  saveData:            (enc)            => ipcRenderer.invoke('save-data', enc),
  dataExists:          ()               => ipcRenderer.invoke('data-exists'),

  saveRecoveryPair:    (recovery, masterEnc) => ipcRenderer.invoke('save-recovery-pair', { recovery, masterEnc }),
  loadRecovery:        ()               => ipcRenderer.invoke('load-recovery'),
  recoveryExists:      ()               => ipcRenderer.invoke('recovery-exists'),
  getRecoveryStatus:   ()               => ipcRenderer.invoke('get-recovery-status'),

  // master.enc — şifre sıfırlamada vault'u yeniden şifrelemek için
  // localStorage yerine kullanılır; dosyaya main process yazar
  loadMasterEnc:       ()               => ipcRenderer.invoke('load-master-enc'),

  fullReset:           ()               => ipcRenderer.invoke('full-reset'),

  // Faz 2 — Auto-lock: idle timeout, ekran kilidi, suspend tetikleyicileri
  setUnlockState:      (u)              => ipcRenderer.invoke('set-unlock-state', u),
  onAutoLockWarning:   (cb)             => { const h = (_, sec) => cb(sec); ipcRenderer.on('auto-lock-warning', h); return () => ipcRenderer.removeListener('auto-lock-warning', h); },
  onAutoLockWarningCancel: (cb)         => { ipcRenderer.on('auto-lock-warning-cancel', cb); return () => ipcRenderer.removeListener('auto-lock-warning-cancel', cb); },
  onForceLock:         (cb)             => { const h = (_, reason) => cb(reason); ipcRenderer.on('force-lock', h); return () => ipcRenderer.removeListener('force-lock', h); },
  setIdleLock:         (s)              => ipcRenderer.invoke('set-idle-lock', s),
  notifyActivity:      ()               => ipcRenderer.send('user-activity'),
  checkTouchId:        ()               => ipcRenderer.invoke('check-touchid-available'),
  getTouchIdStatus:    ()               => ipcRenderer.invoke('get-touchid-status'),
  touchIdUnlock:       ()               => ipcRenderer.invoke('touchid-unlock'),
  saveTouchIdKey:      (k)              => ipcRenderer.invoke('save-touchid-key', k),
  clearTouchIdKey:     ()               => ipcRenderer.invoke('clear-touchid-key'),

  // Tarayıcı eklentisi köprüsü
  getExtToken:         ()               => ipcRenderer.invoke('get-ext-token-masked'),
  extBridgeStatus:     ()               => ipcRenderer.invoke('ext-bridge-status'),
  registerChromeExtId: (extensionId)    => ipcRenderer.invoke('register-chrome-ext-id', { extensionId }),
  getExtensionStatus:  ()               => ipcRenderer.invoke('get-extension-status'),
  onExtLookupRequest:  (cb)             => { const h = (_, d) => cb(d); ipcRenderer.on('ext-lookup-request', h); return () => ipcRenderer.removeListener('ext-lookup-request', h); },
  onExtListVaultItemsRequest: (cb)      => { const h = (_, d) => cb(d); ipcRenderer.on('ext-list-vault-items-request', h); return () => ipcRenderer.removeListener('ext-list-vault-items-request', h); },
  onExtRevealRequest:  (cb)             => { const h = (_, d) => cb(d); ipcRenderer.on('ext-reveal-request', h); return () => ipcRenderer.removeListener('ext-reveal-request', h); },
  onExtCopySecureRequest: (cb)          => { const h = (_, d) => cb(d); ipcRenderer.on('ext-copy-secure-request', h); return () => ipcRenderer.removeListener('ext-copy-secure-request', h); },
  onExtCheckSaveCandidateRequest: (cb) => { const h = (_, d) => cb(d); ipcRenderer.on('ext-check-save-candidate-request', h); return () => ipcRenderer.removeListener('ext-check-save-candidate-request', h); },
  onExtSaveCredentialRequest: (cb)      => { const h = (_, d) => cb(d); ipcRenderer.on('ext-save-credential-request', h); return () => ipcRenderer.removeListener('ext-save-credential-request', h); },
  onExtExcludeDomainRequest: (cb)       => { const h = (_, d) => cb(d); ipcRenderer.on('ext-exclude-domain-request', h); return () => ipcRenderer.removeListener('ext-exclude-domain-request', h); },
  extRespond:          (requestId, payload) => ipcRenderer.invoke('ext-response', { requestId, payload }),

  exportFile:          (opts)           => ipcRenderer.invoke('export-file', opts),
  importFile:          (opts)           => ipcRenderer.invoke('import-file', opts),
  importOnePuxFile:    ()               => ipcRenderer.invoke('import-1pux-file'),
  selectKdbxImportFile:()               => ipcRenderer.invoke('kdbx-select-import-file'),
  selectKdbxKeyfile:   ()               => ipcRenderer.invoke('kdbx-select-keyfile'),
  clearKdbxKeyfile:    ()               => ipcRenderer.invoke('kdbx-clear-keyfile'),
  generateAndSaveKeyfile: (opts)        => ipcRenderer.invoke('keyfile-generate-and-save', opts),
  decryptSelectedKdbx: (password)       => ipcRenderer.invoke('kdbx-decrypt-selected', { password }),
  clearPendingKdbxImport: ()            => ipcRenderer.invoke('kdbx-clear-pending-import'),
  exportKdbxFile:      (opts)           => ipcRenderer.invoke('export-kdbx-file', opts),
  pickAttachmentFile:  ()               => ipcRenderer.invoke('attachment-pick-file'),
  saveAttachmentFile:  (opts)           => ipcRenderer.invoke('attachment-save-file', opts),

  // Optional Fuin Vault KeyFile (.keyx) 2FA
  vaultKeyfileStatus:  ()               => ipcRenderer.invoke('vault-keyfile-status'),
  vaultKeyfileSelect:  ()               => ipcRenderer.invoke('vault-keyfile-select'),
  vaultKeyfileClearSelection: ()        => ipcRenderer.invoke('vault-keyfile-clear-selection'),
  vaultKeyfileEnable:  (opts)           => ipcRenderer.invoke('vault-keyfile-enable', opts),
  vaultKeyfileDisable: (opts)           => ipcRenderer.invoke('vault-keyfile-disable', opts),

  // SSH Keys & Local SSH Agent
  sshGenerateKey:      (opts)           => ipcRenderer.invoke('ssh-generate-key', opts),
  sshParsePrivateKey:  (opts)           => ipcRenderer.invoke('ssh-parse-private-key', opts),
  sshAgentGetStatus:   ()               => ipcRenderer.invoke('ssh-agent-get-status'),
  sshAgentSetConfig:   (opts)           => ipcRenderer.invoke('ssh-agent-set-config', opts),
  sshAgentSyncKeys:    (keys)           => ipcRenderer.invoke('ssh-agent-sync-keys', { keys }),

  // Passkeys (WebAuthn / FIDO2)
  passkeyCreateCrypto: (req)            => ipcRenderer.invoke('passkey-create-crypto', req),
  passkeyApproveGet:   (opts)           => ipcRenderer.invoke('passkey-approve-get', opts),
  passkeySignCrypto:   (record, req, approvalToken) => ipcRenderer.invoke('passkey-sign-crypto', { record, req, approvalToken }),
  onExtPasskeyCreateRequest: (cb)       => { const h = (_, d) => cb(d); ipcRenderer.on('ext-passkey-create-request', h); return () => ipcRenderer.removeListener('ext-passkey-create-request', h); },
  onExtPasskeyGetRequest:    (cb)       => { const h = (_, d) => cb(d); ipcRenderer.on('ext-passkey-get-request', h); return () => ipcRenderer.removeListener('ext-passkey-get-request', h); },

  setLanguage:         (lang)           => ipcRenderer.invoke('set-language', lang),
  getLanguage:         ()               => ipcRenderer.invoke('get-language'),
});
