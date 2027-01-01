'use strict';

/**
 * FUIN - Vault Crypto Core & IPC Handlers
 * Extracted from main.js (zero behavioral change).
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const keyfileService = require('../../services/importers/keyfileService');
const vaultFormatV2 = require('../../services/vaultFormatV2');
const realSecureMemory = require('../../services/secureMemory');

function createCryptoIpc({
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
  getMainWindow,
  getIsUnlocked,
  setIsUnlocked,
  startIdleWatcher,
  setAuthoritativeVaultSession,
  loadLockoutState,
  saveLockoutState,
  setRecoveryLegacyBound,
  clearTouchIdKey,
  assertTrustedIpcSender,
}) {
  // ── Optional Fuin Vault .keyx State (zero secrets on disk) ────────
  let _pendingVaultKeyBytes = null;
  let _pendingVaultKeyMeta = null;
  let _activeVaultKeyBytes = null;

  // ── Vault Format v2 Main-Process Guarded DEK Session ──────────────
  const KeyStoreCtor = (secureMemory && typeof secureMemory.GuardedKeyStore === 'function')
    ? secureMemory.GuardedKeyStore
    : realSecureMemory.GuardedKeyStore;
  const sessionKeyStore = new KeyStoreCtor();
  let _activeV2Header = null;
  let _activeV2Wrap = null;

  function setActiveV2Session(dekBuf, header, wrapBlock) {
    if (!Buffer.isBuffer(dekBuf) || dekBuf.length !== vaultFormatV2.DEK_LEN) {
      throw new Error('Invalid DEK buffer for session store');
    }
    sessionKeyStore.set('active-dek', dekBuf, { zeroSource: true });
    _activeV2Header = {
      kdf: {
        alg: header.kdf.alg,
        m: header.kdf.m,
        t: header.kdf.t,
        p: header.kdf.p,
        salt: header.kdf.salt,
      },
      keyfile: Boolean(header.keyfile),
    };
    _activeV2Wrap = {
      iv: wrapBlock.iv,
      tag: wrapBlock.tag,
      ct: wrapBlock.ct,
    };
  }

  function clearVaultSessionSecrets() {
    sessionKeyStore.wipeAll();
    _activeV2Header = null;
    _activeV2Wrap = null;
  }

  function hasActiveV2Dek() {
    return Boolean(getIsUnlocked() && sessionKeyStore.has('active-dek') && _activeV2Header && _activeV2Wrap);
  }

  function writeVaultCiphertext(ciphertext) {
    if (typeof persistVaultCiphertext === 'function') {
      persistVaultCiphertext(ciphertext);
    } else if (typeof writeAtomicSync === 'function') {
      writeAtomicSync(DATA_FILE, ciphertext, { encoding: 'utf8', mode: 0o600 });
    } else {
      throw new Error('Vault persistence callback not configured');
    }
  }

  function loadKeyfileMeta() {
    if (!KEYFILE_META_FILE || !fs.existsSync(KEYFILE_META_FILE)) {
      return { enabled: false, hashHint: null };
    }
    try {
      const raw = JSON.parse(fs.readFileSync(KEYFILE_META_FILE, 'utf8'));
      if (raw && raw.enabled === true && typeof raw.hashHint === 'string' && /^[0-9A-Fa-f]{8}$/.test(raw.hashHint)) {
        return { enabled: true, hashHint: raw.hashHint.toUpperCase() };
      }
    } catch {}
    return { enabled: false, hashHint: null };
  }

  function saveKeyfileMeta(hashHint) {
    if (!KEYFILE_META_FILE || typeof writeAtomicSync !== 'function') {
      throw new Error('KEYFILE_META_FILE not configured');
    }
    const payload = JSON.stringify({
      version: 1,
      enabled: true,
      hashHint: String(hashHint).toUpperCase(),
    });
    writeAtomicSync(KEYFILE_META_FILE, payload, { encoding: 'utf8', mode: 0o600 });
  }

  function removeKeyfileMeta() {
    if (KEYFILE_META_FILE && fs.existsSync(KEYFILE_META_FILE)) {
      fs.unlinkSync(KEYFILE_META_FILE);
    }
  }

  function wipeKeyBuf(buf) {
    if (!buf) return;
    try { unsecureBuffer(buf); } catch {}
    try { zeroBuffer(buf); } catch {}
    try { buf.fill(0); } catch {}
  }

  function clearPendingVaultKeyfile() {
    wipeKeyBuf(_pendingVaultKeyBytes);
    _pendingVaultKeyBytes = null;
    _pendingVaultKeyMeta = null;
  }

  function clearVaultKeyfileMemory() {
    clearPendingVaultKeyfile();
    wipeKeyBuf(_activeVaultKeyBytes);
    _activeVaultKeyBytes = null;
  }

  function readValidatedKeyfile(filePath) {
    const flags = fs.constants.O_RDONLY | (typeof fs.constants.O_NOFOLLOW === 'number' ? fs.constants.O_NOFOLLOW : 0);
    const fd = fs.openSync(filePath, flags);
    let raw = null;
    try {
      const stat = fs.fstatSync(fd);
      if (!stat.isFile()) {
        throw new Error('Invalid keyfile path (regular files only)');
      }
      if (stat.size === 0 || stat.size > keyfileService.MAX_KEYFILE_BYTES) {
        throw new Error(`Keyfile exceeds maximum size limit (${keyfileService.MAX_KEYFILE_BYTES} bytes)`);
      }
      raw = fs.readFileSync(fd);
      return keyfileService.parseKeyfileBuffer(raw);
    } finally {
      try { fs.closeSync(fd); } catch {}
      if (raw) keyfileService.zeroBuffer(raw);
    }
  }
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
    const isVaultPayload = plaintext && plaintext.type === 'fuin/vault' && Array.isArray(plaintext.entries);
    const isPortableBackup = Boolean(plaintext && typeof plaintext.exportedAt === 'number');
    if ((getIsUnlocked() || !fs.existsSync(DATA_FILE)) && isVaultPayload && !isPortableBackup) {
      setAuthoritativeVaultSession(plaintext.entries, null);
    }
    const kfMeta = (isVaultPayload && !isPortableBackup) ? loadKeyfileMeta() : { enabled: false };
    const shouldMixKeyfile = isVaultPayload && !isPortableBackup && kfMeta.enabled;
    if (shouldMixKeyfile && !_activeVaultKeyBytes) {
      throw new Error('KEYFILE_REQUIRED');
    }
    const effectiveSecret = (shouldMixKeyfile && _activeVaultKeyBytes)
      ? keyfileService.combineMasterAndKeyfile(passwordStr, _activeVaultKeyBytes)
      : passwordStr;

    const vaultSalt = crypto.randomBytes(32);
    const iv        = crypto.randomBytes(12);
    let vaultKey    = null;
    let jsonBuf     = null;

    try {
      vaultKey = await deriveVaultKey(effectiveSecret, vaultSalt, false);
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

  // CRYPTO-02: Serialize all vault/backup decryption attempts via an async mutex queue
  // so concurrent IPC calls cannot race lockout counters.
  let _decryptMutexChain = Promise.resolve();
  function runSerializedDecrypt(fn) {
    const run = _decryptMutexChain.then(fn, fn);
    _decryptMutexChain = run.then(() => {}, () => {});
    return run;
  }

  function safeCompare(a, b) {
    const key = crypto.randomBytes(32);
    const h1 = crypto.createHmac('sha256', key).update(String(a)).digest();
    const h2 = crypto.createHmac('sha256', key).update(String(b)).digest();
    return crypto.timingSafeEqual(h1, h2);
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

  // AES-256-GCM şifre çözme — Vault v2 (KEK/DEK + AAD) ve v1 geriye dönük uyumluluk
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

      const matchedOnDiskVault = isOnDiskVaultCiphertext(b64Str);
      const kfMeta = matchedOnDiskVault ? loadKeyfileMeta() : { enabled: false };

      // ── Vault Format v2 Path (KEK/DEK + canonical AAD + strict KDF bounds) ──
      if (vaultFormatV2.isVaultV2Envelope(b64Str)) {
        let env;
        try {
          env = vaultFormatV2.parseVaultV2Envelope(b64Str);
        } catch (parseErr) {
          throw new Error(`Invalid Vault v2 envelope: ${parseErr.message}`);
        }
        let effectiveSecret = passwordStr;
        let usedPendingKey = false;
        const needsKeyfile = matchedOnDiskVault ? (kfMeta.enabled || env.keyfile) : env.keyfile;
        if (needsKeyfile) {
          const keyCandidate = _activeVaultKeyBytes || _pendingVaultKeyBytes;
          if (!keyCandidate) {
            throw new Error('KEYFILE_REQUIRED');
          }
          if (matchedOnDiskVault && !_activeVaultKeyBytes && kfMeta.hashHint && _pendingVaultKeyMeta?.hashHint && _pendingVaultKeyMeta.hashHint !== kfMeta.hashHint) {
            throw new Error('KEYFILE_MISMATCH');
          }
          effectiveSecret = keyfileService.combineMasterAndKeyfile(passwordStr, keyCandidate);
          usedPendingKey = matchedOnDiskVault && !_activeVaultKeyBytes && !!_pendingVaultKeyBytes;
        }
        let res = null;
        try {
          res = await vaultFormatV2.decryptVaultV2Envelope(argon2, b64Str, effectiveSecret);
          if (matchedOnDiskVault) {
            if (usedPendingKey && _pendingVaultKeyBytes) {
              wipeKeyBuf(_activeVaultKeyBytes);
              _activeVaultKeyBytes = Buffer.from(_pendingVaultKeyBytes);
              secureBuffer(_activeVaultKeyBytes);
              clearPendingVaultKeyfile();
            }
            setActiveV2Session(res.dek, res.header, res.wrap);
            saveLockoutState(0, 0);
            setIsUnlocked(true);
            startIdleWatcher();
            if (res.plaintext && res.plaintext.type === 'fuin/vault' && Array.isArray(res.plaintext.entries)) {
              setAuthoritativeVaultSession(res.plaintext.entries, b64Str);
            }
          } else if (res.dek) {
            wipeKeyBuf(res.dek);
          }
          return res.plaintext;
        } catch (err) {
          if (res && res.dek) wipeKeyBuf(res.dek);
          lockout.count++;
          const delay = Math.min(1000 * Math.pow(2, lockout.count), 300000);
          saveLockoutState(lockout.count, Date.now() + delay);
          throw new Error('Decryption failed');
        }
      }

      const buf       = Buffer.from(b64Str, 'base64');
      const vaultSalt = buf.slice(0, 32);
      const iv        = buf.slice(32, 44);
      const tag       = buf.slice(44, 60);
      const data      = buf.slice(60);

      let effectiveSecret = passwordStr;
      let usedPendingKey = false;
      if (matchedOnDiskVault && kfMeta.enabled) {
        const keyCandidate = _activeVaultKeyBytes || _pendingVaultKeyBytes;
        if (!keyCandidate) {
          throw new Error('KEYFILE_REQUIRED');
        }
        if (!_activeVaultKeyBytes && kfMeta.hashHint && _pendingVaultKeyMeta?.hashHint && _pendingVaultKeyMeta.hashHint !== kfMeta.hashHint) {
          throw new Error('KEYFILE_MISMATCH');
        }
        effectiveSecret = keyfileService.combineMasterAndKeyfile(passwordStr, keyCandidate);
        usedPendingKey = !_activeVaultKeyBytes && !!_pendingVaultKeyBytes;
      }

      let vaultKey;

      // FIX-04 Pass 1: Try portable standard key first (no machineId)
      try {
        vaultKey = await deriveVaultKey(effectiveSecret, vaultSalt, false);
        const decipher = crypto.createDecipheriv('aes-256-gcm', vaultKey, iv);
        decipher.setAuthTag(tag);
        let dec1 = decipher.update(data);
        let dec2 = decipher.final();

        unsecureBuffer(vaultKey);
        zeroBuffer(vaultKey);

        secureBuffer(dec1); secureBuffer(dec2);
        const plainBuf = Buffer.concat([dec1, dec2]);
        let jsonStr;
        try {
          secureBuffer(plainBuf);
          jsonStr = plainBuf.toString('utf8');
        } finally {
          unsecureBuffer(dec1); unsecureBuffer(dec2);
          zeroBuffer(dec1); zeroBuffer(dec2);
          unsecureBuffer(plainBuf);
          zeroBuffer(plainBuf);
        }

        const parsedVault = JSON.parse(jsonStr);
        if (matchedOnDiskVault) {
          if (usedPendingKey && _pendingVaultKeyBytes) {
            wipeKeyBuf(_activeVaultKeyBytes);
            _activeVaultKeyBytes = Buffer.from(_pendingVaultKeyBytes);
            secureBuffer(_activeVaultKeyBytes);
            clearPendingVaultKeyfile();
          }
          saveLockoutState(0, 0); // başarılı on-disk vault çözümü — sayacı sıfırla
          setIsUnlocked(true);
          startIdleWatcher();
          if (parsedVault && parsedVault.type === 'fuin/vault' && Array.isArray(parsedVault.entries)) {
            setAuthoritativeVaultSession(parsedVault.entries, b64Str);
          }
        }
        return parsedVault;
      } catch (e) {
        if (vaultKey) { unsecureBuffer(vaultKey); zeroBuffer(vaultKey); }

        // FIX-04 Pass 2: Backward compatibility for existing hardware-bound vaults
        if (machineId && !kfMeta.enabled) {
          try {
            vaultKey = await deriveVaultKey(passwordStr, vaultSalt, true);
            const decipher = crypto.createDecipheriv('aes-256-gcm', vaultKey, iv);
            decipher.setAuthTag(tag);
            let dec1 = decipher.update(data);
            let dec2 = decipher.final();

            unsecureBuffer(vaultKey);
            zeroBuffer(vaultKey);

            secureBuffer(dec1); secureBuffer(dec2);
            const plainBuf = Buffer.concat([dec1, dec2]);
            let jsonStr;
            try {
              secureBuffer(plainBuf);
              jsonStr = plainBuf.toString('utf8');
            } finally {
              unsecureBuffer(dec1); unsecureBuffer(dec2);
              zeroBuffer(dec1); zeroBuffer(dec2);
              unsecureBuffer(plainBuf);
              zeroBuffer(plainBuf);
            }

            console.log('[decryptData] Decrypted with legacy hardware-bound key (ready for portable re-encryption)');

            // ADV-03: If recovery material exists, record that it remains bound to legacy hardware
            if (matchedOnDiskVault && (fs.existsSync(RECOVERY_FILE) || fs.existsSync(MASTER_ENC_FILE))) {
              setRecoveryLegacyBound(true);
            }

            const parsedVault = JSON.parse(jsonStr);
            if (matchedOnDiskVault) {
              saveLockoutState(0, 0);
              setIsUnlocked(true);
              startIdleWatcher();
              if (parsedVault && parsedVault.type === 'fuin/vault' && Array.isArray(parsedVault.entries)) {
                setAuthoritativeVaultSession(parsedVault.entries, b64Str);
              }
            }
            return parsedVault;
          } catch (e2) {
            if (vaultKey) { unsecureBuffer(vaultKey); zeroBuffer(vaultKey); }
          }
        }

        lockout.count++;
        const delay = Math.min(1000 * Math.pow(2, lockout.count), 300000); // max 5 dk
        saveLockoutState(lockout.count, Date.now() + delay);
        throw new Error('Decryption failed');
      }
    });
  }

  // Standalone backup decryption (supports Desktop 128MB & Mobile 64MB Argon2id profiles without altering vault unlock KDF)
  async function decryptBackupPacket(b64Str, passwordStr, kdfTag) {
    if (!getIsUnlocked()) {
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

    if (vaultFormatV2.isVaultV2Envelope(b64Str)) {
      let res = null;
      try {
        res = await vaultFormatV2.decryptVaultV2Envelope(argon2, b64Str, passwordStr);
        return res.plaintext;
      } finally {
        if (res && res.dek) wipeKeyBuf(res.dek);
      }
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
    let plainBuf = null;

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
      plainBuf = Buffer.concat([dec1, dec2]);
      secureBuffer(plainBuf);
      const jsonStr = plainBuf.toString('utf8');
      return JSON.parse(jsonStr);
    } finally {
      unsecureBuffer(pwBuf);
      zeroBuffer(pwBuf);
      if (key) { unsecureBuffer(key); zeroBuffer(key); }
      if (dec1) { unsecureBuffer(dec1); zeroBuffer(dec1); }
      if (dec2) { unsecureBuffer(dec2); zeroBuffer(dec2); }
      if (plainBuf) { unsecureBuffer(plainBuf); zeroBuffer(plainBuf); }
    }
  }

  // ── IPC: Temel crypto ─────────────────────────────────────────────
  ipcMain.handle('encrypt',      async (event, { data, password }) => {
    assertTrustedIpcSender(event);
    return encryptData(data, password);
  });
  ipcMain.handle('decrypt',      async (event, { b64, password })  => {
    assertTrustedIpcSender(event);
    return decryptData(b64, password);
  });
  ipcMain.handle('decrypt-backup', async (event, { b64, password, kdf } = {}) => {
    assertTrustedIpcSender(event);
    return runSerializedDecrypt(async () => {
      if (!getIsUnlocked()) {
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
    // Vault KDF (portable-first, legacy fallback) — fail-closed if Argon2 unavailable
    vaultKdf:    argon2 ? 'Argon2id (128MB, 4 iter, portable-first)' : 'Unavailable (fail-closed)',
    kdf:         argon2 ? 'Argon2id (128MB, 4 iter, portable-first)' : 'Unavailable (fail-closed)',
    // Sync V2 KDF — Argon2id ONLY, PBKDF2 fallback yok
    syncKdf:     argon2 ? 'Argon2id V2 (64MB, t=3, p=4) — XChaCha20-Poly1305' : null,
    syncV2Ready: !!argon2, // Argon2 yoksa Sync V2 başlatılamaz
    argon2Warning: !argon2, // Renderer'da uyarı göstermek için
    guardedMemory: secureMemory.hasNativeGuard,
    postQuantumNative: releaseSignature.supportsNativeMlDsa65(),
    releaseSigMode: 'Ed25519 + ML-DSA-65',
    releaseSigEnforced: releaseSignature.isReleaseSignatureEnforced(),
  }));

  // ── Internal Helper: Verify current master password against on-disk vault ──
  async function verifyPasswordAgainstDisk(currentPassword) {
    if (typeof currentPassword !== 'string' || currentPassword.length === 0 || currentPassword.length > 1024) {
      return { ok: false, error: 'invalid-password' };
    }
    if (!fs.existsSync(DATA_FILE)) {
      return { ok: false, error: 'missing-vault' };
    }
    const onDiskB64 = fs.readFileSync(DATA_FILE, 'utf8').trim();
    try {
      const parsed = await decryptData(onDiskB64, currentPassword);
      return { ok: true, parsed, onDiskB64 };
    } catch (err) {
      const msg = err && err.message ? err.message : '';
      if (msg === 'KEYFILE_REQUIRED' || msg === 'KEYFILE_MISMATCH') {
        return { ok: false, error: msg };
      }
      if (msg.startsWith('Too many attempts.')) {
        return { ok: false, error: 'locked-out', message: msg };
      }
      return { ok: false, error: 'wrong-password' };
    }
  }

  function buildKdfInfoResponse() {
    const kdf = _activeV2Header ? _activeV2Header.kdf : vaultFormatV2.DEFAULT_KDF;
    return {
      format: _activeV2Header ? 'v2' : 'v1',
      hasActiveDek: hasActiveV2Dek(),
      kdf: { alg: kdf.alg, m: kdf.m, t: kdf.t, p: kdf.p },
      keyfile: loadKeyfileMeta().enabled,
      limits: {
        minM: vaultFormatV2.MIN_MEMORY_KIB,
        maxM: vaultFormatV2.MAX_MEMORY_KIB,
        minT: vaultFormatV2.MIN_TIME_COST,
        maxT: vaultFormatV2.MAX_TIME_COST,
        minP: vaultFormatV2.MIN_PARALLELISM,
        maxP: vaultFormatV2.MAX_PARALLELISM,
        minTargetMs: vaultFormatV2.MIN_TARGET_MS,
        maxTargetMs: vaultFormatV2.MAX_TARGET_MS,
      },
    };
  }

  // ── IPC: Vault Format v2 Session DEK & KDF Calibration ────────────
  ipcMain.handle('vault-session-has-dek', (event) => {
    assertTrustedIpcSender(event);
    return hasActiveV2Dek();
  });

  ipcMain.handle('vault-session-create', async (event, { data, password, kdf } = {}) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked() && fs.existsSync(DATA_FILE)) {
      throw new Error('Vault is locked');
    }
    if (!data || data.type !== 'fuin/vault' || !Array.isArray(data.entries)) {
      throw new Error('Invalid vault payload');
    }
    if (typeof password !== 'string' || password.length === 0 || password.length > 1024) {
      throw new Error('Invalid password length');
    }
    const targetKdf = kdf ? vaultFormatV2.validateKdfParams(kdf, { requireSalt: false }) : vaultFormatV2.DEFAULT_KDF;
    const kfMeta = loadKeyfileMeta();
    if (kfMeta.enabled && !_activeVaultKeyBytes) {
      throw new Error('KEYFILE_REQUIRED');
    }
    const effectiveSecret = (kfMeta.enabled && _activeVaultKeyBytes)
      ? keyfileService.combineMasterAndKeyfile(password, _activeVaultKeyBytes)
      : password;

    const res = await vaultFormatV2.createVaultV2Envelope(argon2, data, effectiveSecret, targetKdf, { keyfile: kfMeta.enabled });
    try {
      setActiveV2Session(res.dek, res.header, res.wrap);
      setIsUnlocked(true);
      startIdleWatcher();
      setAuthoritativeVaultSession(data.entries, res.envelopeStr);
      writeVaultCiphertext(res.envelopeStr);
      return { ok: true, kdf: { alg: res.header.kdf.alg, m: res.header.kdf.m, t: res.header.kdf.t, p: res.header.kdf.p } };
    } catch (err) {
      if (res && res.dek) wipeKeyBuf(res.dek);
      clearVaultSessionSecrets();
      throw err;
    }
  });

  ipcMain.handle('vault-session-save', async (event, { data } = {}) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) {
      throw new Error('Vault is locked');
    }
    if (!hasActiveV2Dek()) {
      throw new Error('NO_ACTIVE_DEK');
    }
    if (!data || data.type !== 'fuin/vault' || !Array.isArray(data.entries)) {
      throw new Error('Invalid vault payload');
    }
    const envelopeStr = sessionKeyStore.withSecret('active-dek', (dekBuf) => {
      return vaultFormatV2.encryptVaultV2WithDek(data, dekBuf, _activeV2Header, _activeV2Wrap);
    });
    setAuthoritativeVaultSession(data.entries, envelopeStr);
    writeVaultCiphertext(envelopeStr);
    return { ok: true };
  });

  ipcMain.handle('vault-verify-master', async (event, { password } = {}) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) {
      throw new Error('Vault is locked');
    }
    const check = await verifyPasswordAgainstDisk(password);
    return check.ok ? { ok: true } : { ok: false, error: check.error, ...(check.message ? { message: check.message } : {}) };
  });

  ipcMain.handle('vault-change-master-pw', async (event, { currentPassword, newPassword, data, kdf } = {}) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) {
      throw new Error('Vault is locked');
    }
    if (typeof newPassword !== 'string' || newPassword.length === 0 || newPassword.length > 1024) {
      return { ok: false, error: 'invalid-new-password' };
    }
    const check = await verifyPasswordAgainstDisk(currentPassword);
    if (!check.ok) {
      return { ok: false, error: check.error, ...(check.message ? { message: check.message } : {}) };
    }
    const payload = (data && data.type === 'fuin/vault' && Array.isArray(data.entries)) ? data : check.parsed;
    if (!payload || payload.type !== 'fuin/vault' || !Array.isArray(payload.entries)) {
      return { ok: false, error: 'invalid-vault' };
    }
    const targetKdf = kdf
      ? vaultFormatV2.validateKdfParams(kdf, { requireSalt: false })
      : (_activeV2Header ? { alg: 'argon2id', m: _activeV2Header.kdf.m, t: _activeV2Header.kdf.t, p: _activeV2Header.kdf.p } : vaultFormatV2.DEFAULT_KDF);
    const kfMeta = loadKeyfileMeta();
    if (kfMeta.enabled && !_activeVaultKeyBytes) {
      return { ok: false, error: 'KEYFILE_REQUIRED' };
    }
    const effectiveSecret = (kfMeta.enabled && _activeVaultKeyBytes)
      ? keyfileService.combineMasterAndKeyfile(newPassword, _activeVaultKeyBytes)
      : newPassword;

    const res = await vaultFormatV2.createVaultV2Envelope(argon2, payload, effectiveSecret, targetKdf, { keyfile: kfMeta.enabled });
    try {
      writeVaultCiphertext(res.envelopeStr);
      setActiveV2Session(res.dek, res.header, res.wrap);
      setAuthoritativeVaultSession(payload.entries, res.envelopeStr);
      return { ok: true, kdf: { alg: res.header.kdf.alg, m: res.header.kdf.m, t: res.header.kdf.t, p: res.header.kdf.p } };
    } catch (err) {
      wipeKeyBuf(res.dek);
      throw err;
    }
  });

  ipcMain.handle('vault-kdf-info', (event) => {
    assertTrustedIpcSender(event);
    return buildKdfInfoResponse();
  });

  ipcMain.handle('vault-kdf-calibrate', async (event, { targetMs } = {}) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) {
      throw new Error('Vault is locked');
    }
    const result = await vaultFormatV2.calibrateArgon2idTarget(argon2, targetMs);
    return { ok: true, ...result };
  });

  ipcMain.handle('vault-kdf-apply', async (event, { currentPassword, kdf, data } = {}) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) {
      throw new Error('Vault is locked');
    }
    let validatedKdf;
    try {
      validatedKdf = vaultFormatV2.validateKdfParams(kdf, { requireSalt: false });
    } catch (err) {
      return { ok: false, error: err.message };
    }
    const check = await verifyPasswordAgainstDisk(currentPassword);
    if (!check.ok) {
      return { ok: false, error: check.error, ...(check.message ? { message: check.message } : {}) };
    }
    const payload = (data && data.type === 'fuin/vault' && Array.isArray(data.entries)) ? data : check.parsed;
    if (!payload || payload.type !== 'fuin/vault' || !Array.isArray(payload.entries)) {
      return { ok: false, error: 'invalid-vault' };
    }
    const kfMeta = loadKeyfileMeta();
    if (kfMeta.enabled && !_activeVaultKeyBytes) {
      return { ok: false, error: 'KEYFILE_REQUIRED' };
    }
    const effectiveSecret = (kfMeta.enabled && _activeVaultKeyBytes)
      ? keyfileService.combineMasterAndKeyfile(currentPassword, _activeVaultKeyBytes)
      : currentPassword;

    const res = await vaultFormatV2.createVaultV2Envelope(argon2, payload, effectiveSecret, validatedKdf, { keyfile: kfMeta.enabled });
    try {
      writeVaultCiphertext(res.envelopeStr);
      setActiveV2Session(res.dek, res.header, res.wrap);
      setAuthoritativeVaultSession(payload.entries, res.envelopeStr);
      return { ok: true, format: 'v2', kdf: { alg: res.header.kdf.alg, m: res.header.kdf.m, t: res.header.kdf.t, p: res.header.kdf.p } };
    } catch (err) {
      wipeKeyBuf(res.dek);
      throw err;
    }
  });

  ipcMain.handle('vault-save-touchid-active', async (event, { currentPassword } = {}) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) {
      throw new Error('Vault is locked');
    }
    if (typeof saveTouchIdWithSecret !== 'function') {
      return { ok: false, error: 'unavailable' };
    }
    const check = await verifyPasswordAgainstDisk(currentPassword);
    if (!check.ok) {
      return { ok: false, error: check.error, ...(check.message ? { message: check.message } : {}) };
    }
    const saved = Boolean(saveTouchIdWithSecret(currentPassword));
    return { ok: saved, ...(saved ? {} : { error: 'touchid-save-failed' }) };
  });

  ipcMain.handle('vault-export-encrypted', async (event, { password, data, kdf } = {}) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) {
      throw new Error('Vault is locked');
    }
    if (typeof password !== 'string' || password.length === 0 || password.length > 1024) {
      return { ok: false, error: 'invalid-password' };
    }
    if (!data || typeof data !== 'object') {
      return { ok: false, error: 'invalid-data' };
    }
    const targetKdf = kdf
      ? vaultFormatV2.validateKdfParams(kdf, { requireSalt: false })
      : (_activeV2Header ? { alg: 'argon2id', m: _activeV2Header.kdf.m, t: _activeV2Header.kdf.t, p: _activeV2Header.kdf.p } : vaultFormatV2.DEFAULT_KDF);
    const res = await vaultFormatV2.createVaultV2Envelope(argon2, data, password, targetKdf, { keyfile: false });
    wipeKeyBuf(res.dek);
    return { ok: true, envelope: res.envelopeStr, kdf: { alg: res.header.kdf.alg, m: res.header.kdf.m, t: res.header.kdf.t, p: res.header.kdf.p } };
  });

  ipcMain.handle('vault-decrypt-active-blob', async (event, { b64, password } = {}) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) {
      throw new Error('Vault is locked');
    }
    return decryptData(b64, password);
  });

  ipcMain.handle('vault-save-recovery-active', async (event, { currentPassword, recoveryKey } = {}) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) {
      throw new Error('Vault is locked');
    }
    if (typeof saveRecoveryPairSync !== 'function') {
      return { ok: false, error: 'unavailable' };
    }
    if (typeof recoveryKey !== 'string' || recoveryKey.trim().length < 16) {
      return { ok: false, error: 'invalid-recovery-key' };
    }
    const check = await verifyPasswordAgainstDisk(currentPassword);
    if (!check.ok) {
      return { ok: false, error: check.error, ...(check.message ? { message: check.message } : {}) };
    }
    const canonical = recoveryKey.trim().toUpperCase();
    const keyClean = canonical.replace(/-/g, '');
    const recEnc = await encryptData({ key: canonical, verified: true }, keyClean);
    const masterEnc = await encryptData({ master: currentPassword }, keyClean);
    saveRecoveryPairSync(recEnc, masterEnc);
    const kitEnc = await encryptData({ key: canonical, updatedAt: Date.now() }, currentPassword);
    return { ok: true, kitEnc };
  });

  ipcMain.handle('vault-verify-recovery-kit-active', async (event, { currentPassword, kitEnc } = {}) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) {
      throw new Error('Vault is locked');
    }
    if (typeof kitEnc !== 'string' || kitEnc.length < 80) {
      return { ok: false, error: 'missing-kit' };
    }
    const check = await verifyPasswordAgainstDisk(currentPassword);
    if (!check.ok) {
      return { ok: false, error: check.error, ...(check.message ? { message: check.message } : {}) };
    }
    try {
      const kitData = await decryptData(kitEnc, currentPassword);
      return { ok: true, key: kitData && typeof kitData.key === 'string' ? kitData.key : null };
    } catch {
      return { ok: false, error: 'decrypt-failed' };
    }
  });

  // ── IPC: Optional Fuin Vault KeyFile (.keyx) 2FA ──────────────────
  ipcMain.handle('vault-keyfile-status', (event) => {
    assertTrustedIpcSender(event);
    const meta = loadKeyfileMeta();
    return {
      enabled: meta.enabled,
      hashHint: meta.hashHint,
      selectedFileName: _pendingVaultKeyMeta ? _pendingVaultKeyMeta.fileName : null,
      selectedHashHint: _pendingVaultKeyMeta ? _pendingVaultKeyMeta.hashHint : null,
    };
  });

  ipcMain.handle('vault-keyfile-select', async (event) => {
    assertTrustedIpcSender(event);
    if (!dialog) return { ok: false, error: 'dialog-unavailable' };
    const { canceled, filePaths } = await dialog.showOpenDialog(getMainWindow ? getMainWindow() : null, {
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
    try {
      const selectedPath = filePaths[0];
      parsed = readValidatedKeyfile(selectedPath);
      const meta = loadKeyfileMeta();
      if (meta.enabled && meta.hashHint && meta.hashHint !== parsed.hashHint) {
        clearPendingVaultKeyfile();
        return { ok: false, error: 'hash-mismatch', hashHint: parsed.hashHint };
      }
      clearPendingVaultKeyfile();
      _pendingVaultKeyBytes = Buffer.from(parsed.keyBytes);
      secureBuffer(_pendingVaultKeyBytes);
      const fileName = path.basename(selectedPath);
      _pendingVaultKeyMeta = { fileName, hashHint: parsed.hashHint };
      return { ok: true, fileName, hashHint: parsed.hashHint, matchesExpected: true };
    } catch (err) {
      return { ok: false, error: err && err.message ? err.message : 'invalid-keyfile' };
    } finally {
      if (parsed && parsed.keyBytes) keyfileService.zeroBuffer(parsed.keyBytes);
    }
  });

  ipcMain.handle('vault-keyfile-clear-selection', (event) => {
    assertTrustedIpcSender(event);
    clearPendingVaultKeyfile();
    return true;
  });

  ipcMain.handle('vault-keyfile-enable', async (event, { mode, currentPassword } = {}) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) throw new Error('Vault is locked');
    if (typeof currentPassword !== 'string' || currentPassword.length === 0 || currentPassword.length > 1024) {
      return { ok: false, error: 'invalid-password' };
    }
    if (mode !== 'generate' && mode !== 'existing') {
      return { ok: false, error: 'invalid-mode' };
    }
    if (loadKeyfileMeta().enabled) {
      return { ok: false, error: 'already-enabled' };
    }
    if (!fs.existsSync(DATA_FILE)) {
      return { ok: false, error: 'missing-vault' };
    }
    // Verify current password against on-disk vault BEFORE generating/writing any keyfile
    const onDiskB64 = fs.readFileSync(DATA_FILE, 'utf8').trim();
    let vaultObj = null;
    try {
      vaultObj = await decryptData(onDiskB64, currentPassword);
    } catch (decErr) {
      if (decErr && decErr.message && decErr.message.startsWith('Too many attempts.')) {
        return { ok: false, error: 'locked-out', message: decErr.message };
      }
      return { ok: false, error: 'wrong-password' };
    }
    if (!vaultObj || vaultObj.type !== 'fuin/vault' || !Array.isArray(vaultObj.entries)) {
      return { ok: false, error: 'invalid-vault' };
    }

    let keyBytes = null;
    let hashHint = null;
    let fileName = null;
    let newVaultKey = null;
    let jsonBuf = null;
    try {
      if (mode === 'generate') {
        const { canceled, filePath } = await dialog.showSaveDialog(getMainWindow ? getMainWindow() : null, {
          defaultPath: 'fuin-vault.keyx',
          filters: [{ name: 'KeePass KeyFile (.keyx)', extensions: ['keyx'] }],
        });
        if (canceled || !filePath) return { ok: false, canceled: true };
        const generated = keyfileService.generateKeyxXml();
        keyBytes = generated.keyBytes;
        hashHint = generated.hashHint;
        writeAtomicSync(filePath, generated.xml, { encoding: 'utf8', mode: 0o600 });
        fileName = path.basename(filePath);
      } else {
        const { canceled, filePaths } = await dialog.showOpenDialog(getMainWindow ? getMainWindow() : null, {
          filters: [
            { name: 'KeyFile (.keyx, .key)', extensions: ['keyx', 'key'] },
            { name: 'All Files', extensions: ['*'] },
          ],
          properties: ['openFile'],
        });
        if (canceled || !filePaths?.[0]) return { ok: false, canceled: true };
        const parsed = readValidatedKeyfile(filePaths[0]);
        keyBytes = parsed.keyBytes;
        hashHint = parsed.hashHint;
        fileName = path.basename(filePaths[0]);
      }

      // Encrypt vault atomically with combined secret BEFORE activating meta file
      const effectiveSecret = keyfileService.combineMasterAndKeyfile(currentPassword, keyBytes);
      let packetB64 = null;
      let v2Res = null;
      if (_activeV2Header) {
        const kdfBase = { alg: 'argon2id', m: _activeV2Header.kdf.m, t: _activeV2Header.kdf.t, p: _activeV2Header.kdf.p };
        v2Res = await vaultFormatV2.createVaultV2Envelope(argon2, vaultObj, effectiveSecret, kdfBase, { keyfile: true });
        packetB64 = v2Res.envelopeStr;
      } else {
        const vaultSalt = crypto.randomBytes(32);
        const iv = crypto.randomBytes(12);
        newVaultKey = await deriveVaultKey(effectiveSecret, vaultSalt, false);
        jsonBuf = Buffer.from(JSON.stringify(vaultObj), 'utf8');
        secureBuffer(jsonBuf);
        const cipher = crypto.createCipheriv('aes-256-gcm', newVaultKey, iv);
        const c1 = cipher.update(jsonBuf);
        const c2 = cipher.final();
        const tag = cipher.getAuthTag();
        packetB64 = Buffer.concat([vaultSalt, iv, tag, c1, c2]).toString('base64');
      }

      writeAtomicSync(DATA_FILE, packetB64, { encoding: 'utf8', mode: 0o600 });
      try {
        saveKeyfileMeta(hashHint);
      } catch (metaErr) {
        try { writeAtomicSync(DATA_FILE, onDiskB64, { encoding: 'utf8', mode: 0o600 }); } catch {}
        if (v2Res && v2Res.dek) wipeKeyBuf(v2Res.dek);
        throw metaErr;
      }

      if (v2Res) {
        setActiveV2Session(v2Res.dek, v2Res.header, v2Res.wrap);
      }
      wipeKeyBuf(_activeVaultKeyBytes);
      _activeVaultKeyBytes = Buffer.from(keyBytes);
      secureBuffer(_activeVaultKeyBytes);
      clearPendingVaultKeyfile();
      setAuthoritativeVaultSession(vaultObj.entries, packetB64);

      // Disable Touch ID so stolen device alone cannot bypass .keyx 2FA
      if (typeof clearTouchIdKey === 'function') {
        try { clearTouchIdKey(); } catch {}
      }
      return { ok: true, fileName, hashHint };
    } catch (err) {
      return { ok: false, error: err && err.message ? err.message : 'enable-failed' };
    } finally {
      if (keyBytes) keyfileService.zeroBuffer(keyBytes);
      wipeKeyBuf(newVaultKey);
      wipeKeyBuf(jsonBuf);
    }
  });

  ipcMain.handle('vault-keyfile-disable', async (event, { currentPassword } = {}) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) throw new Error('Vault is locked');
    if (typeof currentPassword !== 'string' || currentPassword.length === 0 || currentPassword.length > 1024) {
      return { ok: false, error: 'invalid-password' };
    }
    if (!loadKeyfileMeta().enabled) {
      return { ok: false, error: 'not-enabled' };
    }
    if (!_activeVaultKeyBytes) {
      return { ok: false, error: 'KEYFILE_REQUIRED' };
    }
    if (!fs.existsSync(DATA_FILE)) {
      return { ok: false, error: 'missing-vault' };
    }
    const onDiskB64 = fs.readFileSync(DATA_FILE, 'utf8').trim();
    let vaultObj = null;
    try {
      vaultObj = await decryptData(onDiskB64, currentPassword);
    } catch (decErr) {
      if (decErr && decErr.message && decErr.message.startsWith('Too many attempts.')) {
        return { ok: false, error: 'locked-out', message: decErr.message };
      }
      return { ok: false, error: 'wrong-password' };
    }
    let newVaultKey = null;
    let jsonBuf = null;
    try {
      let packetB64 = null;
      let v2Res = null;
      if (_activeV2Header) {
        const kdfBase = { alg: 'argon2id', m: _activeV2Header.kdf.m, t: _activeV2Header.kdf.t, p: _activeV2Header.kdf.p };
        v2Res = await vaultFormatV2.createVaultV2Envelope(argon2, vaultObj, currentPassword, kdfBase, { keyfile: false });
        packetB64 = v2Res.envelopeStr;
      } else {
        const vaultSalt = crypto.randomBytes(32);
        const iv = crypto.randomBytes(12);
        newVaultKey = await deriveVaultKey(currentPassword, vaultSalt, false);
        jsonBuf = Buffer.from(JSON.stringify(vaultObj), 'utf8');
        secureBuffer(jsonBuf);
        const cipher = crypto.createCipheriv('aes-256-gcm', newVaultKey, iv);
        const c1 = cipher.update(jsonBuf);
        const c2 = cipher.final();
        const tag = cipher.getAuthTag();
        packetB64 = Buffer.concat([vaultSalt, iv, tag, c1, c2]).toString('base64');
      }

      const prevMeta = loadKeyfileMeta();
      writeAtomicSync(DATA_FILE, packetB64, { encoding: 'utf8', mode: 0o600 });
      try {
        removeKeyfileMeta();
      } catch (metaErr) {
        try { writeAtomicSync(DATA_FILE, onDiskB64, { encoding: 'utf8', mode: 0o600 }); } catch {}
        try { if (prevMeta.enabled && prevMeta.hashHint) saveKeyfileMeta(prevMeta.hashHint); } catch {}
        if (v2Res && v2Res.dek) wipeKeyBuf(v2Res.dek);
        throw metaErr;
      }
      if (v2Res) {
        setActiveV2Session(v2Res.dek, v2Res.header, v2Res.wrap);
      }
      clearVaultKeyfileMemory();
      setAuthoritativeVaultSession(vaultObj.entries, packetB64);
      return { ok: true };
    } catch (err) {
      return { ok: false, error: err && err.message ? err.message : 'disable-failed' };
    } finally {
      wipeKeyBuf(newVaultKey);
      wipeKeyBuf(jsonBuf);
    }
  });

  return {
    deriveVaultKey,
    encryptData,
    decryptData,
    decryptBackupPacket,
    safeCompare,
    runSerializedDecrypt,
    isOnDiskVaultCiphertext,
    clearVaultKeyfileMemory,
    clearVaultSessionSecrets,
    hasActiveV2Dek,
    getActiveKdfInfo: buildKdfInfoResponse,
    isVaultKeyfileEnabled: () => loadKeyfileMeta().enabled,
  };
}

module.exports = { createCryptoIpc };
