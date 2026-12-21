'use strict';

/**
 * FUIN - Vault Crypto Core & IPC Handlers
 * Extracted from main.js (zero behavioral change).
 */

const fs = require('fs');
const crypto = require('crypto');

function createCryptoIpc({
  ipcMain,
  argon2,
  zxcvbn,
  secureMemory,
  releaseSignature,
  machineId,
  secureBuffer,
  unsecureBuffer,
  zeroBuffer,
  DATA_FILE,
  RECOVERY_FILE,
  MASTER_ENC_FILE,
  getIsUnlocked,
  setIsUnlocked,
  startIdleWatcher,
  setAuthoritativeVaultSession,
  loadLockoutState,
  saveLockoutState,
  setRecoveryLegacyBound,
  assertTrustedIpcSender,
}) {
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
    if ((getIsUnlocked() || !fs.existsSync(DATA_FILE)) && plaintext && plaintext.type === 'fuin/vault' && Array.isArray(plaintext.entries)) {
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
              setIsUnlocked(true);
              startIdleWatcher();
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

  return {
    deriveVaultKey,
    encryptData,
    decryptData,
    decryptBackupPacket,
    safeCompare,
    runSerializedDecrypt,
    isOnDiskVaultCiphertext,
  };
}

module.exports = { createCryptoIpc };
