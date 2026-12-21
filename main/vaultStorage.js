'use strict';

/**
 * FUIN - Vault Storage, Atomic Persistence, WAL Recovery & Backup Manager
 * Extracted from main.js (zero behavioral change).
 */

const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const MAX_BACKUP_SNAPSHOTS = 20;

function createVaultStorage({
  app,
  machineId,
  RECOVERY_FILE,
  RECOVERY_STATUS_FILE,
}) {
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

      const compareBackupNewestFirst = (a, b) => {
        if (b.time !== a.time) return b.time - a.time;
        const stemA = a.name.endsWith('.bak') ? a.name.slice(0, -4) : a.name;
        const stemB = b.name.endsWith('.bak') ? b.name.slice(0, -4) : b.name;
        return stemB.localeCompare(stemA, undefined, { numeric: true });
      };

      const existingBefore = fs.readdirSync(backupDir)
        .filter(f => f.startsWith(prefix) && f.endsWith('.bak'))
        .map(f => ({ name: f, time: fs.statSync(path.join(backupDir, f)).mtimeMs }))
        .sort(compareBackupNewestFirst);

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
        .map(f => ({ name: f, time: fs.statSync(path.join(backupDir, f)).mtimeMs }))
        .sort(compareBackupNewestFirst);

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
      .sort((a, b) => {
        if (b.stat.mtimeMs !== a.stat.mtimeMs) return b.stat.mtimeMs - a.stat.mtimeMs;
        const stemA = a.name.endsWith('.bak') ? a.name.slice(0, -4) : a.name;
        const stemB = b.name.endsWith('.bak') ? b.name.slice(0, -4) : b.name;
        return stemB.localeCompare(stemA, undefined, { numeric: true });
      });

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

  return {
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
    saveBackupLog,
    backupFile,
    recoverZeroByteFile,
    listVaultBackups,
  };
}

module.exports = { createVaultStorage, MAX_BACKUP_SNAPSHOTS };
