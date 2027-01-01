'use strict';

/**
 * FUIN - SSH Agent & WebAuthn/FIDO2 Passkey IPC Handlers
 * Extracted from main.js (zero behavioral change).
 */

const path = require('path');
const fs = require('fs');
const { classifyTouchIdError } = require('../touchIdHelper');

function createSshPasskeyIpc({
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
  getMainWindow,
  getIsUnlocked,
  getCurrentLang,
  recordActivity,
}) {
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
      getIsUnlocked,
      onActivity: () => recordActivity(),
      onSignApproval: async ({ title, fingerprint }) => {
        const cfg = loadSshAgentConfig();
        if (!cfg.requireApproval) return true;
        const safeTitle = sanitizePromptText(title || 'SSH Key', 80);
        const safeFp = sanitizePromptText(fingerprint || '', 80);
        let touchIdLockoutNote = '';
        if (
          process.platform === 'darwin' &&
          systemPreferences &&
          typeof systemPreferences.canPromptTouchID === 'function' &&
          systemPreferences.canPromptTouchID()
        ) {
          try {
            await systemPreferences.promptTouchID(`SSH imza onayı: ${safeTitle} (${safeFp})`);
            return true;
          } catch (err) {
            const classified = classifyTouchIdError(err);
            if (!classified.shouldFallbackToDialog) {
              return false;
            }
            const isEn = getCurrentLang() === 'en';
            if (classified.isLockout) {
              touchIdLockoutNote = isEn
                ? '\n\nTouch ID is locked out (Code -8). Unlock your Mac with your system password to reset it.'
                : '\n\nTouch ID kilitlendi (Code -8). Sıfırlamak için Mac parolanızla ekran kilidini açın.';
            }
          }
        }
        const mainWindow = getMainWindow();
        if (!mainWindow || mainWindow.isDestroyed()) return false;
        const isEn = getCurrentLang() === 'en';
        const res = await dialog.showMessageBox(mainWindow, {
          type: 'question',
          buttons: isEn ? ['Reject', 'Sign'] : ['Reddet', 'İmzala'],
          defaultId: 0,
          cancelId: 0,
          noLink: true,
          title: 'Fuin SSH Agent',
          message: isEn
            ? `Signature request for SSH key "${safeTitle}"`
            : `"${safeTitle}" SSH anahtarı ile imza isteği`,
          detail: `${isEn ? 'Fingerprint' : 'Parmak izi'}: ${safeFp}${touchIdLockoutNote}`,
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

  function wipeSshKeys() {
    if (sshAgentServer) {
      try { sshAgentServer.wipeKeys(); } catch {}
    }
  }

  function stopSshAgent() {
    if (sshAgentServer) {
      try { sshAgentServer.stop(); } catch {}
    }
  }

  ipcMain.handle('ssh-generate-key', (event, { algorithm, comment } = {}) => {
    assertTrustedIpcSender(event);
    if (!getIsUnlocked()) throw new Error('Vault is locked');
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
    if (!getIsUnlocked()) throw new Error('Vault is locked');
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
    if (!getIsUnlocked()) throw new Error('Vault is locked');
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
    if (!getIsUnlocked()) {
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
    const isEn = getCurrentLang() === 'en';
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

    let touchIdLockoutNote = '';
    if (isTouchIdPromptAvailable()) {
      try {
        await systemPreferences.promptTouchID(actionText);
        return true;
      } catch (err) {
        const classified = classifyTouchIdError(err);
        if (!classified.shouldFallbackToDialog) {
          return false;
        }
        if (classified.isLockout) {
          touchIdLockoutNote = isEn
            ? '\n\nTouch ID is locked out (Code -8). Unlock your Mac with your system password to reset it.'
            : '\n\nTouch ID kilitlendi (Code -8). Sıfırlamak için Mac parolanızla ekran kilidini açın.';
        }
      }
    }
    const mainWindow = getMainWindow();
    if (!mainWindow || mainWindow.isDestroyed()) return false;
    const res = await dialog.showMessageBox(mainWindow, {
      type: 'question',
      buttons: isEn
        ? ['Hand off to Browser', mode === 'create' ? 'Create Passkey' : 'Sign In']
        : ['Tarayıcıya Devret', mode === 'create' ? 'Passkey Oluştur' : 'Giriş Yap'],
      defaultId: 0,
      cancelId: 0,
      noLink: true,
      title: 'Fuin Passkey',
      message: actionText,
      detail: `${originDetail}${touchIdLockoutNote}`,
    });
    return res.response === 1;
  }

  async function promptPasskeyAccountChoice({ rpId, origin, candidates } = {}) {
    const mainWindow = getMainWindow();
    if (!mainWindow || mainWindow.isDestroyed()) return null;
    if (!Array.isArray(candidates) || candidates.length === 0) return null;
    const shown = candidates.slice(0, 6);
    const safeRp = sanitizePromptText(rpId, 128);
    const safeOrigin = sanitizePromptText(origin, 160);
    const isEn = getCurrentLang() === 'en';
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
    if (!getIsUnlocked()) return { ok: false, fallback: true, error: 'locked' };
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
    if (!getIsUnlocked()) return { ok: false, fallback: true, error: 'locked' };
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
    if (!getIsUnlocked()) return { ok: false, fallback: true, error: 'locked' };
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

  return {
    initSshAgent,
    wipeSshKeys,
    stopSshAgent,
  };
}

module.exports = { createSshPasskeyIpc };
