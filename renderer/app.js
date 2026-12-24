'use strict';

const api = window.kekkai;
let master = '', entries = [], editId = null, curView = 'all', totpIv = null;

let sessionKey = null;
const _pwScoreCache = new WeakMap();
let _latestHealthMetrics = null;
const RAM_SECRET_FIELDS = ['password', 'totp', 'cardNumber', 'cardCvv', 'cardPin', 'secureNote', 'sshPrivateKey', 'passkeyPrivateKey'];

async function memEncrypt(text) {
  if (text === null || text === undefined || text === '') return null;
  if (typeof text === 'object') {
    // Recover valid session-encrypted object instead of coercing to "[object Object]"
    if (Array.isArray(text.iv) && Array.isArray(text.data)) {
      const recovered = await memDecrypt(text);
      if (!recovered) return null;
      text = recovered;
    } else {
      return null;
    }
  }
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(String(text));
  const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, sessionKey, encoded);
  encoded.fill(0);
  return { iv: Array.from(iv), data: Array.from(new Uint8Array(cipher)) };
}
async function memDecrypt(encObj) {
  if (!encObj) return '';
  if (typeof encObj === 'string') return encObj;
  try {
    const iv = new Uint8Array(encObj.iv);
    const data = new Uint8Array(encObj.data);
    const dec = await crypto.subtle.decrypt({ name: "AES-GCM", iv: iv }, sessionKey, data);
    const str = new TextDecoder().decode(dec);
    new Uint8Array(dec).fill(0);
    return str;
  } catch { return ''; }
}

function scrubLegacySecret(field, val) {
  return field !== 'password' && val === '[object Object]' ? '' : val;
}

async function transformHistorySecrets(history, fn, fallbackEmpty) {
  if (!Array.isArray(history)) return [];
  return Promise.all(history.map(async h => {
    if (!h || typeof h !== 'object') return h;
    const out = { ...h };
    for (const field of RAM_SECRET_FIELDS) {
      if (h[field] !== undefined && h[field] !== null) {
        const cleanVal = typeof h[field] === 'string' ? scrubLegacySecret(field, h[field]) : h[field];
        out[field] = scrubLegacySecret(field, await fn(cleanVal));
      } else if (field === 'password' && fallbackEmpty !== undefined) {
        out[field] = await fn(fallbackEmpty);
      }
    }
    return out;
  }));
}

function normalizeTags(raw) {
  let list = [];
  if (Array.isArray(raw)) {
    list = raw;
  } else if (typeof raw === 'string') {
    list = raw.split(/[,;]/);
  }
  const seen = new Set();
  const out = [];
  for (const item of list) {
    if (typeof item !== 'string') continue;
    const cleaned = item.replace(/^#+/, '').replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 32);
    if (!cleaned) continue;
    const lower = cleaned.toLowerCase();
    if (seen.has(lower)) continue;
    seen.add(lower);
    out.push(cleaned);
    if (out.length >= 15) break;
  }
  return out;
}

function normalizeCustomFields(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (const f of raw) {
    if (!f || typeof f !== 'object') continue;
    const label = typeof f.label === 'string' ? f.label.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 64) : '';
    if (!label || label === '__proto__' || label === 'constructor' || label === 'prototype') continue;
    const hidden = Boolean(f.hidden);
    const val = f.value === undefined || f.value === null ? '' : f.value;
    if (val === '' && !label) continue;
    out.push({ label, value: val, hidden });
    if (out.length >= 20) break;
  }
  return out;
}

async function transformCustomFieldsSecrets(fields, fn) {
  const clean = normalizeCustomFields(fields);
  return Promise.all(clean.map(async (f) => {
    if (!f.hidden) {
      const plain = typeof f.value === 'string' ? f.value : (f.value ? await memDecrypt(f.value) : '');
      return { label: f.label, value: plain, hidden: false };
    }
    const raw = typeof f.value === 'string' ? scrubLegacySecret('password', f.value) : f.value;
    const converted = await fn(raw);
    return { label: f.label, value: converted, hidden: true };
  }));
}

async function serializeEntryPlain(e) {
  const out = { ...e, type: e.type || 'login' };
  for (const field of RAM_SECRET_FIELDS) {
    out[field] = scrubLegacySecret(field, await memDecrypt(e[field]));
  }
  if (Array.isArray(e.history)) {
    out.history = await transformHistorySecrets(e.history, memDecrypt);
  }
  if (Array.isArray(e.tags)) {
    out.tags = normalizeTags(e.tags);
  }
  if (Array.isArray(e.customFields)) {
    out.customFields = await transformCustomFieldsSecrets(e.customFields, memDecrypt);
  }
  return out;
}

async function hydrateEntryMemory(e, id = null) {
  const out = { ...e, id: id || e.id || crypto.randomUUID(), type: e.type || 'login' };
  for (const field of RAM_SECRET_FIELDS) {
    const raw = e[field] || '';
    const clean = typeof raw === 'string' ? scrubLegacySecret(field, raw) : scrubLegacySecret(field, await memDecrypt(raw));
    out[field] = await memEncrypt(clean);
  }
  if (Array.isArray(e.history)) {
    out.history = await transformHistorySecrets(e.history, memEncrypt, '');
  }
  if (e.tags !== undefined) {
    out.tags = normalizeTags(e.tags);
  }
  if (Array.isArray(e.customFields)) {
    out.customFields = await transformCustomFieldsSecrets(e.customFields, memEncrypt);
  }
  return out;
}

let revealT = {};

// ── Platforma göre pencere kontrolleri (macOS: solda/renkli daire,
// Windows/Linux: sağda/kare buton) ──────────────────────────────────
(function adaptTitlebarToPlatform() {
  if (api.platform === 'darwin') return; // varsayılan HTML zaten macOS düzeninde
  const controls = document.querySelector('.titlebar-controls');
  const tbRight = document.querySelector('.tb-right');
  if (!controls || !tbRight) return;
  controls.classList.add('win-style');
  tbRight.appendChild(controls); // sağ tarafa taşı
})();

// ── Tema (koyu/açık mod) ─────────────────────────────────────────────
function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  const half = document.getElementById('themeToggleHalf');
  if (half) {
    half.setAttribute('d', theme === 'dark' ? 'M12 3a9 9 0 0 1 0 18z' : 'M12 3a9 9 0 0 0 0 18z');
  }
  localStorage.setItem('fuin-theme', theme);
}
function toggleTheme() {
  const cur = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  applyTheme(cur);
}
applyTheme(localStorage.getItem('fuin-theme') || (window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'));

// ── Pano sayacı ───────────────────────────────────────────────────
let clipToastT = null;
api.onClipboardCleared(() => toast(t('toastClipCleared')));

async function copySecure(text, label, durationMs = 30000) {
  await api.copySecure(text, durationMs);
  // Toast: geri sayım göster
  let sec = Math.round(durationMs / 1000);
  const tick = () => {
    toast(`${label || t('toastCopiedDefault')} — ${t('toastClipTimer').replace('{s}', sec)}`);
    if (sec > 0) { sec--; clipToastT = setTimeout(tick, 1000); }
  };
  clearTimeout(clipToastT);
  tick();
}

// ── INIT ──────────────────────────────────────────────────────────
async function init() {
  try {
    const badge = document.getElementById('cryptoBadge');
    if (badge) badge.removeAttribute('data-i18n');
    const info = await api.cryptoInfo();
    if (badge && info) {
      badge.textContent = info.argon2 ? 'Argon2id · Dual-Key' : 'PBKDF2 · Dual-Key';
      badge.style.color  = info.argon2 ? 'var(--green)' : 'var(--amber)';
    }
  } catch {}
}
init();

// ── TOTP (totpEngine servisi ile) ─────────────────────────────────
function b32dec(s) {
  return TotpEngine.base32Decode(s, { loose: true });
}
async function getTOTP(secret) {
  return await TotpEngine.getTOTP(secret);
}

async function sha1hex(str) {
  const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map(b=>b.toString(16).padStart(2,'0')).join('').toUpperCase();
}

// ── RECOVERY KEY ──────────────────────────────────────────────────
const RECOVERY_KIT_STORAGE_KEY = 'fuin-recovery-kit-enc';

function normalizeRecoveryKeyFormat(rawKey) {
  const clean = String(rawKey || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (!clean) return '';
  if (clean.length >= 16 && /^[A-Z0-9]+$/.test(clean)) {
    return clean.match(/.{1,8}/g).join('-');
  }
  return String(rawKey || '').trim().toUpperCase();
}

async function cacheRecoveryKitEnvelope(key, masterPw) {
  const canonical = normalizeRecoveryKeyFormat(key);
  if (!canonical || !masterPw || !api?.encrypt) return;
  try {
    const kitEnc = await api.encrypt({ key: canonical, updatedAt: Date.now() }, masterPw);
    if (typeof localStorage !== 'undefined' && typeof localStorage.setItem === 'function') {
      localStorage.setItem(RECOVERY_KIT_STORAGE_KEY, kitEnc);
    }
  } catch {}
}

function clearRecoveryKitEnvelope() {
  try {
    if (typeof localStorage !== 'undefined' && typeof localStorage.removeItem === 'function') {
      localStorage.removeItem(RECOVERY_KIT_STORAGE_KEY);
    }
  } catch {}
}

function generateRecoveryKey() {
  return window.FuinRecoveryUI.generateRecoveryKey();
}

async function saveRecoveryKey(key, masterPw) {
  const canonicalKey = normalizeRecoveryKeyFormat(key);
  const keyClean = canonicalKey.replace(/-/g, '');
  // recovery.enc: { key, verified } — kurtarma anahtarını doğrulamak için
  const enc = await api.encrypt({ key: canonicalKey, verified: true }, keyClean);
  // master.enc: { master } — şifre değiştirirken vault'u yeniden şifrelemek için
  const masterEnc = await api.encrypt({ master: masterPw }, keyClean);
  // Her iki dosya tek bir ayrıcalıklı atomik işlemle diske yazılır
  await api.saveRecoveryPair(enc, masterEnc);
  await cacheRecoveryKitEnvelope(canonicalKey, masterPw);
  if (typeof document !== 'undefined') {
    const disp = document.getElementById('recoveryKeyDisplay');
    if (disp) disp.textContent = canonicalKey;
  }
}

// ADV-03: Recovery Migration Status Check & UI Update
async function checkRecoveryStatus() {
  if (!api.getRecoveryStatus) return;
  try {
    const status = await api.getRecoveryStatus();
    const banner = document.getElementById('recoveryMigrationBanner');
    const settingWarn = document.getElementById('recoverySettingWarning');
    const badge = document.getElementById('recoveryStatusBadge');

    if (status.legacyBound) {
      // If vault is unlocked and legacyBound is true, persist portable vault immediately
      if (master) {
        try { await persist(); } catch (e) { console.warn('Auto-migration persist error:', e); }
      }
      if (banner) banner.style.display = 'flex';
      if (settingWarn) settingWarn.style.display = 'block';
      if (badge) {
        badge.textContent = t('recoveryStatusLegacy');
        badge.style.color = 'var(--amber)';
        badge.style.display = 'inline-block';
      }
    } else {
      if (banner) banner.style.display = 'none';
      if (settingWarn) settingWarn.style.display = 'none';
      if (badge) {
        badge.textContent = status.exists ? t('recoveryStatusPortable') : '';
        badge.style.color = 'var(--green)';
        badge.style.display = status.exists ? 'inline-block' : 'none';
      }
    }
  } catch (err) {
    console.error('checkRecoveryStatus error:', err);
  }
}

async function handleRegenerateRecovery() {
  if (!master) { toast(t('toastWrongPassword')); return; }
  if (!confirm(t('confirmRegenRecovery'))) return;
  try {
    const rKey = generateRecoveryKey();
    await saveRecoveryKey(rKey, master);
    document.getElementById('recoveryKeyDisplay').textContent = rKey;
    document.getElementById('recoveryOverlay').classList.add('open');
    await checkRecoveryStatus();
    toast(t('toastRecoveryRegenerated'));
  } catch (err) {
    console.error('Regenerate recovery error:', err);
    toast(t('toastError'));
  }
}

// ── LOCK / UNLOCK ─────────────────────────────────────────────────
async function unlock() {
  sessionKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const pw = document.getElementById('masterInp').value;
  if (!pw || pw.length < 8) { toast(t('toastMinChars')); return; }

  const exists = await api.dataExists();
  const btn    = document.getElementById('unlockBtn');
  const loading = document.getElementById('lockLoading');
  const loadTxt = document.getElementById('lockLoadingText');

  btn.disabled = true;
  loading.classList.add('show');
  loadTxt.textContent = t('lockVerifying');

  if (exists) {
    const raw = await api.loadData();
    if (raw) {
      try { 
        let parsed = await api.decrypt(raw, pw); 
        if (parsed && parsed.type === 'fuin/vault') {
          entries = parsed.entries || [];
        } else {
          entries = Array.isArray(parsed) ? parsed : (parsed.entries || []);
        }

        let hadCorruptArtifact = false;
        const seenContent = new Set();
        entries = entries.filter(e => {
           const isLogin = !e.type || e.type === 'login';
           if (isLogin && (e.site === 'Yeni Hesap' || e.site === 'Bilinmeyen Site') && !e.username && !e.password) {
             hadCorruptArtifact = true;
             return false;
           }
           if (RAM_SECRET_FIELDS.some(f => f !== 'password' && e[f] === '[object Object]')) {
             hadCorruptArtifact = true;
           }
           const key = isLogin
             ? `${e.site}||${e.username}||${e.password}||${e.isDeleted ? '1' : '0'}`
             : (e.id || `${e.type}||${e.site}||${e.cardLastFour || ''}`);
           if (seenContent.has(key)) return false;
           seenContent.add(key);
           return true;
        });

        const seenIds = new Set();
        entries = await Promise.all(entries.map(async e => {
           let id = e.id;
           while(seenIds.has(id) || !id) id = crypto.randomUUID();
           seenIds.add(id);
           return hydrateEntryMemory(e, id);
        }));
        if (hadCorruptArtifact) {
          setTimeout(() => { if (master) persist().catch(() => {}); }, 200);
        }
      }
      catch (err) {
        btn.disabled = false; loading.classList.remove('show');
        if (err && err.message && err.message.includes('Too many attempts')) {
          toast(err.message);
        } else {
          toast(t('toastWrongPassword'));
        }
        const inp = document.getElementById('masterInp');
        inp.style.borderColor = 'var(--red)';
        setTimeout(() => inp.style.borderColor='', 800);
        return;
      }
    } else { entries = []; }
  } else { entries = []; }

  master = pw;
  document.getElementById('masterInp').value = '';
  btn.disabled = false; loading.classList.remove('show');
  document.getElementById('lockScreen').style.display = 'none';
  const appEl = document.getElementById('app');
  appEl.style.display='flex'; appEl.style.flexDirection='column';
  renderList();
  renderCategoryNav();
  loadSyncSettings();
  api.setUnlockState(true);
  syncSshKeysToAgent().catch(() => {});
  refreshSshAgentSettingsUI().catch(() => {});
  silentCheckForUpdates();
  checkRecoveryStatus();
  if (exists && window.FuinWhatsNewController) {
    (async () => {
      try {
        const curVer = (window.kekkai?.getAppVersion ? await window.kekkai.getAppVersion() : '1.0.0-beta.17') || '1.0.0-beta.17';
        window.FuinWhatsNewController.checkOnUnlock(curVer);
      } catch {}
    })();
  }
  
  if (!exists) {
    await persist();
    const rKey = generateRecoveryKey();
    await saveRecoveryKey(rKey, pw);
    document.getElementById('recoveryKeyDisplay').textContent = rKey;
    document.getElementById('recoveryOverlay').classList.add('open');
  }

  if (api.saveTouchIdKey && localStorage.getItem('fuin-touchid-enabled') === 'true') {
    try {
      const saved = await api.saveTouchIdKey(pw);
      if (!saved) {
        const toggle = document.getElementById('touchIdSettingToggle');
        if (toggle) toggle.checked = false;
        toast(t('toastTouchIdKeychainError'));
      }
    } catch {}
  }
}

function lock() {
  master = null;
  sessionKey = null;
  entries = [];
  _latestHealthMetrics = null;
  const pendingRepromptCancel = repromptCancelAction;
  repromptPendingAction = null;
  repromptCustomVerifier = null;
  repromptCancelAction = null;
  if (typeof pendingRepromptCancel === 'function') {
    try { pendingRepromptCancel(); } catch {}
  }
  if (typeof _lastGenRes !== 'undefined') _lastGenRes = null;
  ['recoveryKeyDisplay','totpCode','totpSiteName','verifyRecoveryMsg','repromptMsg','changePwMsg','genPwDisplay'].forEach(id => {
    const el = document.getElementById(id);
    if (el) {
      el.textContent = '';
      if (['verifyRecoveryMsg','repromptMsg','changePwMsg'].includes(id) && el.style) el.style.display = 'none';
    }
  });
  ['pwHistoryList','backupHistoryList','hibpResults','healthDetails','healthGrid'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.innerHTML = '';
  });
  ['qrCanvas','pairQrCanvas'].forEach(id => {
    const c = document.getElementById(id);
    if (c && typeof c.getContext === 'function') {
      try { c.getContext('2d')?.clearRect(0, 0, c.width || 300, c.height || 300); } catch {}
    }
  });
  try { api?.clearSyncKey?.(); } catch {}
  ['f-site','f-user','f-pw','f-note','f-tags','f-url','f-totp','f-cardholder','f-card-number','f-card-expiry','f-card-cvv','f-card-pin','f-secure-note','f-ssh-pubkey','f-ssh-privkey','recoveryInp','newPwInp','genPwResult','syncPasswordInput','curPwInp','newMasterPwInp','newMasterPwConfirmInp','repromptPwInp','verifyRecoveryInp'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.value = '';
  });
  const sshFpEl = document.getElementById('f-ssh-fingerprint');
  if (sshFpEl) sshFpEl.textContent = '';
  const cfListEl = document.getElementById('customFieldsList');
  if (cfListEl) cfListEl.innerHTML = '';
  ['curPwInp','newMasterPwInp','newMasterPwConfirmInp','f-pw','f-card-cvv','f-card-pin','newPwInp','repromptPwInp','masterInp'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.type = 'password';
  });
  if (typeof revealT === 'object' && revealT) {
    Object.keys(revealT).forEach(k => { clearTimeout(revealT[k]); delete revealT[k]; });
    revealT = {};
  }
  if (lanSyncCountdownTimer) {
    clearInterval(lanSyncCountdownTimer);
    lanSyncCountdownTimer = null;
  }
  const pwListEl = document.getElementById('pwList');
  if (pwListEl) pwListEl.innerHTML = '';
  const catNavEl = document.getElementById('categoryNav');
  if (catNavEl) { catNavEl.innerHTML = ''; catNavEl.style.display = 'none'; }
  const catSecEl = document.getElementById('categoryNavSection');
  if (catSecEl) catSecEl.style.display = 'none';
  const catDivEl = document.getElementById('catDividerTop');
  if (catDivEl) catDivEl.style.display = 'none';
  isCategoriesExpanded = false;
  const catIcon = document.getElementById('catToggleIcon');
  if (catIcon) catIcon.style.transform = 'rotate(0deg)';
  ['addOverlay','totpOverlay','genOverlay','pairOverlay','lanSyncOverlay','newCategoryOverlay','changePwOverlay','backupOverlay','recoveryOverlay','repromptOverlay','pwHistoryOverlay','verifyRecoveryOverlay','backupHistoryOverlay','forgotOverlay'].forEach(id => {
    document.getElementById(id)?.classList.remove('open');
  });
  const overlaySyncPass = document.getElementById('overlaySyncPass');
  if (overlaySyncPass) overlaySyncPass.style.display = 'none';
  document.getElementById('lockScreen').style.display='flex';
  document.getElementById('app').style.display='none';
  document.getElementById('searchInp').value='';
  document.getElementById('unlockBtn').disabled=false;
  document.getElementById('lockLoading').classList.remove('show');
  editId=null;
  document.getElementById('masterInp').value='';
  closeTOTPTimer();
  if (window.FuinAtelierInspector && typeof window.FuinAtelierInspector.clearOnLock === 'function') {
    window.FuinAtelierInspector.clearOnLock();
  }
  if (clipToastT) {
    clearTimeout(clipToastT);
    clipToastT = null;
  }
  try { if (api?.cancelClipboardClear) api.cancelClipboardClear(); } catch {}
  try { if (api?.setUnlockState) api.setUnlockState(false); } catch {}
  initTouchId();
  document.getElementById('autoLockOverlay')?.classList.remove('open');
  if (pendingExtReveal) { try { api?.extRespond?.(pendingExtReveal.requestId, { error: 'locked' }); } catch {} pendingExtReveal = null; }
  document.getElementById('extRevealOverlay')?.classList.remove('open');
  const banner = document.getElementById('recoveryMigrationBanner');
  if (banner) banner.style.display = 'none';
}

function initTouchId() {
  const setCard = document.getElementById('touchIdSettingCard');
  if (setCard) setCard.style.display = api?.platform === 'darwin' ? 'flex' : 'none';
  
  const tb = document.getElementById('touchIdBtn');
  if (tb) tb.style.display = 'none'; // Güvenlik: Asenkron sorgulardan önce her zaman gizle
  
  if (api?.checkTouchId) {
    api.checkTouchId().then(hasTouch => {
      if (!hasTouch) return;
      const isEnabled = localStorage.getItem('fuin-touchid-enabled') === 'true';
      if (!isEnabled) return;
      const currentTb = document.getElementById('touchIdBtn');
      if (currentTb) {
        currentTb.style.display = 'flex';
        const doTouchAuth = async () => {
          const masterPw = await api.touchIdUnlock();
          if (masterPw) {
            document.getElementById('masterInp').value = masterPw;
            unlock();
          } else {
            const st = await api.getTouchIdStatus?.().catch(() => null);
            if (st?.lastError === 'keychain-denied') {
              toast(t('toastTouchIdKeychainError'));
            }
          }
        };
        if (currentTb.parentNode && typeof currentTb.cloneNode === 'function') {
          const newTb = currentTb.cloneNode(true);
          currentTb.parentNode.replaceChild(newTb, currentTb);
          newTb.addEventListener('click', doTouchAuth);
        } else {
          currentTb.onclick = doTouchAuth;
        }
      }
    }).catch(() => {});
  }
}

// ── FAZ 2 — AUTO-LOCK (idle timeout / ekran kilidi / suspend) ─────
api.onAutoLockWarning((sec) => {
  const overlay = document.getElementById('autoLockOverlay');
  document.getElementById('autoLockCountdown').textContent = sec;
  overlay.classList.add('open');
});
api.onAutoLockWarningCancel(() => {
  document.getElementById('autoLockOverlay')?.classList.remove('open');
});
api.onForceLock((reason) => {
  document.getElementById('autoLockOverlay')?.classList.remove('open');
  if (!master) return; // zaten kilitliyse tekrar işlem yapma
  lock();
  const msgs = {
    idle:        t('autoLockIdle'),
    suspend:     t('autoLockSuspend'),
    'lock-screen':t('autoLockScreen'),
  };
  toast(msgs[reason] || t('autoLockGeneric'));
});
function dismissAutoLockWarning() {
  document.getElementById('autoLockOverlay')?.classList.remove('open');
}

let _lastActivityReport = 0;
function reportUserActivity() {
  const now = Date.now();
  if (now - _lastActivityReport > 5000) {
    _lastActivityReport = now;
    try { api.notifyActivity?.(); } catch {}
  }
}
window.addEventListener('pointerdown', reportUserActivity, { passive: true });
window.addEventListener('keydown', reportUserActivity, { passive: true });

// ── TARAYICI EKLENTİSİ KÖPRÜSÜ ──────────────────────────────────────
// main.js sadece taşıyıcı; asıl arama/ifşa işlemi burada (renderer'ın
// bellekte tuttuğu `entries` üzerinde) yapılır — şifre çözülmüş veri
// hiçbir zaman main process'te veya diskte durmaz.
function normalizeDomain(str) {
  if (!str) return '';
  let s = String(str).trim().toLowerCase();
  if (!s || s.startsWith('androidapp://')) return '';
  if (!/^https?:\/\//.test(s)) s = 'https://' + s;
  try { return new URL(s).hostname.replace(/^www\./, '').replace(/\.+$/, ''); }
  catch {
    const stripped = String(str).trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
    const authorityPart = stripped.split(/[/?#]/)[0];
    const atIdx = authorityPart.lastIndexOf('@');
    const raw = (atIdx >= 0 ? authorityPart.slice(atIdx + 1) : authorityPart).replace(/^www\./, '');
    if (raw.startsWith('[')) {
      const endBracket = raw.indexOf(']');
      return (endBracket !== -1 ? raw.slice(0, endBracket + 1) : raw).replace(/\.+$/, '');
    }
    if ((raw.match(/:/g) || []).length > 1) return raw.replace(/\.+$/, '');
    return raw.split(':')[0].replace(/\.+$/, '');
  }
}
const MULTI_TENANT_SUFFIXES = new Set([
  'github.io',
  'pages.dev',
  'vercel.app',
  'netlify.app',
  'gitlab.io',
  'herokuapp.com',
  'firebaseapp.com',
  'fly.dev',
  'render.com',
  'onrender.com',
  'workers.dev',
  'web.app',
  'azurewebsites.net',
  'cloudfront.net',
  'railway.app',
  'up.railway.app',
  'deno.dev',
  'appspot.com',
  'surge.sh',
  'amplifyapp.com',
  'elasticbeanstalk.com',
  's3.amazonaws.com',
  'amazonaws.com',
  'on.aws',
  'fastly.net',
  'b-cdn.net',
  'ngrok-free.app',
  'ngrok-free.dev',
  'ngrok.io',
  'glitch.me',
  'myshopify.com',
  '000webhostapp.com',
  'pipedream.net',
  'pantheonsite.io',
  'wixsite.com',
  'ghost.io',
  'substack.com',
  'azureedge.net',
  'trafficmanager.net',
  'blob.core.windows.net',
  'core.windows.net',
  'azurestaticapps.net',
  'googleapis.com',
  'cloudfunctions.net',
  'r2.dev',
  'wordpress.com',
  'blogspot.com',
  'tumblr.com',
  'itch.io',
  'notion.site',
  'webflow.io',
  'replit.app',
  'run.app',
  'hf.space',
  'trycloudflare.com',
  'pythonanywhere.com',
  'eu.org',
  'uk.com',
  'us.com',
  'duckdns.org',
  'ddns.net',
  'csb.app',
  'codesandbox.io',
  'neocities.org',
  'framer.app'
]);

const COMPOUND_CCTLD_SLDS = new Set([
  'co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'or', 'ne', 'go', 'gob',
  'mil', 'biz', 'info', 'gen', 'web', 'nom', 'bel', 'pol', 'k12', 'av',
  'dr', 'bbs', 'tsk', 'kep', 'me', 'firm', 'ind'
]);

function isIpLiteralHost(h) {
  if (!h) return false;
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(h) || h.includes(':') || h.startsWith('[');
}

function isCompoundCcTldSuffix(h) {
  const parts = String(h || '').split('.');
  if (parts.length !== 2) return false;
  return COMPOUND_CCTLD_SLDS.has(parts[0]) && /^[a-z]{2}$/.test(parts[1]);
}

function isMultiTenantHost(h) {
  if (!h) return false;
  if (MULTI_TENANT_SUFFIXES.has(h)) return true;
  for (const suffix of MULTI_TENANT_SUFFIXES) {
    if (h.endsWith('.' + suffix)) return true;
  }
  return false;
}

function domainMatches(entry, domain) {
  if (!entry || (entry.type && entry.type !== 'login')) return false;
  const entryDomain = normalizeDomain(entry?.url || entry?.site);
  const targetDomain = normalizeDomain(domain);
  if (!entryDomain || !targetDomain) return false;
  
  // Basit güvenlik: Çok kısa veya noktasız (örn. "com") domainleri reddet
  if (!entryDomain.includes('.') || entryDomain.length < 4) {
    return targetDomain === entryDomain;
  }

  // IPv4 / IPv6 adreslerinde yalnızca tam eşleşmeye izin ver
  if (isIpLiteralHost(entryDomain) || isIpLiteralHost(targetDomain)) {
    return targetDomain === entryDomain;
  }

  // Compound ccTLD public suffix'inin kendisi kayıtlıysa (örn. "co.kr", "com.tr") wildcard eşleşmeyi engelle
  if (isCompoundCcTldSuffix(entryDomain)) {
    return targetDomain === entryDomain;
  }

  // Multi-tenant public suffix kontrolü (EXT-01):
  // Eğer entryDomain doğrudan bir multi-tenant suffix ise (örn: "wordpress.com", "github.io"),
  // veya bilinen çok kiracılı bir platformun alt alan adı ise (örn: "myapp.github.io", "myapp.run.app"),
  // subdomain genişletmesi (wildcard match) YASAKLANIR, sadece tam eşleşmeye izin verilir.
  if (isMultiTenantHost(entryDomain) || isMultiTenantHost(targetDomain)) {
    return targetDomain === entryDomain;
  }
  
  // Sadece tam eşleşme veya sitenin bir subdomain'i olma durumuna izin ver
  // (Örn: kasa="google.com", site="accounts.google.com" -> Eşleşir)
  // (Örn: kasa="bank.co.kr", site="login.bank.co.kr" -> Eşleşir; "evil.co.kr" -> EşleşMEZ)
  // (Örn: kasa="accounts.google.com", site="google.com" -> EşleşMEZ - Principle of Least Privilege)
  return targetDomain === entryDomain || targetDomain.endsWith('.' + entryDomain);
}

let pendingExtReveal = null;

api.onExtLookupRequest((req) => {
  const matches = entries
    .filter(e => !e.isDeleted && domainMatches(e, req.domain))
    .map(e => ({ id: e.id, site: e.site, username: e.username }));
  api.extRespond(req.requestId, matches);
});

api.onExtListVaultItemsRequest?.(async (req) => {
  if (!master) {
    api.extRespond(req.requestId, { cards: [], notes: [] });
    return;
  }
  const cards = [];
  const notes = [];
  for (const e of entries) {
    if (e.isDeleted) continue;
    if (e.type === 'card') {
      let last4 = '••••';
      let brand = 'CARD';
      if (!e.reprompt) {
        if (e.cardLastFour) last4 = String(e.cardLastFour).slice(-4);
        if (e.cardBrand && e.cardBrand !== 'generic') brand = String(e.cardBrand).toUpperCase();
        if (e.cardNumber && (last4 === '••••' || brand === 'CARD')) {
          try {
            const rawNum = await memDecrypt(e.cardNumber);
            const digits = String(rawNum || '').replace(/\D+/g, '');
            if (digits.length >= 4) last4 = digits.slice(-4);
            if (/^9792/.test(digits)) brand = 'TROY';
            else if (/^4/.test(digits)) brand = 'VISA';
            else if (/^(5[1-5]|2[2-7])/.test(digits)) brand = 'MC';
            else if (/^3[47]/.test(digits)) brand = 'AMEX';
          } catch {}
        }
      }
      cards.push({
        id: e.id,
        title: e.site || '',
        cardholderName: e.reprompt ? '' : (e.cardholderName || ''),
        cardExpiry: e.reprompt ? '' : (e.cardExpiry || ''),
        last4,
        brand,
        reprompt: Boolean(e.reprompt)
      });
    } else if (e.type === 'note') {
      notes.push({
        id: e.id,
        title: e.site || '',
        category: e.category || '',
        reprompt: Boolean(e.reprompt)
      });
    }
  }
  api.extRespond(req.requestId, { cards, notes });
});

api.onExtRevealRequest(async (req) => {
  if (pendingExtReveal !== null) {
    api.extRespond(req.requestId, { error: 'busy' });
    return;
  }
  const entry = entries.find(e => e.id === req.entryId && !e.isDeleted);
  if (!entry) {
    api.extRespond(req.requestId, { error: 'not-found' });
    return;
  }
  if (!domainMatches(entry, req.domain)) {
    api.extRespond(req.requestId, { error: 'domain-mismatch' });
    return;
  }

  // Kesintisiz anında otomatik doldurma (Seamless Autofill):
  // Kasa açıkken ve alan adı tam eşleştiğinde doldurur; ancak reprompt (yüksek güvenlikli) kayıtlar her zaman masaüstü onayı ister.
  const requirePrompt = Boolean(entry.reprompt) || localStorage.getItem('fuin-ext-prompt-approval') === 'true';
  if (!requirePrompt) {
    try {
      api.extRespond(req.requestId, { username: entry.username, password: await memDecrypt(entry.password) });
      toast(t('toastExtCredSent'));
      await autoCopyTotpSecureIfPresent(entry);
    } catch {
      api.extRespond(req.requestId, { error: 'internal-error' });
    }
    return;
  }

  pendingExtReveal = { requestId: req.requestId, entry, domain: req.domain };
  document.getElementById('extRevealSite').textContent = entry.site;
  document.getElementById('extRevealUser').textContent = entry.username || '—';
  document.getElementById('extRevealDomain').textContent = req.domain || '—';
  document.getElementById('extRevealOverlay').classList.add('open');
});

async function computeTotpCodeForEntry(entry) {
  if (!entry || !entry.totp) return null;
  try {
    const secret = await memDecrypt(entry.totp);
    if (!secret) return null;
    if (typeof TotpEngine !== 'undefined' && TotpEngine.calculateTOTP) {
      const res = await TotpEngine.calculateTOTP(secret);
      const token = res && (res.token || res.formattedToken);
      return token ? String(token).replace(/\s+/g, '') : null;
    }
    const raw = await getTOTP(secret);
    return raw ? String(raw).replace(/\s+/g, '') : null;
  } catch {
    return null;
  }
}

async function autoCopyTotpSecureIfPresent(entry) {
  if (!entry || !entry.totp) return;
  try {
    const code = await computeTotpCodeForEntry(entry);
    if (code) {
      await copySecure(code, t('toastTotpCopied'), 30000);
    }
  } catch {}
}

async function performExtCopySecure(entry, field, requestId) {
  try {
    if (field === 'totp') {
      const code = await computeTotpCodeForEntry(entry);
      if (!code) {
        api.extRespond(requestId, { error: 'not-found' });
        return;
      }
      await copySecure(code, t('toastTotpCopied'), 30000);
      api.extRespond(requestId, { ok: true });
      return;
    }
    if (field === 'cardNumber') {
      if (entry.type !== 'card' || !entry.cardNumber) {
        api.extRespond(requestId, { error: 'not-found' });
        return;
      }
      const rawNum = await memDecrypt(entry.cardNumber);
      await copySecure(String(rawNum || '').replace(/\s+/g, ''), t('toastCardCopied'), 30000);
      api.extRespond(requestId, { ok: true });
      return;
    }
    if (field === 'cardCvv') {
      if (entry.type !== 'card' || !entry.cardCvv) {
        api.extRespond(requestId, { error: 'not-found' });
        return;
      }
      const rawCvv = await memDecrypt(entry.cardCvv);
      await copySecure(String(rawCvv || '').trim(), t('toastCopiedDefault'), 30000);
      api.extRespond(requestId, { ok: true });
      return;
    }
    if (field === 'secureNote') {
      if (entry.type !== 'note') {
        api.extRespond(requestId, { error: 'not-found' });
        return;
      }
      const rawNote = await memDecrypt(entry.secureNote || entry.note || entry.password);
      await copySecure(String(rawNote || ''), t('toastCopiedDefault'), 30000);
      api.extRespond(requestId, { ok: true });
      return;
    }
    const pw = await memDecrypt(entry.password);
    await copySecure(pw, t('toastPwCopied'), 30000);
    api.extRespond(requestId, { ok: true });
  } catch {
    api.extRespond(requestId, { error: 'internal-error' });
  }
}

api.onExtCopySecureRequest?.(async (req) => {
  if (!master) {
    api.extRespond(req.requestId, { error: 'locked' });
    return;
  }
  const entry = entries.find(e => e.id === req.entryId && !e.isDeleted);
  if (!entry) {
    api.extRespond(req.requestId, { error: 'not-found' });
    return;
  }
  const isVaultItemField = req.field === 'cardNumber' || req.field === 'cardCvv' || req.field === 'secureNote';
  if (!isVaultItemField && !domainMatches(entry, req.domain)) {
    api.extRespond(req.requestId, { error: 'domain-mismatch' });
    return;
  }
  if (req.field === 'username') {
    await copySecure(entry.username || '', t('toastCopiedDefault'), 30000);
    api.extRespond(req.requestId, { ok: true });
    return;
  }
  const requirePrompt = Boolean(entry.reprompt) || localStorage.getItem('fuin-ext-prompt-approval') === 'true';
  if (requirePrompt) {
    if (pendingExtReveal !== null) {
      api.extRespond(req.requestId, { error: 'busy' });
      return;
    }
    pendingExtReveal = { requestId: req.requestId, entry, domain: req.domain, mode: 'copy-secure', field: req.field || 'password' };
    document.getElementById('extRevealSite').textContent = entry.site || '—';
    document.getElementById('extRevealUser').textContent = entry.username || '—';
    document.getElementById('extRevealDomain').textContent = req.domain || '—';
    document.getElementById('extRevealOverlay').classList.add('open');
    return;
  }
  await performExtCopySecure(entry, req.field, req.requestId);
});

function getExtExcludedDomains() {
  try {
    const raw = localStorage.getItem('fuin-ext-excluded-domains');
    const arr = raw ? JSON.parse(raw) : [];
    return Array.isArray(arr) ? arr : [];
  } catch {
    return [];
  }
}

function isDomainExcludedFromSave(domain) {
  const norm = normalizeDomain(domain || '');
  if (!norm) return false;
  const list = getExtExcludedDomains();
  return list.some(ex => norm === ex || norm.endsWith('.' + ex));
}

api.onExtExcludeDomainRequest?.((req) => {
  const norm = normalizeDomain(req.domain || '');
  if (norm) {
    const list = getExtExcludedDomains();
    if (!list.includes(norm)) {
      list.push(norm);
      try { localStorage.setItem('fuin-ext-excluded-domains', JSON.stringify(list)); } catch {}
    }
  }
  api.extRespond(req.requestId, { ok: true });
});

api.onExtCheckSaveCandidateRequest?.(async (req) => {
  if (!master) {
    api.extRespond(req.requestId, { error: 'locked' });
    return;
  }
  if (!req.domain || !req.password || typeof req.password !== 'string') {
    api.extRespond(req.requestId, { shouldPrompt: false });
    return;
  }
  if (isDomainExcludedFromSave(req.domain)) {
    api.extRespond(req.requestId, { shouldPrompt: false, excluded: true });
    return;
  }

  const matchingEntries = entries.filter(e => !e.isDeleted && domainMatches(e, req.domain));
  if (!matchingEntries.length) {
    api.extRespond(req.requestId, { shouldPrompt: true, action: 'save', username: req.username || '' });
    return;
  }

  const reqUserNorm = (req.username || '').trim().toLowerCase();
  if (reqUserNorm) {
    const userMatch = matchingEntries.find(e => (e.username || '').trim().toLowerCase() === reqUserNorm);
    if (userMatch) {
      const existingPw = await memDecrypt(userMatch.password);
      if (existingPw === req.password) {
        api.extRespond(req.requestId, { shouldPrompt: false });
        return;
      }
      api.extRespond(req.requestId, {
        shouldPrompt: true,
        action: 'update',
        entryId: userMatch.id,
        username: userMatch.username || req.username || ''
      });
      return;
    }
  } else {
    // 2 adımlı (split-login) formlarda 2. adımda yalnızca şifre gelebilir:
    // Bu domain için aynı şifre zaten kayıtlıysa tekrar sorma.
    for (const m of matchingEntries) {
      const existingPw = await memDecrypt(m.password);
      if (existingPw === req.password) {
        api.extRespond(req.requestId, { shouldPrompt: false });
        return;
      }
    }
    // Bu domain için tek bir kayıt varsa güncelleme olarak öner (ancak kasadaki gizli kullanıcı adını içerik betiğine sızdırma)
    if (matchingEntries.length === 1) {
      api.extRespond(req.requestId, {
        shouldPrompt: true,
        action: 'update',
        entryId: matchingEntries[0].id,
        username: ''
      });
      return;
    }
  }

  api.extRespond(req.requestId, { shouldPrompt: true, action: 'save', username: req.username || '' });
});

function formatCleanSiteName(domain) {
  if (!domain) return 'Yeni Hesap';
  let clean = domain.replace(/^https?:\/\//i, '').replace(/^www\./i, '').split('/')[0].trim();
  const parts = clean.split('.');
  if (parts.length >= 2) {
    const name = parts[0];
    return name.charAt(0).toUpperCase() + name.slice(1) + '.' + parts.slice(1).join('.');
  }
  return clean.charAt(0).toUpperCase() + clean.slice(1);
}

function deduceCategory(domain) {
  if (!domain) return 'Diğer';
  const d = domain.toLowerCase();
  if (/chess|steam|twitch|epicgames|riotgames|blizzard|playstation|xbox|ea\.com|roblox|minecraft/i.test(d)) return 'Oyun';
  if (/twitter|x\.com|facebook|instagram|linkedin|tiktok|reddit|threads|pinterest|mastodon/i.test(d)) return 'Sosyal Medya';
  if (/gmail|mail|outlook|proton|yahoo|zoho|tutanota|fastmail/i.test(d)) return 'E-posta';
  if (/github|gitlab|bitbucket|stackoverflow|vercel|netlify|aws|digitalocean|cloudflare|azure/i.test(d)) return 'Geliştirici / Araçlar';
  if (/amazon|ebay|trendyol|hepsiburada|aliexpress|shopify|etsy|n11/i.test(d)) return 'Alışveriş';
  if (/bank|garanti|isbank|akbank|ziraat|yapikredi|paypal|stripe|wise|revolut|binance|coinbase/i.test(d)) return 'Finans';
  if (/slack|notion|jira|asana|trello|zoom|figma|miro|linear|office|microsoft/i.test(d)) return 'İş / Kurumsal';
  return 'Diğer';
}

function highlightSavedCard(entryId) {
  curView = 'all';
  if (window.FuinAtelierInspector?.setActiveTag) window.FuinAtelierInspector.setActiveTag(null);
  const searchInp = document.getElementById('searchInp');
  if (searchInp) searchInp.value = '';
  document.querySelectorAll('.nav-item').forEach(el => el.classList.remove('active'));
  document.getElementById('nav-all')?.classList.add('active');
  const viewTitle = document.getElementById('viewTitle');
  if (viewTitle) viewTitle.textContent = t('viewTitleAll');
  if (window.FuinAtelierInspector?.selectEntry) window.FuinAtelierInspector.selectEntry(entryId);

  renderList().then(() => {
    setTimeout(() => {
      const cardEl = Array.from(document.querySelectorAll('.pw-card')).find(c => c.dataset.id === entryId);
      if (cardEl) {
        cardEl.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        cardEl.style.borderColor = 'var(--ac)';
        setTimeout(() => {
          cardEl.style.borderColor = '';
        }, 2500);
      }
    }, 80);
  });
}

api.onExtSaveCredentialRequest?.(async (req) => {
  if (!master) {
    api.extRespond(req.requestId, { error: 'locked' });
    return;
  }
  if (
    !req.domain || typeof req.domain !== 'string' || req.domain.length > 253 ||
    !req.password || typeof req.password !== 'string' || req.password.length > 1024
  ) {
    api.extRespond(req.requestId, { error: 'invalid-credential' });
    return;
  }

  // Eski hatalı boş kayıtları temizle
  entries = entries.filter(x => !((x.site === 'Yeni Hesap' || x.site === 'Bilinmeyen Site') && !x.username && !x.password));

  const now = Date.now();
  const cleanUser = (req.username || '').trim().slice(0, 512);
  const reqUserNorm = cleanUser.toLowerCase();

  let existing = null;
  if (req.updateEntryId) {
    const byId = entries.find(x => x.id === req.updateEntryId && !x.isDeleted);
    if (byId) {
      // Güvenlik: updateEntryId verilse bile alan adı eşleşmesi (domainMatches) zorunludur
      if (!domainMatches(byId, req.domain)) {
        api.extRespond(req.requestId, { error: 'domain-mismatch' });
        return;
      }
      existing = byId;
    }
  }

  if (!existing) {
    existing = entries.find(x =>
      !x.isDeleted &&
      domainMatches(x, req.domain) &&
      (x.username || '').trim().toLowerCase() === reqUserNorm
    );
  }

  if (existing) {
    if (existing.reprompt) {
      api.extRespond(req.requestId, { error: 'reprompt-protected' });
      return;
    }
    const oldPw = await memDecrypt(existing.password);
    if (cleanUser && !existing.username) existing.username = cleanUser;
    if (!existing.url && req.domain) {
      existing.url = req.domain.startsWith('http') ? req.domain : 'https://' + req.domain;
    }
    if (oldPw !== req.password) {
      let history = Array.isArray(existing.history) ? [...existing.history] : [];
      if (existing.password) {
        history.unshift({ password: existing.password, date: now });
        if (history.length > 5) history = history.slice(0, 5);
      }
      existing.history = history;
      existing.password = await memEncrypt(req.password);
      existing.updated = now;
      existing.updatedAt = now;
      await persist();
      highlightSavedCard(existing.id);
      toast(`${t('toastUpdated')}: ${existing.site}`);
      api.extRespond(req.requestId, { ok: true, action: 'updated', id: existing.id });
      return;
    }
    await persist();
    highlightSavedCard(existing.id);
    api.extRespond(req.requestId, { ok: true, action: 'unchanged', id: existing.id });
    return;
  }

  const site = formatCleanSiteName(req.domain);
  const category = deduceCategory(req.domain);
  const newEntry = {
    id: crypto.randomUUID(),
    site,
    category,
    username: cleanUser,
    password: await memEncrypt(req.password),
    note: '',
    url: req.domain ? (req.domain.startsWith('http') ? req.domain : 'https://' + req.domain) : '',
    totp: await memEncrypt(''),
    fav: false,
    reprompt: false,
    updated: now,
    updatedAt: now,
    created: now,
    createdAt: now,
    deletedAt: null,
    isDeleted: false,
    history: []
  };
  entries.unshift(newEntry);
  await persist();
  highlightSavedCard(newEntry.id);
  toast(`${t('toastSaved')}: ${site}${newEntry.username ? ' (' + newEntry.username + ')' : ''}`);

  api.extRespond(req.requestId, { ok: true, action: 'created', id: newEntry.id });
});

async function approveExtReveal() {
  if (!pendingExtReveal) return;
  const { requestId, entry, mode, field } = pendingExtReveal;
  document.getElementById('extRevealOverlay').classList.remove('open');
  if (entry.reprompt) {
    if (!(await requireReprompt(entry))) {
      if (pendingExtReveal && pendingExtReveal.requestId === requestId) {
        pendingExtReveal = null;
      }
      api.extRespond(requestId, { error: 'denied' });
      return;
    }
  }
  if (!pendingExtReveal || pendingExtReveal.requestId !== requestId || !master) return;
  pendingExtReveal = null;
  try {
    if (mode === 'copy-secure') {
      await performExtCopySecure(entry, field, requestId);
      return;
    }
    api.extRespond(requestId, { username: entry.username, password: await memDecrypt(entry.password) });
    toast(t('toastExtCredSent'));
    await autoCopyTotpSecureIfPresent(entry);
  } catch (err) {
    api.extRespond(requestId, { error: 'internal-error' });
  }
}
function denyExtReveal() {
  if (!pendingExtReveal) return;
  const { requestId } = pendingExtReveal;
  pendingExtReveal = null;
  document.getElementById('extRevealOverlay').classList.remove('open');
  api.extRespond(requestId, { error: 'denied' });
}

if (api.onExtPasskeyCreateRequest) {
  api.onExtPasskeyCreateRequest(async (req) => {
    if (!req || !req.requestId) return;
    if (!master || !sessionKey || !api.passkeyCreateCrypto) {
      api.extRespond(req.requestId, { fallback: true, error: 'locked' });
      return;
    }
    try {
      const targetRp = String(req.rpId || req.hostname || '').toLowerCase().replace(/\.+$/, '');
      if (Array.isArray(req.excludeCredentials) && req.excludeCredentials.length > 0) {
        const existsAlready = entries.some(e =>
          e && !e.isDeleted && e.type === 'passkey' &&
          e.passkeyRpId === targetRp &&
          req.excludeCredentials.includes(e.passkeyCredentialId)
        );
        if (existsAlready) {
          api.extRespond(req.requestId, { fallback: true, error: 'already-exists' });
          return;
        }
      }

      const res = await api.passkeyCreateCrypto(req);
      if (!res || !res.ok || res.fallback || !res.credentialRecord || !res.webauthnResponse) {
        api.extRespond(req.requestId, { fallback: true, error: res?.error || 'declined' });
        return;
      }

      const rec = res.credentialRecord;
      const now = Date.now();
      const plainEntry = {
        id: crypto.randomUUID(),
        type: 'passkey',
        site: rec.rpName || rec.rpId,
        title: rec.rpName || rec.rpId,
        username: rec.userName || rec.userDisplayName || rec.rpId,
        password: '',
        totp: '',
        url: req.origin || `https://${rec.rpId}`,
        note: '',
        notes: '',
        category: 'Diğer',
        fav: false,
        reprompt: false,
        isDeleted: false,
        deletedAt: null,
        created: now,
        createdAt: now,
        updated: now,
        updatedAt: now,
        history: [],
        passkeyRpId: rec.rpId,
        passkeyRpName: rec.rpName,
        passkeyCredentialId: rec.credentialId,
        passkeyUserHandle: rec.userHandle,
        passkeyUserName: rec.userName || rec.userDisplayName || '',
        passkeyAlg: rec.alg,
        passkeySignCount: 0,
        passkeyPublicKeySpki: rec.publicKeySpkiB64u,
        passkeyPrivateKey: rec.privateKeyPem,
      };
      const hydrated = await hydrateEntryMemory(plainEntry, plainEntry.id);
      entries.unshift(hydrated);
      await persist();
      renderList();
      toast(`${t('toastPasskeyCreated')}: ${rec.rpId}`);
      api.extRespond(req.requestId, { ok: true, credential: res.webauthnResponse });
    } catch {
      api.extRespond(req.requestId, { fallback: true });
    }
  });
}

if (api.onExtPasskeyGetRequest) {
  api.onExtPasskeyGetRequest(async (req) => {
    if (!req || !req.requestId) return;
    if (!master || !sessionKey || !api.passkeySignCrypto) {
      api.extRespond(req.requestId, { fallback: true, error: 'locked' });
      return;
    }
    try {
      const targetRp = String(req.rpId || req.hostname || '').toLowerCase().replace(/\.+$/, '');
      const allowList = Array.isArray(req.allowCredentials) ? req.allowCredentials : [];
      const candidates = entries.filter(e => {
        if (!e || e.isDeleted || e.type !== 'passkey') return false;
        if (String(e.passkeyRpId || '').toLowerCase() !== targetRp) return false;
        if (allowList.length > 0 && !allowList.includes(e.passkeyCredentialId)) return false;
        return true;
      });
      if (candidates.length === 0) {
        api.extRespond(req.requestId, { fallback: true, error: 'no-matching-passkey' });
        return;
      }
      candidates.sort((a, b) => (b.updatedAt || b.updated || 0) - (a.updatedAt || a.updated || 0));
      // Request OS approval & multi-account selection BEFORE decrypting any private key in renderer RAM
      let match = candidates[0];
      let approvalToken = null;
      if (api.passkeyApproveGet) {
        const candidateMeta = candidates.map(c => ({
          id: c.id,
          credentialId: c.passkeyCredentialId,
          userName: c.passkeyUserName || c.username || '',
          rpName: c.passkeyRpName || c.site || c.title || '',
        }));
        const approval = await api.passkeyApproveGet({
          rpId: targetRp,
          origin: req.origin,
          candidates: candidateMeta,
        });
        if (!approval || !approval.ok || approval.fallback || !approval.selectedId || !approval.approvalToken) {
          api.extRespond(req.requestId, { fallback: true, error: approval?.error || 'declined' });
          return;
        }
        match = candidates.find(c => c.id === approval.selectedId) || null;
        if (!match) {
          api.extRespond(req.requestId, { fallback: true, error: 'no-matching-passkey' });
          return;
        }
        approvalToken = approval.approvalToken;
      }
      const plainPrivateKey = await memDecrypt(match.passkeyPrivateKey);
      const res = await api.passkeySignCrypto(
        {
          passkeyRpId: match.passkeyRpId,
          passkeyCredentialId: match.passkeyCredentialId,
          passkeyUserHandle: match.passkeyUserHandle,
          passkeyUserName: match.passkeyUserName,
          passkeyAlg: match.passkeyAlg,
          passkeySignCount: match.passkeySignCount || 0,
          passkeyPrivateKey: plainPrivateKey,
        },
        req,
        approvalToken
      );
      if (!res || !res.ok || res.fallback || !res.webauthnResponse) {
        api.extRespond(req.requestId, { fallback: true, error: res?.error || 'declined' });
        return;
      }
      match.passkeySignCount = res.nextSignCount;
      match.updated = Date.now();
      match.updatedAt = match.updated;
      await persist();
      renderList();
      api.extRespond(req.requestId, { ok: true, credential: res.webauthnResponse });
    } catch {
      api.extRespond(req.requestId, { fallback: true });
    }
  });
}

document.getElementById('masterInp').addEventListener('keydown', e => e.key==='Enter' && unlock());

async function syncSshKeysToAgent() {
  if (!master || !api.sshAgentSyncKeys) return;
  try {
    const sshEntries = entries.filter(e => e && !e.isDeleted && e.type === 'ssh_key');
    const plainKeys = await Promise.all(sshEntries.map(async (e) => ({
      id: e.id,
      title: e.site || e.title || 'SSH Key',
      sshPrivateKey: await memDecrypt(e.sshPrivateKey),
    })));
    await api.sshAgentSyncKeys(plainKeys);
  } catch {}
}

async function persist() {
  if (!master) return;
  const exportEntries = await Promise.all(entries.map(serializeEntryPlain));
  const payload = { type: 'fuin/vault', categories: [], entries: exportEntries };
  const enc = await api.encrypt(payload, master);
  await api.saveData(enc);
  renderCategoryNav();
  syncSshKeysToAgent().catch(() => {});
  refreshSshAgentSettingsUI().catch(() => {});
}

// ── KATEGORİLER (Faz 3) ─────────────────────────────────────────────
// Kategori DEĞERLERİ (veride saklanan) her zaman Türkçe sabit kalır —
// mevcut kayıtlarla uyumluluk bozulmasın diye. Sadece EKRANDA gösterilen
// metin dile göre çevrilir.
const CATEGORY_KEY_MAP = {
  'Sosyal Medya': 'cat_social', 'E-posta': 'cat_email', 'Finans': 'cat_finance',
  'Alışveriş': 'cat_shopping', 'İş / Kurumsal': 'cat_work', 'Oyun': 'cat_gaming',
  'Geliştirici / Araçlar': 'cat_dev', 'Eğitim': 'cat_education', 'Diğer': 'cat_other',
};
function normCatToken(raw) {
  return String(raw || '').trim().toLowerCase().replace(/\u0307/g, '');
}
function foldCatToken(raw) {
  return normCatToken(raw).normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/\u0131/g, 'i');
}
const CATEGORY_CANONICAL_ALIASES = (() => {
  const exact = Object.create(null);
  const folded = Object.create(null);
  const addExact = (k, canonical) => { exact[normCatToken(k)] = canonical; };
  const addFolded = (k, canonical) => { folded[foldCatToken(k)] = canonical; };

  Object.keys(CATEGORY_KEY_MAP).forEach(c => { addExact(c, c); addFolded(c, c); });

  // Mobile TR / EN ve esnek alias eşleşmeleri
  ['sosyal', 'social media', 'social'].forEach(a => addFolded(a, 'Sosyal Medya'));
  ['eposta', 'email', 'e-mail'].forEach(a => addFolded(a, 'E-posta'));
  ['finance'].forEach(a => addFolded(a, 'Finans'));
  ['e-ticaret', 'eticaret', 'shopping'].forEach(a => addFolded(a, 'Alışveriş'));
  addExact('i\u015f', 'İş / Kurumsal');
  ['is / kurumsal', 'work / corporate', 'work'].forEach(a => addFolded(a, 'İş / Kurumsal'));
  ['gaming', 'games'].forEach(a => addFolded(a, 'Oyun'));
  ['gelistirici', 'developer / tools', 'developer'].forEach(a => addFolded(a, 'Geliştirici / Araçlar'));
  ['education'].forEach(a => addFolded(a, 'Eğitim'));
  ['other'].forEach(a => addFolded(a, 'Diğer'));

  return { exact, folded };
})();
function canonicalCategory(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return 'Diğer';
  const c = CATEGORY_CANONICAL_ALIASES.exact[normCatToken(trimmed)] || CATEGORY_CANONICAL_ALIASES.folded[foldCatToken(trimmed)];
  return c || trimmed;
}
function catLabel(raw) {
  const trimmed = String(raw || '').trim();
  const c = CATEGORY_CANONICAL_ALIASES.exact[normCatToken(trimmed)] || CATEGORY_CANONICAL_ALIASES.folded[foldCatToken(trimmed)] || raw;
  const key = CATEGORY_KEY_MAP[c];
  return key ? t(key) : raw; // özel/bilinmeyen kategori adı ise olduğu gibi bırak
}

let isCategoriesExpanded = false;

function toggleCategories(forceState) {
  isCategoriesExpanded = typeof forceState === 'boolean' ? forceState : !isCategoriesExpanded;
  const wrap = document.getElementById('categoryNav');
  const icon = document.getElementById('catToggleIcon');
  if (wrap) wrap.style.display = isCategoriesExpanded ? 'block' : 'none';
  if (icon) icon.style.transform = isCategoriesExpanded ? 'rotate(90deg)' : 'rotate(0deg)';
}

function renderCategoryNav() {
  const section = document.getElementById('categoryNavSection');
  const wrap    = document.getElementById('categoryNav');
  const badge   = document.getElementById('catTotalBadge');
  const divider = document.getElementById('catDividerTop');
  if (!section || !wrap) return;

  const counts  = Object.create(null);
  entries.forEach(e => {
    if (e.isDeleted) return;
    const c = canonicalCategory(e.category || (e.type === 'card' ? 'Finans' : 'Diğer'));
    counts[c] = (counts[c] || 0) + 1;
  });
  
  const allCats = new Set([...Object.keys(counts)]);
  const cats = Array.from(allCats).sort((a,b)=>catLabel(a).localeCompare(catLabel(b)));

  if (cats.length === 0) {
    section.style.display = 'none';
    if (divider) divider.style.display = 'none';
    return;
  }

  section.style.display = 'flex';
  if (divider) divider.style.display = 'block';
  if (badge) badge.textContent = `${cats.length}`;
  wrap.style.display = isCategoriesExpanded ? 'block' : 'none';

  wrap.innerHTML = cats.map(c => `
    <button class="nav-item nav-sub-item" data-action="set-view" data-val="cat:${esc(c)}">
      <span>${esc(catLabel(c))}</span>
      <span class="nav-count">${counts[c] || 0}</span>
    </button>`).join('');
}

// ── VIEWS ─────────────────────────────────────────────────────────
function setView(v, btn, keepTag = false) {
  curView = v;
  if (!keepTag && window.FuinAtelierInspector?.setActiveTag) {
    window.FuinAtelierInspector.setActiveTag(null);
  }
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  const targetBtn = btn || (v === 'settings' || v === 'security' ? document.getElementById('nav-settings') : (v === 'io' ? document.getElementById('nav-io') : (v === 'health' ? document.getElementById('nav-health') : null)));
  if (targetBtn) targetBtn.classList.add('active');
  ['passwords','health','security','io','settings'].forEach(id => {
    const el = document.getElementById('view-'+id);
    if (el) el.style.display = 'none';
  });
  if (v==='all'||v==='fav'||v==='trash'||v.startsWith('type:')) {
    document.getElementById('view-passwords').style.display='flex';
    document.getElementById('btnAddNew').style.display = (v === 'trash') ? 'none' : 'block';
    
    if (v==='fav') document.getElementById('viewTitle').textContent = t('viewTitleFav');
    else if (v==='trash') document.getElementById('viewTitle').textContent = t('viewTitleTrash');
    else if (v==='type:login') document.getElementById('viewTitle').textContent = t('viewTitleLogins');
    else if (v==='type:card') document.getElementById('viewTitle').textContent = t('viewTitleCards');
    else if (v==='type:note') document.getElementById('viewTitle').textContent = t('viewTitleNotes');
    else if (v==='type:ssh_key') document.getElementById('viewTitle').textContent = t('viewTitleSshKeys');
    else if (v==='type:passkey') document.getElementById('viewTitle').textContent = t('viewTitlePasskeys');
    else document.getElementById('viewTitle').textContent = t('viewTitleAll');
    renderList();
  } else if (v.startsWith('cat:')) {
    toggleCategories(true);
    document.getElementById('view-passwords').style.display='flex';
    document.getElementById('btnAddNew').style.display='block';
    document.getElementById('viewTitle').textContent = toLocaleUpper(catLabel(v.slice(4)));
    renderList();
  } else if (v==='health') {
    window.FuinAtelierInspector?.stopLiveTotp?.();
    document.getElementById('view-health').style.display='block'; renderHealth();
  } else if (v==='security') {
    window.FuinAtelierInspector?.stopLiveTotp?.();
    document.getElementById('view-security').style.display='block'; renderSecurity();
  } else if (v==='io') {
    window.FuinAtelierInspector?.stopLiveTotp?.();
    document.getElementById('view-io').style.display='block';
  } else if (v==='settings') {
    window.FuinAtelierInspector?.stopLiveTotp?.();
    document.getElementById('view-settings').style.display='block';
    loadSyncSettings();
    updateExtStatusUI();
    refreshBackupSummaryBadge();
    refreshSettingsCryptoSummary();
    getLocalAppVersion().then(ver => {
      const sub = document.getElementById('sysUpdateCheckSub');
      if (sub) sub.textContent = `${t('sysUpdateCheckSub')} ${t('sysUpdateCurrent', { v: normalizeVersion(ver) })}`;
    });
  }
}

async function refreshSettingsCryptoSummary() {
  if (!api?.cryptoInfo) return;
  try {
    const info = await api.cryptoInfo();
    const kdfLabel = info?.argon2 ? 'Argon2id' : 'PBKDF2';
    const kdfEl = document.getElementById('quietSpecKdf');
    if (kdfEl) kdfEl.textContent = kdfLabel;
    const summaryEl = document.getElementById('securityCryptoSummary');
    if (summaryEl) {
      summaryEl.textContent = t('settingCryptoSummary').replace('Argon2id', kdfLabel);
    }
  } catch {}
}

// ── ZXCVBN ───────────────────────────────────────────────────────
function getScoreLabels() { return [t('strengthVeryWeak'),t('strengthWeak'),t('strengthMedium'),t('strengthStrong'),t('strengthVeryStrong')]; }
const scoreColors = ['var(--red)','var(--red)','var(--amber)','var(--green)','var(--green)'];

async function onPwInput() {
  const pw = document.getElementById('f-pw').value;
  const wrap = document.getElementById('zxcvbnWrap');
  if (!pw) { wrap.style.display='none'; return; }
  wrap.style.display='block';
  const result = await api.zxcvbn(pw);
  if (!result) {
    const s = simpleStrength(pw);
    for(let i=0;i<4;i++) document.getElementById('zs'+i).style.background = i<=s ? scoreColors[s] : 'var(--b)';
    document.getElementById('zxcvbnLabel').textContent = getScoreLabels()[s]||'—';
    document.getElementById('zxcvbnCrack').textContent = '';
    document.getElementById('zxcvbnWarn').textContent = '';
    return;
  }
  const { score, crackTime, warning } = result;
  for(let i=0;i<4;i++) document.getElementById('zs'+i).style.background = i<score ? scoreColors[score] : 'var(--b)';
  document.getElementById('zxcvbnLabel').textContent = getScoreLabels()[score];
  document.getElementById('zxcvbnLabel').style.color = scoreColors[score];
  document.getElementById('zxcvbnCrack').textContent = crackTime ? `${t('strengthCrackTime')} ${crackTime}` : '';
  document.getElementById('zxcvbnWarn').textContent  = warning || '';
}

function simpleStrength(pw) {
  if (typeof PasswordGenerator !== 'undefined' && PasswordGenerator.calculatePasswordStrength) {
    return PasswordGenerator.calculatePasswordStrength(pw).score;
  }
  let s=0;
  if(pw.length>=8)s++;if(pw.length>=12)s++;
  if(/[A-Z]/.test(pw))s++;if(/[0-9]/.test(pw))s++;if(/[^A-Za-z0-9]/.test(pw))s++;
  return Math.min(s<=2?1:s<=3?2:s<=4?3:4,4);
}

async function getScore(pw) {
  const r = await api.zxcvbn(pw);
  return r ? r.score : simpleStrength(pw);
}

// ── RENDER LIST ───────────────────────────────────────────────────
async function renderList() {
  const q = document.getElementById('searchInp').value.toLowerCase();
  const inspector = window.FuinAtelierInspector;
  const activeTag = inspector?.getActiveTag?.();
  let list = entries;
  if (curView === 'trash') {
    list = list.filter(e => e.isDeleted);
  } else {
    list = list.filter(e => !e.isDeleted);
    if (curView==='fav') list = list.filter(e=>e.fav);
    else if (curView.startsWith('cat:')) { const cat=canonicalCategory(curView.slice(4)); list = list.filter(e=>canonicalCategory(e.category||(e.type==='card'?'Finans':'Diğer'))===cat); }
    else if (curView.startsWith('type:')) { const type=curView.slice(5); list = list.filter(e=>(e.type||'login')===type); }
    if (activeTag) {
      list = list.filter(e => Array.isArray(e.tags) && e.tags.some(tg => String(tg).trim() === activeTag));
    }
  }
  if (q) {
    const tagQ = q.startsWith('#') ? q.slice(1) : q;
    list = list.filter(e => {
      const site = (e.site || '').toLowerCase();
      const user = (e.username || '').toLowerCase();
      const holder = (e.cardholderName || '').toLowerCase();
      const note = (e.note || '').toLowerCase();
      const sshFp = (e.sshFingerprint || '').toLowerCase();
      const sshType = (e.sshKeyType || '').toLowerCase();
      const pkRp = (e.passkeyRpId || '').toLowerCase();
      const pkUser = (e.passkeyUserName || '').toLowerCase();
      const tagsMatch = Array.isArray(e.tags) && tagQ && e.tags.some(tg => String(tg).toLowerCase().includes(tagQ));
      const cfMatch = Array.isArray(e.customFields) && e.customFields.some(cf =>
        cf && (
          String(cf.label || '').toLowerCase().includes(q) ||
          (!cf.hidden && typeof cf.value === 'string' && cf.value.toLowerCase().includes(q))
        )
      );
      return site.includes(q) || user.includes(q) || holder.includes(q) || note.includes(q) || sshFp.includes(q) || sshType.includes(q) || pkRp.includes(q) || pkUser.includes(q) || tagsMatch || cfMatch;
    });
  }

  const health = await computeVaultHealth();
  const scoreMap = health.scoreMap;

  const sortMode = inspector?.getSortMode?.() || 'recent';
  const lang = document.documentElement.lang === 'en' ? 'en' : 'tr';
  if (sortMode === 'name') {
    list = [...list].sort((a, b) => String(a.site || '').localeCompare(String(b.site || ''), lang));
  } else if (sortMode === 'security') {
    const secRank = (item) => {
      if ((!item.type || item.type === 'login') && (scoreMap.get(item.id) ?? 4) <= 1) return 0;
      if (item.url && typeof item.url === 'string' && /^http:\/\//i.test(item.url.trim())) return 1;
      return 2;
    };
    list = [...list].sort((a, b) => {
      const diff = secRank(a) - secRank(b);
      if (diff !== 0) return diff;
      return (b.updatedAt || b.updated || b.createdAt || 0) - (a.updatedAt || a.updated || a.createdAt || 0);
    });
  } else {
    list = [...list].sort((a, b) => (b.updatedAt || b.updated || b.createdAt || 0) - (a.updatedAt || a.updated || a.createdAt || 0));
  }

  const wrap = document.getElementById('pwList');
  if (!list.length) {
    wrap.innerHTML=`<div class="empty">
      <div class="empty-icon">◉</div>
      <div class="empty-txt">${entries.length?t('emptyNoResults'):t('emptyNoEntries')}</div>
      <div class="empty-sub">${entries.length?'':t('emptyStartHint')}</div>
    </div>`;
    inspector?.updateSidebarState?.(scoreMap, _latestHealthMetrics);
    inspector?.renderSubbar?.([]);
    inspector?.renderDetail?.([]);
    return;
  }

  const currentSelectedId = inspector?.getSelectedId?.();
  const activeSelectedId = list.some(x => x.id === currentSelectedId) ? currentSelectedId : list[0].id;
  const scores = list.map(e => scoreMap.get(e.id) ?? 4);
  const dotClass = s => s>=3?'strong':s>=2?'medium':'weak';

  if (inspector && document.body.classList.contains('layout-atelier')) {
    wrap.innerHTML = list.map((e, i) => {
      const type = e.type || 'login';
      const isCard = type === 'card';
      const isNote = type === 'note';
      const isSsh = type === 'ssh_key';
      const isPasskey = type === 'passkey';
      const isSelected = e.id === activeSelectedId;

      let iconHtml = '';
      if (isCard) {
        iconHtml = `<div class="pw-icon"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="1" y="4" width="22" height="16" rx="2" ry="2"/><line x1="1" y1="10" x2="23" y2="10"/></svg></div>`;
      } else if (isNote) {
        iconHtml = `<div class="pw-icon"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg></div>`;
      } else if (isSsh) {
        iconHtml = `<div class="pw-icon"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg></div>`;
      } else if (isPasskey) {
        iconHtml = `<div class="pw-icon"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="10" cy="8" r="4"/><path d="M4 20c0-3.3 2.7-6 6-6"/><path d="M16 14l4 4"/><path d="M20 14l-4 4"/></svg></div>`;
      } else {
        iconHtml = `<div class="pw-icon">${esc(toLocaleUpper(String(e.site || '?').slice(0, 2)))}</div>`;
      }

      let subtitle = '';
      if (isCard) {
        const rawNum = (e.cardNumber && typeof e.cardNumber === 'string') ? e.cardNumber.replace(/\D/g, '') : '';
        const l4 = e.cardLastFour || rawNum.slice(-4) || '••••';
        const brandInfo = detectCardBrand(rawNum);
        const brandName = (brandInfo && brandInfo.name) ? brandInfo.name : (e.cardBrand ? String(e.cardBrand).toUpperCase() : '');
        subtitle = `${brandName ? esc(brandName) + ' ' : ''}•••• ${esc(l4)}`;
      } else if (isNote) {
        subtitle = esc(t('typeNote'));
      } else if (isSsh) {
        const fp = e.sshFingerprint ? esc(String(e.sshFingerprint).slice(0, 18) + '…') : '';
        subtitle = `${esc(e.sshKeyType || t('typeSshKey'))}${fp ? ' · ' + fp : ''}`;
      } else if (isPasskey) {
        const PASSKEY_ALG_LABELS = { '-48': 'ML-DSA-44', '-49': 'ML-DSA-65', '-50': 'ML-DSA-87', '-8': 'EdDSA', '-7': 'ES256' };
        const algName = PASSKEY_ALG_LABELS[String(Number(e.passkeyAlg || -7))] || 'ES256';
        subtitle = `${esc(e.passkeyUserName || e.passkeyRpId || t('typePasskey'))} · ${esc(algName)}`;
      } else {
        subtitle = esc(e.username || '—');
      }

      const pills = [];
      if (e.isDeleted) {
        pills.push(`<span class="atelier-pill pill-red">${esc(t('pillDeleted'))}</span>`);
      } else {
        if (type === 'login' && scores[i] <= 1) pills.push(`<span class="atelier-pill pill-amber">${esc(t('pillWeak'))}</span>`);
        if (e.url && typeof e.url === 'string' && /^http:\/\//i.test(e.url.trim())) {
          pills.push(`<span class="atelier-pill pill-amber insecure-http-badge" title="${esc(t('warnInsecureHttp'))}">HTTP</span>`);
        }
        if (isPasskey) pills.push('<span class="atelier-pill pill-sage">PASSKEY</span>');
        else if (isSsh) pills.push('<span class="atelier-pill pill-mu">SSH</span>');
        else if (isNote) pills.push(`<span class="atelier-pill pill-mu">${esc(t('pillNote'))}</span>`);
        else if (e.totp) pills.push('<span class="atelier-pill pill-sage">2FA</span>');
      }

      return `
        <div class="pw-card${isSelected ? ' active' : ''}" data-id="${esc(e.id)}" tabindex="0" role="button">
          ${iconHtml}
          <div class="pw-info">
            <div class="pw-site">
              <span class="pw-site-left">
                ${e.fav ? `<span class="fav-star" title="${esc(t('navFav'))}" aria-hidden="true"><svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" stroke="currentColor" stroke-width="1.5"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg></span>` : ''}
                <span class="pw-site-name">${esc(e.site)}</span>
                ${e.reprompt ? `<span class="reprompt-badge" title="${esc(t('badgeReprompt'))}" aria-hidden="true"><svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg></span>` : ''}
              </span>
              <span class="pill-row">${pills.join('')}</span>
            </div>
            <span class="pw-user">${subtitle}</span>
          </div>
        </div>
      `;
    }).join('');

    inspector.updateSidebarState(scoreMap, _latestHealthMetrics);
    inspector.renderSubbar(list);
    inspector.renderDetail(list);
    return;
  }

    wrap.innerHTML = list.map((e,i) => {
        const type = e.type || 'login';
        const isCard = type === 'card';
        const isNote = type === 'note';
        const isSsh = type === 'ssh_key';
        const isPasskey = type === 'passkey';

        let iconHtml = '';
        if (isCard) {
          iconHtml = `<div class="pw-icon" style="background:rgba(200,128,64,0.15); color:var(--amber); display:flex; align-items:center; justify-content:center;">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="1" y="4" width="22" height="16" rx="2" ry="2"/><line x1="1" y1="10" x2="23" y2="10"/></svg>
          </div>`;
        } else if (isNote) {
          iconHtml = `<div class="pw-icon" style="background:rgba(90,154,110,0.15); color:var(--ac); display:flex; align-items:center; justify-content:center;">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>
          </div>`;
        } else if (isSsh) {
          iconHtml = `<div class="pw-icon" style="background:rgba(90,154,110,0.15); color:var(--ac2); display:flex; align-items:center; justify-content:center;">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>
          </div>`;
        } else if (isPasskey) {
          iconHtml = `<div class="pw-icon" style="background:rgba(90,154,110,0.15); color:var(--ac); display:flex; align-items:center; justify-content:center;">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="10" cy="8" r="4"/><path d="M4 20c0-3.3 2.7-6 6-6"/><path d="M16 14l4 4"/><path d="M20 14l-4 4"/></svg>
          </div>`;
        } else {
          iconHtml = `<div class="pw-icon">${esc(toLocaleUpper(String(e.site || '').slice(0, 2)))}</div>`;
        }

        let userLabel = '';
        let dotsPreview = '';
        if (isCard) {
          userLabel = esc(e.cardholderName || e.username || t('typeCard'));
          const rawNum = (e.cardNumber && typeof e.cardNumber === 'string') ? e.cardNumber.replace(/\D/g, '') : '';
          const l4 = e.cardLastFour || rawNum.slice(-4) || '••••';
          const brandInfo = detectCardBrand(rawNum);
          const brandName = (brandInfo && brandInfo.name) ? brandInfo.name : (e.cardBrand ? String(e.cardBrand).toUpperCase() : '');
          dotsPreview = `${brandName ? esc(brandName) + ' ' : ''}•••• ${esc(l4)}`;
        } else if (isNote) {
          userLabel = esc(t('typeNote'));
          dotsPreview = '••••••';
        } else if (isSsh) {
          userLabel = esc(e.sshKeyType || t('typeSshKey'));
          dotsPreview = e.sshFingerprint ? esc(String(e.sshFingerprint).slice(0, 22) + '…') : 'SHA256:••••';
        } else if (isPasskey) {
          userLabel = esc(e.passkeyUserName || e.passkeyRpId || t('typePasskey'));
          const PASSKEY_ALG_LABELS = {
            '-48': 'ML-DSA-44',
            '-49': 'ML-DSA-65',
            '-50': 'ML-DSA-87',
            '-8': 'EdDSA',
            '-7': 'ES256',
          };
          const algName = PASSKEY_ALG_LABELS[String(Number(e.passkeyAlg || -7))] || 'ES256';
          dotsPreview = `${esc(algName)} · ${esc(t('passkeySignCountLabel'))}: ${Number(e.passkeySignCount || 0)}`;
        } else {
          userLabel = esc(e.username) || '—';
          dotsPreview = '••••••';
        }

        let actionButtons = '';
        if (curView === 'trash') {
          actionButtons = `
            <button class="act-btn" data-action="restore-pw" data-val="${esc(e.id)}" title="${esc(t('btnRestore'))}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="1 4 1 10 7 10"/><path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10"/></svg></button>
            <button class="act-btn del" data-action="perm-del-pw" data-val="${esc(e.id)}" title="${esc(t('btnPermDel'))}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
          `;
        } else if (isCard) {
          actionButtons = `
            <button class="act-btn" data-action="copy-card-num" data-val="${esc(e.id)}" title="${esc(t('btnCopyCardNum'))}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg></button>
            <button class="act-btn" data-action="copy-cvv" data-val="${esc(e.id)}" title="${esc(t('btnCopyCvv'))}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg></button>
            <button class="act-btn" data-action="reveal-pw" data-val="${esc(e.id)}" title="${esc(t('showPwTitle'))}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></button>
            <button class="act-btn" data-action="edit-pw" data-val="${esc(e.id)}" title="${esc(t('btnEdit'))}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg></button>
            <button class="act-btn del" data-action="del-pw" data-val="${esc(e.id)}" title="${esc(t('btnDel'))}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg></button>
          `;
        } else if (isNote) {
          actionButtons = `
            <button class="act-btn" data-action="copy-note" data-val="${esc(e.id)}" title="${esc(t('btnCopyNote'))}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg></button>
            <button class="act-btn" data-action="reveal-pw" data-val="${esc(e.id)}" title="${esc(t('showPwTitle'))}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></button>
            <button class="act-btn" data-action="edit-pw" data-val="${esc(e.id)}" title="${esc(t('btnEdit'))}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg></button>
            <button class="act-btn del" data-action="del-pw" data-val="${esc(e.id)}" title="${esc(t('btnDel'))}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg></button>
          `;
        } else if (isSsh) {
          actionButtons = `
            <button class="act-btn" data-action="copy-ssh-pub" data-val="${esc(e.id)}" title="${esc(t('btnCopySshPub'))}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg></button>
            <button class="act-btn" data-action="reveal-pw" data-val="${esc(e.id)}" title="${esc(t('showPwTitle'))}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></button>
            <button class="act-btn" data-action="edit-pw" data-val="${esc(e.id)}" title="${esc(t('btnEdit'))}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg></button>
            <button class="act-btn del" data-action="del-pw" data-val="${esc(e.id)}" title="${esc(t('btnDel'))}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg></button>
          `;
        } else if (isPasskey) {
          actionButtons = `
            <button class="act-btn del" data-action="del-pw" data-val="${esc(e.id)}" title="${esc(t('btnDel'))}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg></button>
          `;
        } else {
          actionButtons = `
            ${e.totp?`<button class="act-btn" data-action="show-totp" data-val="${esc(e.id)}" title="2FA"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg></button>`:''}
            <button class="act-btn" data-action="copy-pw" data-val="${esc(e.id)}" title="${esc(t('btnCopy'))}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg></button>
            <button class="act-btn" data-action="reveal-pw" data-val="${esc(e.id)}" title="${esc(t('showPwTitle'))}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></button>
            <button class="act-btn" data-action="edit-pw" data-val="${esc(e.id)}" title="${esc(t('btnEdit'))}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg></button>
            <button class="act-btn del" data-action="del-pw" data-val="${esc(e.id)}" title="${esc(t('btnDel'))}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg></button>
          `;
        }

        return `
          <div class="pw-card" data-id="${esc(e.id)}" style="animation-delay:${i*15}ms">
            ${iconHtml}
            <div class="pw-info">
              <div class="pw-site">
                ${e.fav ? `<span class="fav-star" title="${esc(t('navFav'))}"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg></span>` : ''}
                <span class="pw-site-name">${esc(e.site)}</span>
                ${e.reprompt ? `<span class="reprompt-badge" title="${esc(t('badgeReprompt'))}"><svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg></span>` : ''}
                ${e.url && typeof e.url === 'string' && /^http:\/\//i.test(e.url.trim()) ? `<span class="insecure-http-badge" title="${esc(t('warnInsecureHttp'))}">HTTP</span>` : ''}
              </div>
              <div class="pw-meta">
                <span class="pw-user">${userLabel}</span>
                <span class="pw-cat">${esc(catLabel(e.category||(isCard?'Finans':'Diğer')))}</span>
                ${Array.isArray(e.tags) ? e.tags.slice(0, 3).map(tg => `<span class="pw-tag">#${esc(tg)}</span>`).join('') : ''}
                ${Array.isArray(e.customFields) && e.customFields.length > 0 ? `<span class="pw-cf-badge">+${e.customFields.length} ${esc(t('cfBadgeLabel'))}</span>` : ''}
                <span class="pw-dots" id="dot-${esc(e.id)}" title="${esc(t('clickToRevealPw'))}">${dotsPreview}</span>
                ${!isCard && !isNote && !isSsh && !isPasskey ? `<div class="str-dot ${dotClass(scores[i])}"></div>` : ''}
              </div>
            </div>
            <div class="pw-actions">
              ${actionButtons}
            </div>
          </div>
        `;
      }).join('');
}

// ── SECURITY VIEW ─────────────────────────────────────────────────
async function renderSecurity() {
  const info = await api.cryptoInfo();
  document.getElementById('secGrid').innerHTML = `
    <div class="sec-card"><div class="sec-card-title">${t('secKdf')}</div>
      <div class="sec-card-value">${info.argon2?'Argon2id':'PBKDF2'}</div>
      <div class="sec-card-sub">${info.kdf}</div></div>
    <div class="sec-card"><div class="sec-card-title">${t('secDualKey')}</div>
      <div class="sec-card-value">VaultKey + SyncKey</div>
      <div class="sec-card-sub">${t('secDualKeySub')}</div></div>
    <div class="sec-card"><div class="sec-card-title">${t('secEncryption')}</div>
      <div class="sec-card-value">AES-256-GCM</div>
      <div class="sec-card-sub">Authenticated encryption</div></div>
    <div class="sec-card"><div class="sec-card-title">${t('secRamZero')}</div>
      <div class="sec-card-value">${t('secRamZeroVal')}</div>
      <div class="sec-card-sub">${t('secRamZeroSub')}</div></div>
    <div class="sec-card"><div class="sec-card-title">${t('secTiming')}</div>
      <div class="sec-card-value">${t('secTimingVal')}</div>
      <div class="sec-card-sub">crypto.timingSafeEqual()</div></div>
    <div class="sec-card"><div class="sec-card-title">${t('secClipboard')}</div>
      <div class="sec-card-value">${t('secClipboardVal')}</div>
      <div class="sec-card-sub">Electron clipboard API</div></div>
    <div class="sec-card"><div class="sec-card-title">${t('secEntropy')}</div>
      <div class="sec-card-value">${info.zxcvbn?'zxcvbn':t('secEntropySimpleName')}</div>
      <div class="sec-card-sub">${info.zxcvbn?t('secEntropyReal'):t('secEntropySimple')}</div></div>
    <div class="sec-card"><div class="sec-card-title">${t('secLanSync')}</div>
      <div class="sec-card-value">${t('secLanSyncVal')}</div>
      <div class="sec-card-sub">${t('secLanSyncSub')}</div></div>
    <div class="sec-card"><div class="sec-card-title">${t('secPqc')}</div>
      <div class="sec-card-value">${t('secPqcVal')}</div>
      <div class="sec-card-sub">${t('secPqcSub')}</div></div>
    <div class="sec-card"><div class="sec-card-title">${t('secReleaseSig')}</div>
      <div class="sec-card-value">${t('secReleaseSigVal')}</div>
      <div class="sec-card-sub">${t('secReleaseSigSub')}</div></div>
  `;
}

// ── CRUD ──────────────────────────────────────────────────────────
let currentModalType = 'login';
let modalCategoryManuallySet = false;

function detectCardBrand(digits) {
  if (!digits) return null;
  const d = String(digits).replace(/\D/g, '');
  if (!d) return null;
  if (/^9792/.test(d)) return { name: 'TROY', brand: 'troy', maxLen: 16, format: [4, 4, 4, 4] };
  if (/^4/.test(d)) return { name: 'VISA', brand: 'visa', maxLen: 16, format: [4, 4, 4, 4] };
  if (/^(5[1-5]|2[2-7])/.test(d)) return { name: 'MASTERCARD', brand: 'mastercard', maxLen: 16, format: [4, 4, 4, 4] };
  if (/^3[47]/.test(d)) return { name: 'AMEX', brand: 'amex', maxLen: 15, format: [4, 6, 5] };
  if (/^(6011|65|64[4-9])/.test(d)) return { name: 'DISCOVER', brand: 'discover', maxLen: 16, format: [4, 4, 4, 4] };
  if (/^35(2[89]|[3-8][0-9])/.test(d)) return { name: 'JCB', brand: 'jcb', maxLen: 16, format: [4, 4, 4, 4] };
  if (/^(50|5[6-8]|6)/.test(d)) return { name: 'MAESTRO', brand: 'maestro', maxLen: 19, format: [4, 4, 4, 4, 3] };
  return { name: '', brand: 'generic', maxLen: 19, format: [4, 4, 4, 4, 3] };
}

function formatCardNumber(val) {
  const digits = String(val || '').replace(/\D/g, '');
  const info = detectCardBrand(digits);
  const maxDigits = (info && info.maxLen) ? info.maxLen : 19;
  const cleanDigits = digits.slice(0, maxDigits);

  let formatted = '';
  if (info && info.brand === 'amex') {
    const p1 = cleanDigits.slice(0, 4);
    const p2 = cleanDigits.slice(4, 10);
    const p3 = cleanDigits.slice(10, 15);
    formatted = [p1, p2, p3].filter(Boolean).join(' ');
  } else {
    const parts = [];
    for (let i = 0; i < cleanDigits.length; i += 4) {
      parts.push(cleanDigits.slice(i, i + 4));
    }
    formatted = parts.join(' ');
  }
  return { formatted, brandInfo: info, rawDigits: cleanDigits };
}

function formatCardExpiry(val) {
  let digits = String(val || '').replace(/\D/g, '').slice(0, 4);
  if (!digits) return '';
  if (digits.length === 1 && parseInt(digits[0], 10) > 1) {
    return `0${digits}/`;
  }
  if (digits.length >= 2) {
    let month = parseInt(digits.slice(0, 2), 10);
    if (month > 12) month = 12;
    if (month === 0) month = 1;
    const mm = month.toString().padStart(2, '0');
    const yy = digits.slice(2);
    return yy ? `${mm}/${yy}` : `${mm}/`;
  }
  return digits;
}

function updateCardFormatting() {
  const cardInp = document.getElementById('f-card-number');
  const brandBadge = document.getElementById('cardBrandBadge');
  const cvvInp = document.getElementById('f-card-cvv');

  if (!cardInp) return;
  const { formatted, brandInfo } = formatCardNumber(cardInp.value);
  cardInp.value = formatted;

  if (brandBadge) {
    if (brandInfo && brandInfo.name) {
      brandBadge.textContent = brandInfo.name;
      brandBadge.setAttribute('data-brand', brandInfo.brand);
      brandBadge.style.display = 'inline-flex';
    } else {
      brandBadge.style.display = 'none';
      brandBadge.removeAttribute('data-brand');
      brandBadge.textContent = '';
    }
  }

  if (cvvInp) {
    cvvInp.maxLength = (brandInfo && brandInfo.brand === 'amex') ? 4 : 3;
    if (cvvInp.value.length > cvvInp.maxLength) {
      cvvInp.value = cvvInp.value.slice(0, cvvInp.maxLength);
    }
  }
}

function resetCardFormatting() {
  const brandBadge = document.getElementById('cardBrandBadge');
  if (brandBadge) {
    brandBadge.style.display = 'none';
    brandBadge.removeAttribute('data-brand');
    brandBadge.textContent = '';
  }
  const cvvInp = document.getElementById('f-card-cvv');
  if (cvvInp) cvvInp.maxLength = 4;
}

function setModalType(type) {
  currentModalType = type || 'login';
  const btnLogin = document.getElementById('btnTypeLogin');
  const btnCard = document.getElementById('btnTypeCard');
  const btnNote = document.getElementById('btnTypeNote');
  const btnSsh = document.getElementById('btnTypeSsh');
  if (btnLogin) btnLogin.classList.toggle('active', currentModalType === 'login');
  if (btnCard) btnCard.classList.toggle('active', currentModalType === 'card');
  if (btnNote) btnNote.classList.toggle('active', currentModalType === 'note');
  if (btnSsh) btnSsh.classList.toggle('active', currentModalType === 'ssh_key');

  const lblSite = document.getElementById('lbl-site');
  const fSite = document.getElementById('f-site');
  const secLogin = document.getElementById('section-login-fields');
  const secCard = document.getElementById('section-card-fields');
  const secNote = document.getElementById('section-note-fields');
  const secSsh = document.getElementById('section-ssh-fields');
  const sec2fa = document.getElementById('section-2fa-wrap');
  const fCat = document.getElementById('f-category');

  if (currentModalType === 'card') {
    if (lblSite) {
      lblSite.setAttribute('data-i18n', 'fieldCardTitle');
      lblSite.textContent = t('fieldCardTitle');
    }
    if (fSite) {
      fSite.setAttribute('data-i18n-placeholder', 'fieldCardTitlePh');
      fSite.placeholder = t('fieldCardTitlePh');
    }
    if (secLogin) secLogin.style.display = 'none';
    if (secCard) secCard.style.display = 'flex';
    if (secNote) secNote.style.display = 'none';
    if (secSsh) secSsh.style.display = 'none';
    if (sec2fa) sec2fa.style.display = 'none';
  } else if (currentModalType === 'note') {
    if (lblSite) {
      lblSite.setAttribute('data-i18n', 'fieldNoteTitle');
      lblSite.textContent = t('fieldNoteTitle');
    }
    if (fSite) {
      fSite.setAttribute('data-i18n-placeholder', 'fieldNoteTitlePh');
      fSite.placeholder = t('fieldNoteTitlePh');
    }
    if (secLogin) secLogin.style.display = 'none';
    if (secCard) secCard.style.display = 'none';
    if (secNote) secNote.style.display = 'flex';
    if (secSsh) secSsh.style.display = 'none';
    if (sec2fa) sec2fa.style.display = 'none';
  } else if (currentModalType === 'ssh_key') {
    if (lblSite) {
      lblSite.setAttribute('data-i18n', 'fieldSshTitle');
      lblSite.textContent = t('fieldSshTitle');
    }
    if (fSite) {
      fSite.setAttribute('data-i18n-placeholder', 'fieldSshTitlePh');
      fSite.placeholder = t('fieldSshTitlePh');
    }
    if (secLogin) secLogin.style.display = 'none';
    if (secCard) secCard.style.display = 'none';
    if (secNote) secNote.style.display = 'none';
    if (secSsh) secSsh.style.display = 'flex';
    if (sec2fa) sec2fa.style.display = 'none';
  } else {
    // login
    if (lblSite) {
      lblSite.setAttribute('data-i18n', 'fieldSite');
      lblSite.textContent = t('fieldSite');
    }
    if (fSite) {
      fSite.setAttribute('data-i18n-placeholder', 'fieldSitePh');
      fSite.placeholder = t('fieldSitePh');
    }
    if (secLogin) secLogin.style.display = 'flex';
    if (secCard) secCard.style.display = 'none';
    if (secNote) secNote.style.display = 'none';
    if (secSsh) secSsh.style.display = 'none';
    if (sec2fa) sec2fa.style.display = 'flex';
  }

  // Only auto-adjust default category unless the user chose one manually
  if (fCat && !modalCategoryManuallySet) {
    if (currentModalType === 'card') {
      if (!editId || fCat.value === 'Diğer') fCat.value = 'Finans';
    } else if (currentModalType === 'ssh_key') {
      if (!editId || fCat.value === 'Diğer') fCat.value = 'Geliştirici / Araçlar';
    } else if (fCat.value === 'Finans' || fCat.value === 'Geliştirici / Araçlar') {
      fCat.value = 'Diğer';
    }
  }
}

function renderCustomFieldRow(field = { label: '', value: '', hidden: false }) {
  const list = document.getElementById('customFieldsList');
  if (!list || list.children.length >= 20) return;

  const row = document.createElement('div');
  row.className = 'cf-row';

  const labelInp = document.createElement('input');
  labelInp.type = 'text';
  labelInp.className = 'fi cf-label';
  labelInp.placeholder = t('cfLabelPh');
  labelInp.setAttribute('data-i18n-placeholder', 'cfLabelPh');
  labelInp.maxLength = 64;
  labelInp.autocomplete = 'off';
  labelInp.value = field.label || '';

  const valInp = document.createElement('input');
  let isHidden = Boolean(field.hidden);
  valInp.type = isHidden ? 'password' : 'text';
  valInp.className = 'fi cf-value';
  valInp.placeholder = t('cfValuePh');
  valInp.setAttribute('data-i18n-placeholder', 'cfValuePh');
  valInp.autocomplete = 'off';
  valInp.spellcheck = false;
  valInp.value = field.value != null ? String(field.value) : '';

  const toggleBtn = document.createElement('button');
  toggleBtn.type = 'button';
  toggleBtn.className = `icon-btn cf-toggle${isHidden ? ' active' : ''}`;
  toggleBtn.title = t('cfToggleSecretTitle');
  toggleBtn.setAttribute('data-i18n-title', 'cfToggleSecretTitle');
  toggleBtn.innerHTML = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
  toggleBtn.addEventListener('click', () => {
    isHidden = !isHidden;
    valInp.type = isHidden ? 'password' : 'text';
    toggleBtn.classList.toggle('active', isHidden);
  });

  const copyBtn = document.createElement('button');
  copyBtn.type = 'button';
  copyBtn.className = 'icon-btn cf-copy';
  copyBtn.title = t('cfCopyTitle');
  copyBtn.setAttribute('data-i18n-title', 'cfCopyTitle');
  copyBtn.innerHTML = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>';
  copyBtn.addEventListener('click', async () => {
    if (valInp.value) {
      await copySecure(valInp.value, t('toastCfCopied'), 30000);
    }
  });

  const removeBtn = document.createElement('button');
  removeBtn.type = 'button';
  removeBtn.className = 'icon-btn cf-remove';
  removeBtn.title = t('cfRemoveTitle');
  removeBtn.setAttribute('data-i18n-title', 'cfRemoveTitle');
  removeBtn.textContent = '✕';
  removeBtn.addEventListener('click', () => {
    valInp.value = '';
    labelInp.value = '';
    row.remove();
  });

  row.appendChild(labelInp);
  row.appendChild(valInp);
  row.appendChild(toggleBtn);
  row.appendChild(copyBtn);
  row.appendChild(removeBtn);
  list.appendChild(row);
}

function collectCustomFieldsFromModal() {
  const list = document.getElementById('customFieldsList');
  if (!list) return [];
  const raw = [];
  list.querySelectorAll('.cf-row').forEach((row) => {
    const labelEl = row.querySelector('.cf-label');
    const valEl = row.querySelector('.cf-value');
    const toggleEl = row.querySelector('.cf-toggle');
    const label = labelEl ? labelEl.value.trim() : '';
    const value = valEl ? valEl.value : '';
    const hidden = Boolean(toggleEl && toggleEl.classList.contains('active'));
    if (label) {
      raw.push({ label, value, hidden });
    }
  });
  return normalizeCustomFields(raw);
}

async function openAddModal(id=null, force=false) {
  if (id) {
    const target = entries.find(x => x.id === id);
    if (target && target.type === 'passkey') return;
    if (!force && target && target.reprompt) {
      requireReprompt(id, () => openAddModal(id, true));
      return;
    }
  }
  editId=id;
  document.getElementById('addModalTitle').textContent = id ? t('modalEditEntry') : t('modalNewEntry');
  
  const sel = document.getElementById('f-category');
  const defaults = ['Sosyal Medya', 'E-posta', 'Finans', 'Alışveriş', 'İş / Kurumsal', 'Oyun', 'Geliştirici / Araçlar', 'Eğitim', 'Diğer'];
  const allOpts = [...defaults];
  sel.innerHTML = allOpts.map(c => {
    let i18n = CATEGORY_KEY_MAP[c] || '';
    return `<option value="${esc(c)}" ${i18n ? `data-i18n="${i18n}"` : ''}>${esc(catLabel(c))}</option>`;
  }).join('');
  
  if(id) {
    const e = entries.find(x=>x.id===id);
    const type = e.type || 'login';
    modalCategoryManuallySet = true;
    setModalType(type);
    document.getElementById('f-site').value = e.site || '';
    const resolvedCat = canonicalCategory(e.category || (type === 'card' ? 'Finans' : 'Diğer'));
    if (resolvedCat && !allOpts.includes(resolvedCat)) {
      sel.insertAdjacentHTML('beforeend', `<option value="${esc(resolvedCat)}">${esc(catLabel(resolvedCat))}</option>`);
    }
    sel.value = resolvedCat;
    document.getElementById('f-note').value = e.note || '';
    const tagsEl = document.getElementById('f-tags');
    if (tagsEl) tagsEl.value = Array.isArray(e.tags) ? e.tags.join(', ') : '';
    const cfListEl = document.getElementById('customFieldsList');
    if (cfListEl) {
      cfListEl.innerHTML = '';
      if (Array.isArray(e.customFields) && e.customFields.length > 0) {
        const plainFields = await transformCustomFieldsSecrets(e.customFields, memDecrypt);
        plainFields.forEach(cf => renderCustomFieldRow(cf));
      }
    }
    document.getElementById('f-fav').checked = !!e.fav;
    document.getElementById('f-reprompt').checked = !!e.reprompt;

    if (type === 'card') {
      document.getElementById('f-cardholder').value = e.cardholderName || '';
      document.getElementById('f-card-number').value = await memDecrypt(e.cardNumber);
      document.getElementById('f-card-expiry').value = e.cardExpiry || '';
      document.getElementById('f-card-cvv').value = await memDecrypt(e.cardCvv);
      document.getElementById('f-card-pin').value = await memDecrypt(e.cardPin);
      updateCardFormatting();
    } else if (type === 'note') {
      document.getElementById('f-secure-note').value = await memDecrypt(e.secureNote);
    } else if (type === 'ssh_key') {
      const algEl = document.getElementById('f-ssh-alg');
      if (algEl) algEl.value = e.sshAlgorithm || 'ed25519';
      const pubEl = document.getElementById('f-ssh-pubkey');
      if (pubEl) pubEl.value = e.sshPublicKey || '';
      const fpEl = document.getElementById('f-ssh-fingerprint');
      if (fpEl) fpEl.textContent = e.sshFingerprint ? `${t('fieldSshFingerprint')}: ${e.sshFingerprint}` : '';
      const privEl = document.getElementById('f-ssh-privkey');
      if (privEl) privEl.value = await memDecrypt(e.sshPrivateKey);
    } else {
      document.getElementById('f-user').value = e.username || '';
      const pwEl = document.getElementById('f-pw');
      pwEl.type = 'password';
      pwEl.value = await memDecrypt(e.password);
      document.getElementById('f-url').value = e.url || '';
      document.getElementById('f-2fa-toggle').checked = !!e.totp;
      document.getElementById('f-totp').value = await memDecrypt(e.totp) || '';
      document.getElementById('totp-section').style.display = e.totp ? 'block' : 'none';
      onPwInput();
    }

    const histBtn = document.getElementById('f-pw-history-row');
    const histCount = e.history && Array.isArray(e.history) ? e.history.length : 0;
    if (histBtn) {
      histBtn.style.display = (type === 'login') ? 'block' : 'none';
      const labelEl = document.getElementById('pwHistoryBtnLabel');
      if (labelEl) labelEl.textContent = `${t('btnPwHistory')} (${histCount})`;
    }
  } else {
    ['f-site','f-user','f-pw','f-note','f-tags','f-url','f-totp','f-cardholder','f-card-number','f-card-expiry','f-card-cvv','f-card-pin','f-secure-note','f-ssh-pubkey','f-ssh-privkey'].forEach(i => {
      const el = document.getElementById(i);
      if (el) el.value = '';
    });
    const sshFpEl = document.getElementById('f-ssh-fingerprint');
    if (sshFpEl) sshFpEl.textContent = '';
    const algEl = document.getElementById('f-ssh-alg');
    if (algEl) algEl.value = 'ed25519';
    const cfListEl = document.getElementById('customFieldsList');
    if (cfListEl) cfListEl.innerHTML = '';
    let defaultType = 'login';
    if (curView === 'type:card') defaultType = 'card';
    else if (curView === 'type:note') defaultType = 'note';
    else if (curView === 'type:ssh_key') defaultType = 'ssh_key';
    modalCategoryManuallySet = false;
    sel.value = 'Diğer';
    setModalType(defaultType);
    document.getElementById('f-2fa-toggle').checked = false;
    document.getElementById('f-fav').checked = false;
    document.getElementById('f-reprompt').checked = false;
    const histBtn = document.getElementById('f-pw-history-row');
    if (histBtn) histBtn.style.display = 'none';
    document.getElementById('totp-section').style.display = 'none';
    document.getElementById('zxcvbnWrap').style.display = 'none';
    resetCardFormatting();
  }
  const btnEye = document.getElementById('btnEyePw');
  if (btnEye) {
    setEyeIconSvg(btnEye, false);
    btnEye.style.color = '';
  }
  document.getElementById('addOverlay').classList.add('open');
  setTimeout(()=>document.getElementById('f-site').focus(),80);
}

function closeModal(id) {
  const overlay = document.getElementById(id);
  if (overlay) overlay.classList.remove('open');
  if (id === 'addOverlay') {
    ['f-site','f-user','f-pw','f-note','f-tags','f-url','f-totp','f-cardholder','f-card-number','f-card-expiry','f-card-cvv','f-card-pin','f-secure-note','f-ssh-pubkey','f-ssh-privkey'].forEach(fid => {
      const el = document.getElementById(fid);
      if (el) el.value = '';
    });
    const sshFpEl = document.getElementById('f-ssh-fingerprint');
    if (sshFpEl) sshFpEl.textContent = '';
    ['f-pw','f-card-cvv','f-card-pin'].forEach(fid => {
      const el = document.getElementById(fid);
      if (el) el.type = 'password';
    });
    const cfList = document.getElementById('customFieldsList');
    if (cfList) {
      cfList.querySelectorAll('input').forEach(inp => { inp.value = ''; });
      cfList.innerHTML = '';
    }
    const zWrap = document.getElementById('zxcvbnWrap');
    if (zWrap) zWrap.style.display = 'none';
  } else if (id === 'pwHistoryOverlay') {
    const histList = document.getElementById('pwHistoryList');
    if (histList) histList.innerHTML = '';
  }
}
document.getElementById('addOverlay').addEventListener('mousedown', e=>{if(e.target.id==='addOverlay')closeModal('addOverlay');});

async function saveEntry() {
  const site=document.getElementById('f-site').value.trim();
  if(!site){toast(t('toastSiteRequired'));return;}
  const pw=document.getElementById('f-pw').value;
  if(currentModalType==='login' && !pw){toast(t('toastSiteRequired'));return;}
  
  const now = Date.now();
  const existing = editId ? entries.find(x=>x.id===editId) : null;
  let history = existing && Array.isArray(existing.history) ? [...existing.history] : [];
  if (existing && currentModalType==='login') {
    const oldPw = await memDecrypt(existing.password);
    if (oldPw && oldPw !== pw) {
      history.unshift({
        password: existing.password,
        date: now
      });
      if (history.length > 5) history = history.slice(0, 5);
    }
  }

  const rawTags = document.getElementById('f-tags')?.value || '';
  const tags = normalizeTags(rawTags);
  const plainCustomFields = collectCustomFieldsFromModal();
  const encryptedCustomFields = await transformCustomFieldsSecrets(plainCustomFields, memEncrypt);

  const entry={
    id: editId||crypto.randomUUID(),
    type: currentModalType,
    site,
    category: document.getElementById('f-category').value,
    note:     document.getElementById('f-note').value.trim(),
    tags,
    customFields: encryptedCustomFields,
    fav:      document.getElementById('f-fav').checked,
    reprompt: document.getElementById('f-reprompt').checked,
    updated:  now,
    updatedAt: now,
    created:  existing ? (existing.created || now) : now,
    createdAt: existing ? (existing.createdAt || existing.created || now) : now,
    deletedAt: null,
    isDeleted: false,
    history:  history
  };

  if (currentModalType === 'card') {
    const rawNum = document.getElementById('f-card-number').value.replace(/\s+/g, ' ').trim();
    const digitsOnly = rawNum.replace(/\D/g, '');
    const brandInfo = detectCardBrand(digitsOnly);
    entry.cardholderName = document.getElementById('f-cardholder').value.trim();
    entry.cardNumber = await memEncrypt(rawNum);
    entry.cardLastFour = digitsOnly ? digitsOnly.slice(-4) : '';
    entry.cardBrand = (brandInfo && brandInfo.brand) ? brandInfo.brand : 'generic';
    entry.cardExpiry = document.getElementById('f-card-expiry').value.trim();
    entry.cardCvv = await memEncrypt(document.getElementById('f-card-cvv').value.trim());
    entry.cardPin = await memEncrypt(document.getElementById('f-card-pin').value.trim());
    entry.username = entry.cardholderName;
    entry.password = await memEncrypt('');
    entry.totp = await memEncrypt('');
    entry.url = '';
  } else if (currentModalType === 'note') {
    entry.secureNote = await memEncrypt(document.getElementById('f-secure-note').value);
    entry.username = '';
    entry.password = await memEncrypt('');
    entry.totp = await memEncrypt('');
    entry.url = '';
  } else if (currentModalType === 'ssh_key') {
    const rawPriv = document.getElementById('f-ssh-privkey')?.value.trim() || '';
    if (!rawPriv) {
      toast(t('toastSshKeyInvalid'));
      return;
    }
    try {
      const parsed = await api.sshParsePrivateKey({ privateKeyPem: rawPriv, comment: site });
      entry.sshAlgorithm = parsed.algorithm;
      entry.sshKeyType = parsed.keyType;
      entry.sshPublicKey = parsed.authorizedKey;
      entry.sshFingerprint = parsed.fingerprint;
      entry.sshPrivateKey = await memEncrypt(parsed.privateKeyPem);
      entry.username = parsed.keyType;
      entry.password = await memEncrypt('');
      entry.totp = await memEncrypt('');
      entry.url = '';
    } catch {
      toast(t('toastSshKeyInvalid'));
      return;
    }
  } else {
    // login
    entry.username = document.getElementById('f-user').value.trim();
    entry.password = await memEncrypt(pw);
    entry.url = document.getElementById('f-url').value.trim();
    entry.totp = await memEncrypt(document.getElementById('f-2fa-toggle').checked ? document.getElementById('f-totp').value.trim() : '');
  }

  if(editId){const i=entries.findIndex(x=>x.id===editId);entries[i]=entry;}
  else entries.unshift(entry);
  window.FuinAtelierInspector?.selectEntry?.(entry.id);
  await persist(); closeModal('addOverlay'); renderCategoryNav(); renderList();
  
  if (editId) {
    toast(t('toastUpdated'));
  } else {
    if (currentModalType === 'card') toast(t('toastCardSaved'));
    else if (currentModalType === 'note') toast(t('toastNoteSaved'));
    else if (currentModalType === 'ssh_key') toast(t('toastSshSaved'));
    else toast(t('toastSaved'));
  }
}

async function delEntry(id) {
  const i = entries.findIndex(x=>x.id===id);
  if(i !== -1) {
    const now = Date.now();
    entries[i].isDeleted = true;
    entries[i].deletedAt = now;
    entries[i].updated = now;
    entries[i].updatedAt = now;
    await persist(); renderCategoryNav(); renderList(); toast(t('toastDeleted'));
  }
}

async function restoreEntry(id) {
  const i = entries.findIndex(x=>x.id===id);
  if(i !== -1) {
    const now = Date.now();
    entries[i].isDeleted = false;
    entries[i].deletedAt = null;
    entries[i].updated = now;
    entries[i].updatedAt = now;
    await persist(); renderCategoryNav(); renderList(); toast(t('toastEntryRestored'));
  }
}

async function permDelEntry(id) {
  entries = entries.filter(x=>x.id!==id);
  await persist(); renderCategoryNav(); renderList(); toast(t('toastEntryPermDeleted'));
}

async function toggleFavoriteEntry(id) {
  const i = entries.findIndex(x => x.id === id);
  if (i === -1) return;
  const now = Date.now();
  entries[i].fav = !entries[i].fav;
  entries[i].updated = now;
  entries[i].updatedAt = now;
  await persist();
  renderList();
  toast(entries[i].fav ? t('toastFavAdded') : t('toastFavRemoved'));
}

async function emptyTrashEntries() {
  const trashCount = entries.filter(x => x.isDeleted).length;
  if (!trashCount) return;
  if (!confirm(t('confirmEmptyTrash', { n: trashCount }))) return;
  entries = entries.filter(x => !x.isDeleted);
  await persist();
  renderCategoryNav();
  renderList();
  toast(t('toastTrashEmptied'));
}

// ── ACTIONS ───────────────────────────────────────────────────────
async function copyPw(id) {
  const e = entries.find(x=>x.id===id);
  if (!e) return;
  const doCopy = async () => {
    const pw = await memDecrypt(e.password);
    if (!pw) { toast(t('toastPwFieldEmpty')); return; }
    await copySecure(pw, t('toastPwCopied'), 45000);
  };
  if (e.reprompt) {
    requireReprompt(id, doCopy);
  } else {
    await doCopy();
  }
}

async function copyCardNum(id) {
  const e = entries.find(x=>x.id===id);
  if (!e) return;
  const doCopy = async () => {
    const num = await memDecrypt(e.cardNumber);
    if (!num) return;
    await copySecure(num, t('toastCardCopied'), 30000);
  };
  if (e.reprompt) {
    requireReprompt(id, doCopy);
  } else {
    await doCopy();
  }
}

async function copyCardCvv(id) {
  const e = entries.find(x=>x.id===id);
  if (!e) return;
  const doCopy = async () => {
    const cvv = await memDecrypt(e.cardCvv);
    if (!cvv) return;
    await copySecure(cvv, t('toastCvvCopied'), 20000);
  };
  if (e.reprompt) {
    requireReprompt(id, doCopy);
  } else {
    await doCopy();
  }
}

async function copyNote(id) {
  const e = entries.find(x=>x.id===id);
  if (!e) return;
  const doCopy = async () => {
    const content = await memDecrypt(e.secureNote);
    if (!content) return;
    await copySecure(content, t('toastNoteCopied'), 45000);
  };
  if (e.reprompt) {
    requireReprompt(id, doCopy);
  } else {
    await doCopy();
  }
}

async function copySshPub(id) {
  const e = entries.find(x=>x.id===id);
  if (!e || !e.sshPublicKey) return;
  await copySecure(e.sshPublicKey, t('toastSshPubCopied'), 30000);
}

function renderSyntaxColoredPassword(container, text) {
  if (!container) return;
  container.textContent = '';
  const str = String(text || '');
  const frag = document.createDocumentFragment();
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    const span = document.createElement('span');
    if (ch >= '0' && ch <= '9') {
      span.className = 'pw-ch-digit';
    } else if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')) {
      span.className = 'pw-ch-letter';
    } else {
      span.className = 'pw-ch-symbol';
    }
    span.textContent = ch;
    frag.appendChild(span);
  }
  container.appendChild(frag);
}

async function revealPw(id) {
  const el=document.getElementById('dot-'+id); if(!el)return;
  const e=entries.find(x=>x.id===id);
  if (!e) return;
  const type = e.type || 'login';
  const doReveal = async () => {
    if(el.classList.contains('pw-reveal')){
      if (type === 'card') {
        const rawNum = (e.cardNumber && typeof e.cardNumber === 'string') ? e.cardNumber.replace(/\D/g, '') : '';
        const l4 = e.cardLastFour || rawNum.slice(-4) || '••••';
        const brandInfo = detectCardBrand(rawNum);
        const brandName = (brandInfo && brandInfo.name) ? brandInfo.name : (e.cardBrand ? e.cardBrand.toUpperCase() : '');
        el.textContent = `${brandName ? brandName + ' ' : ''}•••• ${l4}`;
      } else if (type === 'ssh_key') {
        el.textContent = e.sshFingerprint ? String(e.sshFingerprint).slice(0, 22) + '…' : 'SHA256:••••';
      } else {
        el.textContent='••••••';
      }
      el.classList.remove('pw-reveal');
      clearTimeout(revealT[id]);
    } else {
      if (type === 'card') {
        const num = await memDecrypt(e.cardNumber);
        const cvv = await memDecrypt(e.cardCvv);
        const exp = e.cardExpiry || '';
        el.textContent = `${num}${exp ? ' (' + exp + ')' : ''}${cvv ? ' CVV:' + cvv : ''}`;
      } else if (type === 'note') {
        const content = await memDecrypt(e.secureNote);
        el.textContent = content ? (content.length > 30 ? content.slice(0, 30) + '...' : content) : '—';
      } else if (type === 'ssh_key') {
        const pub = e.sshPublicKey || '';
        el.textContent = pub ? (pub.length > 36 ? pub.slice(0, 36) + '...' : pub) : '—';
      } else {
        renderSyntaxColoredPassword(el, await memDecrypt(e.password));
      }
      el.classList.add('pw-reveal');
      clearTimeout(revealT[id]);
      revealT[id]=setTimeout(()=>{
        if (type === 'card') {
          const rawNum = (e.cardNumber && typeof e.cardNumber === 'string') ? e.cardNumber.replace(/\D/g, '') : '';
          const l4 = e.cardLastFour || rawNum.slice(-4) || '••••';
          const brandInfo = detectCardBrand(rawNum);
          const brandName = (brandInfo && brandInfo.name) ? brandInfo.name : (e.cardBrand ? e.cardBrand.toUpperCase() : '');
          el.textContent = `${brandName ? brandName + ' ' : ''}•••• ${l4}`;
        } else {
          el.textContent='••••••';
        }
        el.classList.remove('pw-reveal');
      },8000);
    }
  };
  if (e.reprompt && !el.classList.contains('pw-reveal')) {
    requireReprompt(id, doReveal);
  } else {
    await doReveal();
  }
}

function toggle2FA() {
  document.getElementById('totp-section').style.display =
    document.getElementById('f-2fa-toggle').checked ? 'block' : 'none';
}

async function showTOTP(id, force = false) {
  const e=entries.find(x=>x.id===id); if(!e?.totp)return;
  if (e.reprompt && !force) {
    requireReprompt(id, () => showTOTP(id, true));
    return;
  }
  document.getElementById('totpSiteName').textContent=toLocaleUpper(e.site);
  document.getElementById('totpOverlay').classList.add('open');
  closeTOTPTimer();
  const secret = await memDecrypt(e.totp);
  const tick=async()=>{
    if (typeof TotpEngine !== 'undefined' && TotpEngine.calculateTOTP) {
      const res = await TotpEngine.calculateTOTP(secret);
      document.getElementById('totpCode').textContent = res.formattedToken;
      document.getElementById('totpBar').style.width = res.progressPercent + '%';
    } else {
      const c=await getTOTP(secret);
      document.getElementById('totpCode').textContent=c.slice(0,3)+' '+c.slice(3);
      const sec=30-Math.floor(Date.now()/1000)%30;
      document.getElementById('totpBar').style.width=(sec/30*100)+'%';
    }
  };
  await tick(); totpIv=setInterval(tick,1000);
}
function closeTOTP(){closeModal('totpOverlay');closeTOTPTimer();}
function closeTOTPTimer(){if(totpIv){clearInterval(totpIv);totpIv=null;}}
document.getElementById('totpOverlay').addEventListener('mousedown',e=>{if(e.target.id==='totpOverlay')closeTOTP();});
async function copyTOTP(){
  const code=document.getElementById('totpCode').textContent.replace(' ','');
  await copySecure(code,t('toastTotpCopied'));
}

// ── FORGOT PASSWORD ───────────────────────────────────────────────
let recoveryVerified=false;

function openForgot() {
  recoveryVerified=false;
  window.FuinRecoveryUI.resetForgotModalUI(t);
}

function closeForgot() {
  recoveryVerified = false;
  const recInp = document.getElementById('recoveryInp');
  if (recInp) recInp.value = '';
  const newPwInp = document.getElementById('newPwInp');
  if (newPwInp) {
    newPwInp.value = '';
    newPwInp.type = 'password';
  }
  const recDisp = document.getElementById('recoveryKeyDisplay');
  if (recDisp && !document.getElementById('recoveryOverlay')?.classList.contains('open')) {
    recDisp.textContent = '';
  }
  closeModal('forgotOverlay');
}

async function handleForgot() {
  const btn = document.getElementById('forgotBtn');
  if (btn && btn.disabled) return;
  if (btn) btn.disabled = true;
  try {
    const inp=document.getElementById('recoveryInp').value.trim();
    const recoveryEnc=await api.loadRecovery();

    // Kurtarma anahtarı yok → SIFIRLA seçeneği
    if(!recoveryEnc) {
      const rWord = t('resetConfirmWord');
      if(inp===rWord) {
        const didReset = await api.fullReset(); // native OS onayı sonrası fuin.enc + fuin.recovery + fuin.master.enc siler
        if (!didReset) return;
        clearRecoveryKitEnvelope();
        try { await api.clearTouchIdKey?.(); } catch {}
        try { await api.setUnlockState?.(false); } catch {}
        if (typeof initTouchId === 'function') initTouchId();
        closeForgot();
        toast(t('toastAllDataErased'));
      } else {
        showForgotMsg(t('forgotNoRecovery').replace('{word}', rWord),'amber');
      }
      return;
    }

    if(!recoveryVerified) {
      try {
        const keyClean=inp.toUpperCase().replace(/[^A-Z0-9]/g,'');
        await api.decrypt(recoveryEnc, keyClean);
        recoveryVerified=true;
        document.getElementById('newPwGroup').style.display='block';
        document.getElementById('forgotBtn').textContent=t('forgotChangePwBtn');
        showForgotMsg(t('forgotKeyVerified'),'green');
      } catch {
        showForgotMsg(t('forgotKeyInvalid'),'red');
      }
      return;
    }

    const newPw=document.getElementById('newPwInp').value;
    if(!newPw||newPw.length<8){toast(t('toastMinChars'));return;}
    const keyClean=inp.toUpperCase().replace(/[^A-Z0-9]/g,'');
    try {
      // master.enc dosyadan okunur — localStorage kullanılmaz
      const masterStored = await api.loadMasterEnc();
      if(masterStored) {
        const masterData=await api.decrypt(masterStored, keyClean);
        const existingEnc=await api.loadData();
        if(existingEnc) {
          const oldEntries=await api.decrypt(existingEnc, masterData.master);
          const newEnc=await api.encrypt(oldEntries, newPw);
          await api.saveData(newEnc);
        }
      }
      await saveRecoveryKey(normalizeRecoveryKeyFormat(inp), newPw);
      try { await api.clearTouchIdKey?.(); } catch {}
      try { await api.setUnlockState?.(false); } catch {}
      if (typeof initTouchId === 'function') initTouchId();
      recoveryVerified=false;
      closeForgot();
      toast(t('toastPasswordUpdated'));
    } catch {
      if (!master) {
        try { await api.setUnlockState?.(false); } catch {}
      }
      showForgotMsg(t('forgotRecoveryFailed').replace('{word}', t('resetConfirmWord')),'red');
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

function showForgotMsg(text, type) {
  window.FuinRecoveryUI.showForgotMsg(text, type);
}

function copyRecoveryKey() {
  const key=document.getElementById('recoveryKeyDisplay').textContent;
  copySecure(key, t('toastRecoveryCopied')); // Güvenlik: 30 saniye sonra panoyu temizle
}

// ── MASTER PASSWORD REPROMPT ───────────────────────────────────────
let repromptPendingAction = null;
let repromptCustomVerifier = null;
let repromptCancelAction = null;

function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  let diff = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const charA = i < a.length ? a.charCodeAt(i) : 0;
    const charB = i < b.length ? b.charCodeAt(i) : 0;
    diff |= charA ^ charB;
  }
  return diff === 0;
}

function requireReprompt(idOrEntry, callback) {
  const id = (idOrEntry && typeof idOrEntry === 'object') ? idOrEntry.id : idOrEntry;
  const e = entries.find(x => x.id === id) || (idOrEntry && typeof idOrEntry === 'object' ? idOrEntry : null);
  const isCallbackMode = typeof callback === 'function';
  if (!e || !e.reprompt) {
    if (isCallbackMode) {
      callback();
      return;
    }
    return Promise.resolve(true);
  }
  const openPrompt = (onSuccess, onCancel) => {
    repromptCustomVerifier = null;
    repromptPendingAction = onSuccess;
    repromptCancelAction = onCancel || null;
    const overlay = document.getElementById('repromptOverlay');
    const inp = document.getElementById('repromptPwInp');
    const msg = document.getElementById('repromptMsg');
    if (inp) {
      inp.value = '';
      inp.type = 'password';
    }
    if (msg) {
      msg.textContent = '';
      msg.style.display = 'none';
    }
    const eyeBtn = document.getElementById('btnEyeReprompt');
    if (eyeBtn) eyeBtn.textContent = '●';
    if (overlay) overlay.classList.add('open');
    setTimeout(() => { if (inp) inp.focus(); }, 80);
  };
  if (isCallbackMode) {
    openPrompt(callback, null);
    return;
  }
  return new Promise((resolve) => {
    openPrompt(() => resolve(true), () => resolve(false));
  });
}

async function verifyReprompt() {
  const inp = document.getElementById('repromptPwInp');
  const msg = document.getElementById('repromptMsg');
  const val = inp ? inp.value : '';
  if (typeof repromptCustomVerifier === 'function') {
    const ok = await repromptCustomVerifier(val, msg, inp);
    if (ok) {
      repromptCustomVerifier = null;
      repromptPendingAction = null;
      repromptCancelAction = null;
      closeRepromptModal();
    }
    return;
  }
  if (constantTimeEqual(val, master)) {
    const action = repromptPendingAction;
    repromptPendingAction = null;
    repromptCancelAction = null;
    closeRepromptModal();
    if (typeof action === 'function') {
      try {
        await action();
      } catch (err) {
        console.error('Reprompt action execution error:', err);
      }
    }
  } else {
    if (msg) {
      msg.textContent = t('repromptWrongPw');
      msg.style.display = 'block';
    }
    if (inp) {
      inp.select();
      inp.focus();
    }
  }
}

function cancelReprompt() {
  const cancelAct = repromptCancelAction;
  repromptPendingAction = null;
  repromptCustomVerifier = null;
  repromptCancelAction = null;
  closeRepromptModal();
  if (typeof cancelAct === 'function') {
    try { cancelAct(); } catch {}
  }
}

function closeRepromptModal() {
  const inp = document.getElementById('repromptPwInp');
  if (inp) {
    inp.value = '';
    inp.type = 'password';
  }
  closeModal('repromptOverlay');
}

// ── PASSWORD REVISION HISTORY ──────────────────────────────────────
async function openPwHistory() {
  const listEl = document.getElementById('pwHistoryList');
  if (!listEl) return;
  const entry = editId ? entries.find(x => x.id === editId) : null;
  if (!entry || !Array.isArray(entry.history) || entry.history.length === 0) {
    listEl.innerHTML = `<div style="font-family:var(--mono);font-size:12px;color:var(--mu);text-align:center;padding:16px;">${esc(t('pwHistoryEmpty'))}</div>`;
  } else {
    const itemsHtml = await Promise.all(entry.history.map(async (item, idx) => {
      const decrypted = await memDecrypt(item.password);
      const d = new Date(item.date);
      const dateFormatted = isNaN(d.getTime()) ? '' : d.toLocaleString();
      const masked = decrypted ? (decrypted.length > 4 ? decrypted.slice(0, 2) + '••••' + decrypted.slice(-2) : '••••') : '••••';
      return `
        <div class="pw-history-item">
          <div style="display:flex;flex-direction:column;gap:2px;overflow:hidden;flex:1;">
            <div class="pw-hist-date">${esc(dateFormatted)}</div>
            <div class="pw-hist-val">${esc(masked)}</div>
          </div>
          <button type="button" class="btn-io" data-copy-hist="${idx}" style="font-size:11px;padding:4px 8px;flex-shrink:0;">
            ${esc(t('btnCopy'))}
          </button>
        </div>
      `;
    }));
    listEl.innerHTML = itemsHtml.join('');
    listEl.querySelectorAll('[data-copy-hist]').forEach(btn => {
      btn.addEventListener('click', async () => {
        const idx = parseInt(btn.getAttribute('data-copy-hist'), 10);
        if (entry.history[idx]) {
          const raw = await memDecrypt(entry.history[idx].password);
          await copySecure(raw, t('pwHistoryCopied'), 45000);
        }
      });
    });
  }
  document.getElementById('pwHistoryOverlay')?.classList.add('open');
}

// ── EMERGENCY KIT (.html) ──────────────────────────────────────────
function generateEmergencyKitHtml(recoveryKey, dateStr) {
  const safeEsc = (s) => String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/'/g,'&#39;').replace(/"/g,'&quot;');
  const isEn = document.documentElement.lang === 'en';
  const trFn = typeof t === 'function' ? t : (k) => ({
    kitDocTitle: 'FUIN EMERGENCY KIT',
    kitDocSubtitle: 'Fuin Vault Recovery Document',
    kitRecoveryTitle: 'PRIMARY RECOVERY KEY',
    kitRecoveryDesc: '256-bit cryptographic recovery key for your vault.',
    kitMasterPwTitle: 'ANA \u015e\u0130FRE / MASTER PASSWORD',
    kitMasterPwDesc: 'Write your Master Password here by hand after printing.',
    kitInstructionsTitle: 'RECOVERY STEPS',
    kitStep1: '1. Open Fuin on your computer.',
    kitStep2: '2. Click Forgot Password on the lock screen.',
    kitStep3: '3. Enter your 32-character Recovery Key.',
    kitStep4: '4. Set your new Master Password.',
    kitRulesTitle: 'SECURITY RULES',
    kitRule1: 'PRINT: Print this page and delete the digital file.',
    kitRule2: 'STORE: Keep the printed sheet in a safe place.',
    kitRule3: 'PRIVATE: Never upload this file to cloud services.',
    kitFooterNote: 'Fuin Password Manager',
    kitPrintBtn: 'Print Kit',
    kitExportDateLabel: 'Date',
    kitHandwriteHint: '[ Handwritten Master Password ]',
    themeToggleTitle: 'Dark/Light mode'
  }[k] || k);

  const title = safeEsc(trFn('kitDocTitle'));
  const subtitle = safeEsc(trFn('kitDocSubtitle'));
  const recoveryTitle = safeEsc(trFn('kitRecoveryTitle'));
  const recoveryDesc = safeEsc(trFn('kitRecoveryDesc'));
  const masterPwTitle = safeEsc(trFn('kitMasterPwTitle'));
  const masterPwDesc = safeEsc(trFn('kitMasterPwDesc'));
  const instructionsTitle = safeEsc(trFn('kitInstructionsTitle'));
  const stripNum = (s) => safeEsc(String(s || '').replace(/^\d+\.\s*/, ''));
  const step1 = stripNum(trFn('kitStep1'));
  const step2 = stripNum(trFn('kitStep2'));
  const step3 = stripNum(trFn('kitStep3'));
  const step4 = stripNum(trFn('kitStep4'));
  const securityRulesTitle = safeEsc(trFn('kitRulesTitle'));
  const splitRule = (r) => {
    const raw = String(r || '');
    const idx = raw.indexOf(':');
    if (idx === -1) return { head: '', body: safeEsc(raw) };
    return { head: safeEsc(raw.slice(0, idx)), body: safeEsc(raw.slice(idx + 1).trim()) };
  };
  const r1 = splitRule(trFn('kitRule1'));
  const r2 = splitRule(trFn('kitRule2'));
  const r3 = splitRule(trFn('kitRule3'));
  const footerNote = safeEsc(trFn('kitFooterNote'));
  const printBtnText = safeEsc(trFn('kitPrintBtn'));
  const exportDateLabel = safeEsc(trFn('kitExportDateLabel'));
  const handwriteHint = safeEsc(trFn('kitHandwriteHint'));
  const themeBtnTitle = safeEsc(trFn('themeToggleTitle'));
  const currentTheme = (typeof document !== 'undefined' && typeof document.documentElement?.getAttribute === 'function' && document.documentElement.getAttribute('data-theme') === 'light') ? 'light' : 'dark';

  return `<!DOCTYPE html>
<html lang="${isEn ? 'en' : 'tr'}" data-theme="${currentTheme}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none';">
<meta name="referrer" content="no-referrer">
<title>${title}</title>
<style>
  :root {
    --bg: #1a1816;
    --paper: #222019;
    --card: #2a2720;
    --b: #3d3830;
    --b2: #524b40;
    --text: #e8e2d8;
    --mu: #a69d92;
    --ac: #5a9a6e;
    --ac-tint: rgba(90, 154, 110, 0.14);
    --amber: #c88040;
    --amber-tint: rgba(200, 128, 64, 0.12);
    --mono: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  }
  [data-theme="light"] {
    --bg: #f5f0e8;
    --paper: #ede8df;
    --card: #e8e2d8;
    --b: #c8c0b0;
    --b2: #b0a898;
    --text: #2a2520;
    --mu: #6e655c;
    --ac: #3d6b4f;
    --ac-tint: rgba(61, 107, 79, 0.1);
    --amber: #8b4513;
    --amber-tint: rgba(176, 112, 32, 0.1);
  }
  @media print {
    :root, [data-theme="dark"], [data-theme="light"] {
      --bg: #ffffff !important;
      --paper: #ffffff !important;
      --card: #faf8f4 !important;
      --b: #c8c0b0 !important;
      --b2: #8a8078 !important;
      --text: #1a1816 !important;
      --mu: #524b40 !important;
      --ac: #2d5a3f !important;
      --ac-tint: rgba(45, 90, 63, 0.06) !important;
      --amber: #8b4513 !important;
      --amber-tint: rgba(139, 69, 19, 0.05) !important;
    }
    body {
      padding: 0 !important;
      background: #ffffff !important;
    }
    body::before {
      display: none !important;
    }
    .no-print {
      display: none !important;
    }
    .vault-sheet {
      border: 1px solid #c8c0b0 !important;
      padding: 24px 28px !important;
      max-width: 100% !important;
    }
    .kit-card, .kit-grid {
      break-inside: avoid;
    }
  }
  * {
    box-sizing: border-box;
    margin: 0;
    padding: 0;
  }
  body {
    background: var(--bg);
    color: var(--text);
    font-family: var(--mono);
    line-height: 1.6;
    padding: 32px 20px 48px;
    display: flex;
    flex-direction: column;
    align-items: center;
    min-height: 100vh;
    position: relative;
  }
  body::before {
    content: '';
    position: fixed;
    inset: 0;
    background-image: radial-gradient(var(--b) 1px, transparent 1px);
    background-size: 6px 6px;
    opacity: 0.22;
    pointer-events: none;
    z-index: 0;
  }
  .shell {
    width: 100%;
    max-width: 760px;
    position: relative;
    z-index: 1;
  }
  .top-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    background: var(--paper);
    border: 1px solid var(--b);
    border-radius: 4px;
    padding: 10px 16px;
    margin-bottom: 16px;
  }
  .tb-left {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .tb-logo {
    font-size: 13px;
    font-weight: 600;
    letter-spacing: 2px;
    color: var(--text);
  }
  .tb-sep {
    color: var(--b2);
  }
  .crypto-badge {
    font-size: 10px;
    color: var(--ac);
    background: var(--ac-tint);
    border: 1px solid var(--ac);
    padding: 2px 8px;
    border-radius: 2px;
    letter-spacing: 0.5px;
  }
  .tb-actions {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .btn-theme {
    background: var(--card);
    border: 1px solid var(--b);
    color: var(--mu);
    font-family: var(--mono);
    font-size: 14px;
    width: 34px;
    height: 34px;
    border-radius: 4px;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    transition: border-color .12s ease, color .12s ease, background-color .12s ease;
  }
  .btn-theme:hover {
    border-color: var(--ac);
    color: var(--text);
  }
  .btn-print {
    background: var(--ac);
    color: var(--bg);
    border: 1px solid var(--ac);
    padding: 8px 16px;
    font-family: var(--mono);
    font-weight: 600;
    font-size: 12px;
    letter-spacing: 0.5px;
    border-radius: 4px;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 8px;
    transition: filter .12s ease, opacity .12s ease;
  }
  .btn-print:hover {
    filter: brightness(1.08);
  }
  .vault-sheet {
    background: var(--paper);
    border: 1px solid var(--b);
    border-radius: 4px;
    padding: 32px 36px;
  }
  .doc-head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 20px;
    padding-bottom: 24px;
    border-bottom: 1px solid var(--b);
    margin-bottom: 24px;
    flex-wrap: wrap;
  }
  .brand-wrap {
    display: flex;
    align-items: center;
    gap: 16px;
  }
  .brand-hex {
    width: 44px;
    height: 44px;
    color: var(--text);
    flex-shrink: 0;
    display: flex;
    align-items: center;
    justify-content: center;
    background: var(--card);
    border: 1px solid var(--b);
    border-radius: 10px;
  }
  .brand-title-row {
    display: flex;
    align-items: baseline;
    gap: 10px;
  }
  .brand-title {
    font-size: 22px;
    font-weight: 600;
    letter-spacing: 5px;
    color: var(--text);
  }
  .brand-tag {
    font-size: 10px;
    color: var(--mu);
    letter-spacing: 2px;
    text-transform: uppercase;
  }
  .brand-sub {
    font-size: 11px;
    color: var(--mu);
    margin-top: 4px;
  }
  .meta-box {
    background: var(--card);
    border: 1px solid var(--b);
    border-radius: 4px;
    padding: 8px 12px;
    font-size: 11px;
    color: var(--mu);
    text-align: right;
    line-height: 1.6;
  }
  .meta-box strong {
    color: var(--text);
    font-weight: 600;
  }
  .sec-heading {
    font-size: 11px;
    font-weight: 600;
    color: var(--mu);
    letter-spacing: 1.8px;
    text-transform: uppercase;
    margin-bottom: 8px;
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .sec-heading::after {
    content: '';
    flex: 1;
    height: 1px;
    background: var(--b);
  }
  .sec-num {
    color: var(--ac);
    font-weight: 600;
  }
  .kit-card {
    background: var(--card);
    border: 1px solid var(--b);
    border-radius: 4px;
    padding: 20px;
    margin-bottom: 20px;
  }
  .kit-desc {
    font-size: 12px;
    color: var(--mu);
    margin-bottom: 14px;
    line-height: 1.65;
  }
  .key-box {
    background: var(--bg);
    border: 1px solid var(--ac);
    border-left: 3px solid var(--ac);
    padding: 18px 20px;
    font-family: var(--mono);
    font-size: 16px;
    font-weight: 600;
    letter-spacing: 2.5px;
    color: var(--ac);
    text-align: center;
    border-radius: 2px;
    word-break: break-all;
    line-height: 1.9;
    user-select: all;
  }
  .handwrite-box {
    background: var(--bg);
    border: 1px solid var(--b);
    border-radius: 2px;
    padding: 16px 20px 12px;
  }
  .handwrite-line {
    border-bottom: 1px dashed var(--b2);
    height: 36px;
    display: flex;
    align-items: flex-end;
    font-size: 11px;
    color: var(--mu);
    padding-bottom: 6px;
  }
  .kit-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 16px;
    margin-bottom: 4px;
  }
  @media (max-width: 640px) {
    .kit-grid {
      grid-template-columns: 1fr;
    }
  }
  .kit-grid .kit-card {
    margin-bottom: 0;
    height: 100%;
  }
  .step-list, .rule-list {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 10px;
    font-size: 12px;
    color: var(--text);
  }
  .step-item {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    line-height: 1.55;
  }
  .step-badge {
    font-size: 10px;
    font-weight: 600;
    color: var(--ac);
    background: var(--ac-tint);
    border: 1px solid var(--b);
    border-radius: 2px;
    padding: 1px 6px;
    flex-shrink: 0;
    margin-top: 2px;
  }
  .rule-card {
    border-color: rgba(200, 128, 64, 0.35);
  }
  .rule-item {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    line-height: 1.55;
    color: var(--mu);
  }
  .rule-dot {
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: var(--amber);
    flex-shrink: 0;
    margin-top: 7px;
  }
  .rule-item strong {
    color: var(--amber);
    font-weight: 600;
  }
  .doc-footer {
    border-top: 1px solid var(--b);
    margin-top: 24px;
    padding-top: 16px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    font-size: 11px;
    color: var(--mu);
    flex-wrap: wrap;
    gap: 8px;
  }
  .footer-brand {
    letter-spacing: 1.5px;
    text-transform: uppercase;
    color: var(--text);
    font-weight: 600;
  }
</style>
</head>
<body>
<div class="shell">
  <div class="top-bar no-print">
    <div class="tb-left">
      <span class="tb-logo">FUIN</span>
      <span class="tb-sep">|</span>
      <span class="crypto-badge">Argon2id · AES-256-GCM</span>
    </div>
    <div class="tb-actions">
      <button class="btn-theme" type="button" title="${themeBtnTitle}" onclick="document.documentElement.setAttribute('data-theme', document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light')">◐</button>
      <button class="btn-print" type="button" onclick="window.print()">
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 6 2 18 2 18 9"/><path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/><rect x="6" y="14" width="12" height="8"/></svg>
        <span>${printBtnText}</span>
      </button>
    </div>
  </div>

  <div class="vault-sheet">
    <div class="doc-head">
      <div class="brand-wrap">
        <div class="brand-hex">
          <svg width="26" height="26" viewBox="0 0 38 38" fill="none">
            <polygon points="10.5,4.3 27.5,4.3 36,19 27.5,33.7 10.5,33.7 2,19" stroke="currentColor" stroke-width="2.4" stroke-linejoin="miter" fill="none"/>
            <circle cx="19" cy="19" r="3.2" fill="currentColor"/>
          </svg>
        </div>
        <div>
          <div class="brand-title-row">
            <span class="brand-title">FUIN</span>
            <span class="brand-tag">quietly secure</span>
          </div>
          <div class="brand-sub">${title} — ${subtitle}</div>
        </div>
      </div>
      <div class="meta-box">
        <div>${exportDateLabel}: <strong>${safeEsc(dateStr)}</strong></div>
        <div>KDF / Cipher: <strong>Argon2id · AES-256-GCM</strong></div>
      </div>
    </div>

    <div class="sec-heading">
      <span class="sec-num">01</span>
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>
      <span>${recoveryTitle}</span>
    </div>
    <div class="kit-card">
      <p class="kit-desc">${recoveryDesc}</p>
      <div class="key-box">${safeEsc(recoveryKey || '________________________________________')}</div>
    </div>

    <div class="sec-heading">
      <span class="sec-num">02</span>
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
      <span>${masterPwTitle}</span>
    </div>
    <div class="kit-card">
      <p class="kit-desc">${masterPwDesc}</p>
      <div class="handwrite-box">
        <div class="handwrite-line">${handwriteHint}</div>
      </div>
    </div>

    <div class="kit-grid">
      <div>
        <div class="sec-heading">
          <span class="sec-num">03</span>
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 11 12 14 22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg>
          <span>${instructionsTitle}</span>
        </div>
        <div class="kit-card">
          <ol class="step-list">
            <li class="step-item"><span class="step-badge">01</span><span>${step1}</span></li>
            <li class="step-item"><span class="step-badge">02</span><span>${step2}</span></li>
            <li class="step-item"><span class="step-badge">03</span><span>${step3}</span></li>
            <li class="step-item"><span class="step-badge">04</span><span>${step4}</span></li>
          </ol>
        </div>
      </div>

      <div>
        <div class="sec-heading">
          <span class="sec-num" style="color:var(--amber)">04</span>
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="var(--amber)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
          <span>${securityRulesTitle}</span>
        </div>
        <div class="kit-card rule-card">
          <ul class="rule-list">
            <li class="rule-item"><span class="rule-dot"></span><span>${r1.head ? `<strong>${r1.head}:</strong> ` : ''}${r1.body}</span></li>
            <li class="rule-item"><span class="rule-dot"></span><span>${r2.head ? `<strong>${r2.head}:</strong> ` : ''}${r2.body}</span></li>
            <li class="rule-item"><span class="rule-dot"></span><span>${r3.head ? `<strong>${r3.head}:</strong> ` : ''}${r3.body}</span></li>
          </ul>
        </div>
      </div>
    </div>

    <div class="doc-footer">
      <span class="footer-brand">FUIN · QUIETLY SECURE</span>
      <span>${footerNote}</span>
    </div>
  </div>
</div>
</body>
</html>`;
}

async function loadCachedRecoveryKeyForKit(masterPw) {
  if (!masterPw || !api?.decrypt) return '';
  try {
    const kitEnc = (typeof localStorage !== 'undefined' && typeof localStorage.getItem === 'function')
      ? localStorage.getItem(RECOVERY_KIT_STORAGE_KEY)
      : null;
    if (!kitEnc) return '';
    const kitData = await api.decrypt(kitEnc, masterPw);
    return normalizeRecoveryKeyFormat(kitData?.key || '');
  } catch {
    return '';
  }
}

async function resolveActiveRecoveryKey(masterPw) {
  let rKey = normalizeRecoveryKeyFormat(document.getElementById('recoveryKeyDisplay')?.textContent?.trim() || '');
  if (!rKey) {
    rKey = await loadCachedRecoveryKeyForKit(masterPw);
  }
  if (rKey && typeof api?.loadRecovery === 'function' && typeof api?.decrypt === 'function') {
    try {
      const recEnc = await api.loadRecovery();
      if (recEnc) {
        await api.decrypt(recEnc, rKey.replace(/-/g, ''));
      }
    } catch {
      rKey = '';
      clearRecoveryKitEnvelope();
      const disp = document.getElementById('recoveryKeyDisplay');
      if (disp) disp.textContent = '';
    }
  }
  return rKey;
}

async function exportEmergencyKit() {
  if (!master) {
    toast(t('toastLoginFirst'));
    return;
  }
  let rKey = await resolveActiveRecoveryKey(master);
  if (!rKey) {
    const proceed = confirm(t('confirmGenKitRegen'));
    if (!proceed) return;
    rKey = generateRecoveryKey();
    await saveRecoveryKey(rKey, master);
    document.getElementById('recoveryOverlay')?.classList.add('open');
    await checkRecoveryStatus();
  } else {
    const disp = document.getElementById('recoveryKeyDisplay');
    if (disp) disp.textContent = rKey;
    const hasCached = (typeof localStorage !== 'undefined' && typeof localStorage.getItem === 'function')
      ? Boolean(localStorage.getItem(RECOVERY_KIT_STORAGE_KEY))
      : false;
    if (!hasCached) {
      await cacheRecoveryKitEnvelope(rKey, master);
    }
  }
  const dateStr = new Date().toLocaleString();
  const html = generateEmergencyKitHtml(rKey, dateStr);
  const success = await api.exportFile({
    content: html,
    defaultName: 'Fuin-Acil-Durum-Kiti.html',
    filters: [{ name: 'HTML Document', extensions: ['html'] }]
  });
  if (success) {
    toast(t('toastEmergencyKitSaved'));
  }
}

// ── RECOVERY KEY VERIFICATION (SELF-TEST) ─────────────────────────
function getVerifyRecoveryMsgEl() {
  return document.getElementById('verifyRecoveryMsg') || document.getElementById('verifyRecoveryStatusMsg');
}

function openVerifyRecoveryModal() {
  if (!master) { toast(t('toastLoginFirst')); return; }
  const inp = document.getElementById('verifyRecoveryInp');
  const msg = getVerifyRecoveryMsgEl();
  if (inp) inp.value = '';
  if (msg) {
    msg.style.display = 'none';
    msg.textContent = '';
    msg.className = 'forgot-msg';
  }
  document.getElementById('verifyRecoveryOverlay')?.classList.add('open');
  setTimeout(() => inp?.focus(), 80);
}

function closeVerifyRecoveryModal() {
  const inp = document.getElementById('verifyRecoveryInp');
  if (inp) inp.value = '';
  closeModal('verifyRecoveryOverlay');
}

async function handleVerifyRecoveryKey() {
  const inp = document.getElementById('verifyRecoveryInp');
  const msg = getVerifyRecoveryMsgEl();
  const btn = document.getElementById('btnConfirmVerifyRecovery');
  const rawKey = (inp?.value || '').trim().toUpperCase();
  const keyClean = rawKey.replace(/[^A-Z0-9]/g, '');

  const showResult = (text, type) => {
    if (msg) {
      const bgMap = {
        green: 'rgba(90, 154, 110, 0.14)',
        red: 'rgba(160, 52, 42, 0.12)',
        amber: 'rgba(200, 128, 64, 0.12)',
      };
      const borderMap = {
        green: 'rgba(90, 154, 110, 0.35)',
        red: 'rgba(160, 52, 42, 0.35)',
        amber: 'rgba(200, 128, 64, 0.35)',
      };
      msg.className = `forgot-msg ${type}`;
      msg.style.display = 'block';
      msg.style.color = `var(--${type})`;
      msg.style.background = bgMap[type] || bgMap.amber;
      msg.style.border = `1px solid ${borderMap[type] || borderMap.amber}`;
      msg.style.borderRadius = '6px';
      msg.style.marginTop = '8px';
      msg.textContent = text;
    }
  };

  if (!keyClean || keyClean.length < 16) {
    showResult(t('verifyRecoveryInvalid'), 'amber');
    inp?.focus();
    return;
  }

  const origBtnText = btn ? btn.textContent : '';
  if (btn) {
    btn.disabled = true;
    btn.textContent = t('lockVerifying');
  }

  try {
    const recoveryEnc = await api.loadRecovery();
    if (!recoveryEnc) {
      showResult(t('forgotNoRecovery').replace('{word}', t('resetConfirmWord')), 'amber');
      return;
    }
    const recData = await api.decrypt(recoveryEnc, keyClean);
    const masterEnc = await api.loadMasterEnc();
    if (masterEnc) {
      const masterData = await api.decrypt(masterEnc, keyClean);
      if (!masterData || typeof masterData.master !== 'string') {
        throw new Error('invalid-master-payload');
      }
    }
    if (recData && (recData.verified || recData.key)) {
      const canonicalKey = normalizeRecoveryKeyFormat(recData.key || keyClean);
      if (canonicalKey) {
        const disp = document.getElementById('recoveryKeyDisplay');
        if (disp) disp.textContent = canonicalKey;
        if (master) {
          await cacheRecoveryKitEnvelope(canonicalKey, master);
        }
      }
      showResult(t('verifyRecoverySuccess'), 'green');
      toast(t('verifyRecoverySuccess'));
    } else {
      throw new Error('invalid-recovery-payload');
    }
  } catch {
    showResult(t('verifyRecoveryInvalid'), 'red');
    toast(t('verifyRecoveryInvalid'));
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = origBtnText || t('verifyRecoveryBtn');
    }
  }
}

// ── CHANGE MASTER PASSWORD ────────────────────────────────────────
function showChangePwMsg(text, type = 'red') {
  const msg = document.getElementById('changePwMsg');
  if (!msg) return;
  if (!text) {
    msg.style.display = 'none';
    msg.textContent = '';
    msg.className = 'forgot-msg';
    return;
  }
  const bgMap = {
    green: 'rgba(90, 154, 110, 0.14)',
    red: 'rgba(160, 52, 42, 0.12)',
    amber: 'rgba(200, 128, 64, 0.12)',
  };
  const borderMap = {
    green: 'rgba(90, 154, 110, 0.35)',
    red: 'rgba(160, 52, 42, 0.35)',
    amber: 'rgba(200, 128, 64, 0.35)',
  };
  msg.className = `forgot-msg ${type}`;
  msg.style.display = 'block';
  msg.style.color = `var(--${type})`;
  msg.style.background = bgMap[type] || bgMap.red;
  msg.style.border = `1px solid ${borderMap[type] || borderMap.red}`;
  msg.style.borderRadius = '4px';
  msg.textContent = text;
}

function openChangeMasterPwModal() {
  if (!master) { toast(t('toastLoginFirst')); return; }
  ['curPwInp', 'newMasterPwInp', 'newMasterPwConfirmInp'].forEach(id => {
    const el = document.getElementById(id);
    if (el) {
      el.value = '';
      el.type = 'password';
    }
  });
  showChangePwMsg('');
  const btn = document.getElementById('btnConfirmChangePw');
  if (btn) {
    btn.disabled = false;
    btn.textContent = t('btnSaveNewMasterPw');
  }
  document.getElementById('changePwOverlay')?.classList.add('open');
  setTimeout(() => document.getElementById('curPwInp')?.focus(), 80);
}

function closeChangeMasterPwModal() {
  ['curPwInp', 'newMasterPwInp', 'newMasterPwConfirmInp'].forEach(id => {
    const el = document.getElementById(id);
    if (el) {
      el.value = '';
      el.type = 'password';
    }
  });
  showChangePwMsg('');
  if (document.getElementById('changePwOverlay')) closeModal('changePwOverlay');
}

async function handleChangeMasterPw() {
  if (!master) { toast(t('toastLoginFirst')); return; }

  const curInp = document.getElementById('curPwInp');
  const newInp = document.getElementById('newMasterPwInp');
  const confirmInp = document.getElementById('newMasterPwConfirmInp');
  const btn = document.getElementById('btnConfirmChangePw');
  if (btn && btn.disabled) return;

  const curPw = curInp?.value || '';
  const newPw = newInp?.value || '';
  const confirmPw = confirmInp?.value || '';

  showChangePwMsg('');

  if (!constantTimeEqual(curPw, master)) {
    showChangePwMsg(t('changePwWrongCurrent'), 'red');
    curInp?.focus();
    return;
  }
  if (!newPw || newPw.length < 8) {
    showChangePwMsg(t('toastMinChars'), 'amber');
    newInp?.focus();
    return;
  }
  if (!constantTimeEqual(newPw, confirmPw)) {
    showChangePwMsg(t('changePwMismatch'), 'amber');
    confirmInp?.focus();
    return;
  }
  if (constantTimeEqual(newPw, curPw)) {
    showChangePwMsg(t('changePwSameAsOld'), 'amber');
    newInp?.focus();
    return;
  }

  const origBtnText = btn ? btn.textContent : t('btnSaveNewMasterPw');
  if (btn) {
    btn.disabled = true;
    btn.textContent = t('lockVerifying');
  }

  try {
    // Defense-in-depth: confirm on-disk vault decrypts with current password before re-encrypting
    const existingEnc = typeof api.loadData === 'function' ? await api.loadData() : null;
    if (existingEnc) {
      try {
        await api.decrypt(existingEnc, curPw);
      } catch {
        showChangePwMsg(t('changePwWrongCurrent'), 'red');
        curInp?.focus();
        return;
      }
    }

    const plainEntries = await Promise.all(entries.map(serializeEntryPlain));
    const vaultPayload = { type: 'fuin/vault', categories: [], entries: plainEntries };
    const newEnc = await api.encrypt(vaultPayload, newPw);
    await api.saveData(newEnc);

    const previousMaster = master;
    master = newPw;

    const touchIdEnabled = (typeof localStorage !== 'undefined' && typeof localStorage.getItem === 'function')
      ? localStorage.getItem('fuin-touchid-enabled') === 'true'
      : false;
    if (api.saveTouchIdKey && touchIdEnabled) {
      let touchSaved = false;
      try {
        touchSaved = Boolean(await api.saveTouchIdKey(newPw));
      } catch (touchErr) {
        console.warn('Touch ID key update error:', touchErr);
        touchSaved = false;
      }
      if (!touchSaved) {
        try { await api.clearTouchIdKey?.(); } catch {}
      }
    }

    let rotatedRecoveryKey = '';
    const existingRecKey = await resolveActiveRecoveryKey(previousMaster);
    if (existingRecKey) {
      await saveRecoveryKey(existingRecKey, newPw);
    } else {
      rotatedRecoveryKey = generateRecoveryKey();
      await saveRecoveryKey(rotatedRecoveryKey, newPw);
    }
    await checkRecoveryStatus();

    closeChangeMasterPwModal();
    if (rotatedRecoveryKey) {
      const disp = document.getElementById('recoveryKeyDisplay');
      if (disp) disp.textContent = rotatedRecoveryKey;
      document.getElementById('recoveryOverlay')?.classList.add('open');
    }
    toast(t('toastMasterPwChanged'));
  } catch (err) {
    console.error('Change master password error:', err);
    showChangePwMsg(t('changePwFailed'), 'red');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = origBtnText || t('btnSaveNewMasterPw');
    }
  }
}

// ── AUTOMATIC BACKUP HISTORY & SNAPSHOT RESTORE ───────────────────
function formatBackupReason(reason) {
  if (window.FuinBackupController?.formatBackupReason) {
    return window.FuinBackupController.formatBackupReason(reason, t);
  }
  if (reason === 'manual' || reason === 'manual-snapshot') return t('backupReasonManual');
  if (reason === 'pre-restore') return t('backupReasonPreRestore');
  if (reason === 'pre-reset' || reason === 'recovery-regen' || reason === 'recovery-rotation' || reason === 'recovery-save') return t('backupReasonRecovery');
  return t('backupReasonAuto');
}

function extractSnapshotsFromResponse(res) {
  if (window.FuinBackupController?.extractSnapshotsFromResponse) {
    return window.FuinBackupController.extractSnapshotsFromResponse(res);
  }
  if (!res) return [];
  if (Array.isArray(res.backups)) return res.backups;
  if (Array.isArray(res.snapshots)) return res.snapshots;
  return [];
}

async function refreshBackupSummaryBadge() {
  const badge = document.getElementById('backupSummaryBadge');
  if (!badge || !api.getBackupList) return;
  try {
    const res = await api.getBackupList();
    const snaps = extractSnapshotsFromResponse(res);
    if (!snaps.length) {
      badge.textContent = t('backupHistoryEmpty');
      badge.style.color = 'var(--mu)';
      badge.style.display = 'inline-block';
      return;
    }
    badge.textContent = t('backupSummaryCount', { count: snaps.length });
    badge.style.color = 'var(--green)';
    badge.style.display = 'inline-block';
  } catch {
    badge.textContent = '';
    badge.style.display = 'none';
  }
}

async function renderBackupHistoryList() {
  const listEl = document.getElementById('backupHistoryList');
  const healBanner = document.getElementById('backupAutoHealBanner');
  if (!listEl || !api.getBackupList) return;
  try {
    const res = await api.getBackupList();
    if (window.FuinBackupController?.renderBackupHistoryItems) {
      window.FuinBackupController.renderBackupHistoryItems({
        listEl,
        healBanner,
        res,
        lang: document.documentElement.lang,
        t,
        esc,
        onRestoreSnapshot: restoreSnapshotByFilename,
      });
      return;
    }
  } catch {
    listEl.innerHTML = `<div style="font-family:var(--mono);font-size:12px;color:var(--red);text-align:center;padding:16px;">${esc(t('toastError'))}</div>`;
  }
}

async function openBackupHistoryModal() {
  if (!master) { toast(t('toastLoginFirst')); return; }
  await renderBackupHistoryList();
  document.getElementById('backupHistoryOverlay')?.classList.add('open');
}

function closeBackupHistoryModal() {
  closeModal('backupHistoryOverlay');
}

async function handleCreateManualBackup() {
  if (!master) { toast(t('toastLoginFirst')); return; }
  try {
    const exists = await api.dataExists();
    if (!exists) {
      await persist();
    }
    if (api.createManualBackup) {
      const res = await api.createManualBackup();
      if (res?.ok) {
        toast(t('toastSnapshotCreated'));
        await refreshBackupSummaryBadge();
        await renderBackupHistoryList();
        document.getElementById('backupHistoryOverlay')?.classList.add('open');
      } else {
        toast(t('toastError'));
      }
    }
  } catch (err) {
    toast(t('toastError') + ': ' + (err?.message || err));
  }
}

async function restoreSnapshotByFilename(filename) {
  if (!master) { toast(t('toastLoginFirst')); return; }
  if (!confirm(t('confirmRestoreSnapshot'))) return;
  try {
    const res = await api.restoreBackupSnapshot(filename);
    if (!res?.ok) {
      toast(t('toastError') + ': ' + (res?.error || ''));
      return;
    }
    const raw = res.ciphertext || await api.loadData();
    if (raw) {
      try {
        const parsed = await api.decrypt(raw, master);
        const list = (parsed && parsed.type === 'fuin/vault')
          ? (parsed.entries || [])
          : (Array.isArray(parsed) ? parsed : (parsed?.entries || []));
        const seenIds = new Set();
        entries = await Promise.all(list.map(async e => {
          let id = e.id;
          while (seenIds.has(id) || !id) id = crypto.randomUUID();
          seenIds.add(id);
          return hydrateEntryMemory(e, id);
        }));
        closeBackupHistoryModal();
        renderList();
        renderCategoryNav();
        await refreshBackupSummaryBadge();
        toast(t('toastSnapshotRestored'));
      } catch {
        // Yedek farklı bir Ana Şifre ile şifrelenmişse kasayı kilitleyip o şifreyle açmasını sağla
        closeBackupHistoryModal();
        lock();
        toast(t('toastSnapshotRestored'));
      }
    }
  } catch (err) {
    toast(t('toastError') + ': ' + (err?.message || err));
  }
}

// ── SIFIRLAMA (giriş ekranından — tüm verileri sil) ───────────────
function openHardReset() {
  document.getElementById('hardResetOverlay').classList.add('open');
  document.getElementById('hardResetInp').value='';
  document.getElementById('hardResetMsg').style.display='none';
}
function closeHardReset() { closeModal('hardResetOverlay'); }
async function confirmHardReset() {
  const val=document.getElementById('hardResetInp').value.trim();
  const rWord = t('resetConfirmWord');
  if(val!==rWord) {
    const el=document.getElementById('hardResetMsg');
    el.style.display='block'; el.textContent=t('hardResetConfirmHint').replace('{word}', rWord);
    return;
  }
  const didReset = await api.fullReset(); // native OS onayı sonrası fuin.enc + fuin.recovery + fuin.master.enc hepsini siler
  if (!didReset) return;
  clearRecoveryKitEnvelope();
  closeHardReset();
  toast(t('toastAppReset'));
}

// ── HEALTH ────────────────────────────────────────────────────────
async function computeVaultHealth() {
  const activeEntries = entries.filter(e => !e.isDeleted);
  const loginEntries = activeEntries.filter(e => (e.type || 'login') === 'login');
  const decryptedPws = await Promise.all(loginEntries.map(e => memDecrypt(e.password)));
  const scores = await Promise.all(loginEntries.map(async (e, i) => {
    if (e.password && typeof e.password === 'object') {
      const cached = _pwScoreCache.get(e.password);
      if (typeof cached === 'number') return cached;
      const computed = await getScore(await memDecrypt(e.password));
      _pwScoreCache.set(e.password, computed);
      return computed;
    }
    return await getScore(decryptedPws[i]);
  }));

  const scoreMap = new Map();
  loginEntries.forEach((e, i) => {
    scoreMap.set(e.id, scores[i]);
  });

  const weak = loginEntries.filter((_, i) => scores[i] <= 1);
  const medium = loginEntries.filter((_, i) => scores[i] === 2);
  const strong = loginEntries.filter((_, i) => scores[i] >= 3);
  const pwHashes = await Promise.all(decryptedPws.map(pw => (pw ? sha1hex(pw) : Promise.resolve(''))));
  const pwMap = Object.create(null);
  loginEntries.forEach((e, i) => {
    if (pwHashes[i]) (pwMap[pwHashes[i]] = pwMap[pwHashes[i]] || []).push(e);
  });
  const dupGroups = Object.values(pwMap).filter(v => v.length > 1);
  const dups = dupGroups.flat();
  const dupPeersById = new Map();
  dupGroups.forEach(group => {
    group.forEach(entry => {
      const peers = group
        .filter(other => other.id !== entry.id)
        .map(other => other.site || other.username || '—');
      dupPeersById.set(entry.id, peers);
    });
  });

  const httpItems = activeEntries.filter(e => e.url && typeof e.url === 'string' && /^http:\/\//i.test(e.url.trim()));
  const mfaCount = activeEntries.filter(e => e.totp || e.type === 'passkey').length;
  const uniqueIssueIds = new Set([...weak, ...dups, ...httpItems].map(x => x.id));
  const healthScore = loginEntries.length === 0
    ? 100
    : Math.max(35, Math.min(100, 100 - weak.length * 10 - dups.length * 6 - httpItems.length * 6));

  _latestHealthMetrics = {
    score: healthScore,
    issueCount: uniqueIssueIds.size,
    weakCount: weak.length,
    dupCount: dups.length,
    httpCount: httpItems.length,
    loginCount: loginEntries.length,
  };

  return {
    activeEntries,
    loginEntries,
    scores,
    scoreMap,
    weak,
    medium,
    strong,
    dupGroups,
    dups,
    dupPeersById,
    httpItems,
    mfaCount,
    uniqueIssueIds,
    healthScore,
  };
}

async function renderHealth() {
  const {
    activeEntries,
    loginEntries,
    weak,
    medium,
    strong,
    dupGroups,
    dups,
    dupPeersById,
    httpItems,
    mfaCount,
    uniqueIssueIds,
    healthScore,
  } = await computeVaultHealth();

  window.FuinAtelierInspector?.syncHealthMetrics?.(_latestHealthMetrics);

  if (document.body.classList.contains('layout-atelier')) {
    document.getElementById('healthGrid').innerHTML = `
      <div class="kpi-card">
        <div class="kpi-label">${esc(t('sideHealthTitle'))}</div>
        <div class="kpi-val ${healthScore >= 85 ? 'sage' : 'amber'}">${healthScore}%</div>
        <div class="kpi-sub">${esc(t('healthKpiScoreSub', { n: activeEntries.length }))}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">${esc(t('healthKpiFlagged'))}</div>
        <div class="kpi-val ${uniqueIssueIds.size > 0 ? 'amber' : 'sage'}">${uniqueIssueIds.size}</div>
        <div class="kpi-sub">${esc(t('healthKpiFlaggedSub', { w: weak.length, r: dups.length, h: httpItems.length }))}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">${esc(t('healthKpiMfa'))}</div>
        <div class="kpi-val sage">${mfaCount}</div>
        <div class="kpi-sub">${esc(t('healthKpiMfaSub'))}</div>
      </div>
    `;

    const issueRows = [];
    weak.forEach(e => issueRows.push({
      entry: e,
      badge: `<span class="atelier-pill pill-red">${esc(t('pillWeak'))}</span>`,
      desc: esc(t('healthIssueWeakDesc')),
    }));
    dups.forEach(e => {
      const peers = dupPeersById.get(e.id) || [];
      let desc = t('healthIssueReusedDesc');
      if (peers.length > 0) {
        const shown = peers.slice(0, 3).join(', ');
        const peersText = peers.length > 3 ? `${shown} +${peers.length - 3}` : shown;
        desc = t('healthIssueReusedWith', { peers: peersText });
      }
      issueRows.push({
        entry: e,
        badge: `<span class="atelier-pill pill-amber">${esc(t('pillReused'))}</span>`,
        desc: esc(desc),
      });
    });
    httpItems.forEach(e => issueRows.push({
      entry: e,
      badge: '<span class="atelier-pill pill-red">HTTP</span>',
      desc: `${esc(e.url)} — ${esc(t('healthIssueHttpDesc'))}`,
    }));

    document.getElementById('healthDetails').innerHTML = `
      <div class="atelier-card">
        <div class="atelier-card-head">
          <span class="atelier-card-title">${esc(t('healthIssuesHeader', { n: issueRows.length }))}</span>
          <span style="font-size:12px;color:var(--mu);">${esc(t('healthIssuesHint'))}</span>
        </div>
        ${issueRows.length ? issueRows.map(row => `
          <div class="issue-row">
            <div class="issue-info">
              <div class="issue-title">
                <span>${esc(row.entry.site || '—')}</span>
                ${row.badge}
              </div>
              <div class="issue-desc">${row.desc}</div>
            </div>
            <div class="kv-actions">
              <button type="button" class="mini-btn" data-action="inspect-entry" data-val="${esc(row.entry.id)}">${esc(t('healthBtnInspect'))}</button>
              <button type="button" class="mini-btn primary" data-action="edit-pw" data-val="${esc(row.entry.id)}">${esc(t('btnEdit'))}</button>
            </div>
          </div>
        `).join('') : `
          <div style="padding:24px;text-align:center;color:var(--ac);font-size:13.5px;font-weight:500;">
            ${esc(t('healthNoIssues'))}
          </div>
        `}
      </div>
    `;
    return;
  }

  document.getElementById('healthGrid').innerHTML=`
    <div class="h-card"><div class="h-num red">${weak.length}</div><div class="h-label">${t('healthWeak')}</div></div>
    <div class="h-card"><div class="h-num amber">${medium.length}</div><div class="h-label">${t('healthMedium')}</div></div>
    <div class="h-card"><div class="h-num green">${strong.length}</div><div class="h-label">${t('healthStrong')}</div></div>
    <div class="h-card"><div class="h-num amber">${dups.length}</div><div class="h-label">${t('healthDup')}</div></div>
    <div class="h-card"><div class="h-num green">${loginEntries.filter(e=>e.totp).length}</div><div class="h-label">${t('health2FA')}</div></div>
    <div class="h-card"><div class="h-num" style="color:var(--ac2)">${entries.filter(e=>!e.isDeleted).length}</div><div class="h-label">${t('healthTotal')}</div></div>
  `;

  let html='';
  if(weak.length){
    html+=`<div class="h-section-title">${t('healthWeakSection')}</div>`;
    html+=weak.map(e=>`<div class="h-item"><div class="h-dot red"></div><span>${esc(e.site)}</span><span style="margin-left:auto;font-size:11px;color:var(--mu)">${esc(e.username)}</span></div>`).join('');
  }
  if(dupGroups.length){
    html+=`<div class="h-section-title">${t('healthDupSection')}</div>`;
    html+=dupGroups.map(g=>g.map(e=>`<div class="h-item"><div class="h-dot amber"></div><span>${esc(e.site)}</span><span style="margin-left:auto;font-size:11px;color:var(--mu)">${t('healthDupTag')}</span></div>`).join('')).join('');
  }
  if(!weak.length&&!dupGroups.length) html=`<div style="font-family:var(--mono);font-size:13px;color:var(--mu);padding:20px 0">${t('healthNoIssues')}</div>`;
  document.getElementById('healthDetails').innerHTML=html;
}

// ── HIBP ──────────────────────────────────────────────────────────
async function checkPwned(pw) {
  if (window.FuinHealthScanner && typeof window.FuinHealthScanner.checkPwned === 'function') {
    return window.FuinHealthScanner.checkPwned(pw, sha1hex);
  }
  const h = String(await sha1hex(pw)).toUpperCase();
  const pre = h.slice(0, 5), suf = h.slice(5);
  if (!/^[0-9A-F]{5}$/.test(pre)) return -1;
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => { try { controller.abort(); } catch {} }, 8000) : null;
  try {
    const r = await fetch(`https://api.pwnedpasswords.com/range/${pre}`, {
      cache: 'no-store',
      redirect: 'error',
      headers: { 'Add-Padding': 'true' },
      signal: controller ? controller.signal : undefined
    });
    if (!r.ok) return -1;
    if (r.url && !r.url.startsWith('https://api.pwnedpasswords.com/')) return -1;
    const text = await r.text();
    if (typeof text !== 'string' || text.length > 262144) return -1;
    for (const line of text.split('\n')) {
      const [hh, c] = line.trim().split(':');
      if (hh === suf) {
        const parsed = parseInt(c, 10);
        return Number.isFinite(parsed) && parsed >= 0 ? parsed : -1;
      }
    }
    return 0;
  } catch { return -1; }
  finally { if (timer) clearTimeout(timer); }
}

async function runHIBPScan() {
  const scanTargets = entries.filter(e => e && !e.isDeleted && !e.deletedAt && (!e.type || e.type === 'login') && e.password);
  if(!scanTargets.length){toast(t('hibpNoEntries'));return;}
  const btn=document.getElementById('scanBtn');
  btn.disabled=true; btn.textContent=t('healthScanning');
  const el=document.getElementById('hibpResults');
  el.innerHTML=`<div style="margin-bottom:14px"><div class="scan-bar-wrap"><div class="scan-bar" id="scanBar" style="width:0%"></div></div><div class="scan-status" id="scanSt">0 / ${scanTargets.length}</div></div>`;
  const breached=[],errors=[];
  for(let i=0;i<scanTargets.length;i++){
    if (!master || !sessionKey) return;
    const e=scanTargets[i];
    const sb=document.getElementById('scanBar');
    const ss=document.getElementById('scanSt');
    if(sb)sb.style.width=Math.round(i/scanTargets.length*100)+'%';
    if(ss)ss.textContent=`${i+1} / ${scanTargets.length} — ${esc(e.site)}`;
    const decPw=await memDecrypt(e.password);
    const c=await checkPwned(decPw);
    if(c>0)breached.push({...e,count:c});
    else if(c<0)errors.push(e);
    await new Promise(r=>setTimeout(r,80));
  }
  let html='<div style="margin-bottom:14px">';
  if(!breached.length&&!errors.length){
    html+=`<div class="h-item" style="border-color:rgba(61,107,79,.3)"><div class="h-dot" style="background:var(--green)"></div><span>${t('hibpAllClean')}</span></div>`;
  } else {
    if(breached.length){
      breached.sort((a,b)=>b.count-a.count);
      html+=`<div class="h-section-title">${t('hibpBreachedSection')} (${breached.length})</div>`;
      breached.forEach(e=>{html+=`<div class="breach-row"><div class="h-dot red"></div><div style="flex:1"><div class="breach-site">${esc(e.site)}</div><div class="breach-user">${esc(e.username)}</div></div><div class="breach-count">${e.count.toLocaleString(document.documentElement.lang==='en'?'en-US':'tr-TR')}${t('hibpBreachedCount')}</div><button class="act-btn" style="opacity:1" data-action="edit-pw" data-val="${esc(e.id)}" title="${t('hibpChangeBtn')}">✎</button></div>`;});
    }
    if(errors.length) html+=`<div style="font-family:var(--mono);font-size:11px;color:var(--mu);margin-top:8px">⚠ ${errors.length} ${t('hibpCheckFailed')}</div>`;
  }
  html+='</div>';
  el.innerHTML=html;
  btn.disabled=false; btn.textContent=t('healthScanBtnAgain');
  toast(breached.length?`${breached.length} ${t('hibpFoundToast')}`:t('hibpCleanToast'));
}

// ── AIR-GAP SYNC (V2 FULL VAULT SNAPSHOT ONLY) ────────────────────
async function openSyncWindow() {
  if (!master) { toast(t('toastLoginFirst')); return; }
  if (!entries || entries.length === 0) { toast(t('toastNoDataToSync')); return; }

  // Invariant (SEC-CRIT-01 / INV-29): Sync V2 is strictly a FULL VAULT SNAPSHOT ONLY.
  // Partial datasets or single entries must never be transmitted.
  const syncList = entries;

  const generateWithPassword = async (syncPassword) => {
    // Show sync overlay with preparing spinner immediately
    const syncOverlay = document.getElementById('syncOverlay');
    const preparingOverlay = document.getElementById('preparingOverlay');
    const preparingText = document.getElementById('preparingText');
    const spin = document.querySelector('.qr-preparing .spin');
    if (preparingText) {
      preparingText.textContent = t('syncPreparing');
      preparingText.style.color = '';
    }
    if (spin) spin.style.display = 'block';
    if (preparingOverlay) preparingOverlay.style.display = 'flex';
    if (syncOverlay) syncOverlay.classList.add('open');

    toast(t('toastSyncOpening'));
    try {
      // Ensure latest vault state is securely committed to storage and authoritative binding is synchronized
      await persist();
      const exportSyncList = await Promise.all(
        syncList.map(serializeEntryPlain)
      );

      const ok = await api.openSyncWindowV2(syncPassword, exportSyncList);
      if (ok) {
        localStorage.setItem('fuin-last-sync', Date.now().toString());
      }
    } catch(e) {
      toast(t('toastSyncFailed') + e.message);
      if (preparingText) {
        preparingText.textContent = t('syncErrorPrefix') + e.message;
        preparingText.style.color = 'var(--red)';
      }
      if (spin) spin.style.display = 'none';
    }
  };

  // If a paired device exists, directly generate Air-Gap QR using paired key without asking for any password!
  try {
    const pairedDevices = (api.getPairedDevices) ? await api.getPairedDevices() : [];
    if (Array.isArray(pairedDevices) && pairedDevices.length > 0) {
      await generateWithPassword('__PAIRED_DEVICE__');
      return;
    }
  } catch (err) {
    console.warn('[openSyncWindow] Could not check paired devices:', err);
  }

  // ── V2 PATH (Fallback for unpaired devices): Request Sync Password
  const overlaySyncPass = document.getElementById('overlaySyncPass');
  const inputSyncPass = document.getElementById('syncPasswordInput');
  inputSyncPass.type = 'password';
  inputSyncPass.value = '';
  overlaySyncPass.style.display = 'flex';
  inputSyncPass.focus();
  
  const cleanup = () => {
    overlaySyncPass.style.display = 'none';
    inputSyncPass.value = '';
    inputSyncPass.type = 'password';
  };

  document.getElementById('btnCloseSyncPass').onclick = cleanup;
  document.getElementById('btnCancelSyncPass').onclick = cleanup;
  const btnEyeSyncPass = document.getElementById('btnEyeSyncPass');
  if (btnEyeSyncPass) {
    btnEyeSyncPass.onclick = () => toggleEye('syncPasswordInput');
  }

  const pairedSection = document.getElementById('syncPassPairedSection');
  const btnSyncPassUsePaired = document.getElementById('btnSyncPassUsePaired');
  const pairedDeviceName = document.getElementById('syncPassPairedDeviceName');
  if (pairedSection) {
    let pairedList = [];
    try {
      pairedList = (api.getPairedDevices) ? await api.getPairedDevices() : [];
    } catch {}
    if (Array.isArray(pairedList) && pairedList.length > 0) {
      pairedSection.style.display = 'block';
      if (pairedDeviceName) {
        pairedDeviceName.textContent = `${pairedList[0].deviceName || t('deviceMobileDefault')} (${pairedList[0].keyPreview || ''})`;
      }
      if (btnSyncPassUsePaired) {
        btnSyncPassUsePaired.onclick = async () => {
          cleanup();
          await generateWithPassword('__PAIRED_DEVICE__');
        };
      }
    } else {
      pairedSection.style.display = 'none';
    }
  }

  inputSyncPass.onkeydown = (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      document.getElementById('btnConfirmSyncPass').click();
    } else if (e.key === 'Escape') {
      e.preventDefault();
      cleanup();
    }
  };

  document.getElementById('btnConfirmSyncPass').onclick = async () => {
    const syncPassword = inputSyncPass.value;
    if (!syncPassword || syncPassword.trim().length === 0) {
      toast(t('toastSyncPassRequired'));
      inputSyncPass.focus();
      return;
    }
    if (syncPassword.trim().length < 10) {
      toast(t('toastSyncPassMinLength'));
      inputSyncPass.focus();
      return;
    }
    cleanup();
    await generateWithPassword(syncPassword.trim());
  };
}

// ── HYBRID SYNC: LAN & AIR-GAP ROUTING (R1, R2, R4) ────────────────
let lanSyncCountdownTimer = null;

async function handleSyncClick() {
  if (!master) { toast(t('toastLoginFirst')); return; }
  startLanSyncFlow();
}

async function startLanSyncFlow() {
  if (!master) { toast(t('toastLoginFirst')); return; }

  const overlay = document.getElementById('lanSyncOverlay');
  const statusText = document.getElementById('lanSyncStatusText');
  const timerText = document.getElementById('lanSyncTimer');
  const addrText = document.getElementById('lanSyncAddresses');

  if (statusText) statusText.textContent = t('lanSyncWaiting');
  if (timerText) timerText.textContent = `${t('lanSyncTimer')}120s`;
  if (addrText) addrText.textContent = t('syncStatusPreparing');
  if (overlay) overlay.classList.add('open');

  try {
    if (entries && entries.length > 0) {
      await persist();
    }
    const exportSyncList = Array.isArray(entries) && entries.length > 0 ? await Promise.all(
      entries.map(serializeEntryPlain)
    ) : [];

    const res = await api.startLanSync(exportSyncList);
    if (addrText) {
      addrText.textContent = (res.addresses && res.addresses.length > 0)
        ? res.addresses.map(a => `${a}:${res.port}`).join('  |  ')
        : `127.0.0.1:${res.port || 8765}`;
    }

    let remaining = res.timeoutSec || 120;
    if (lanSyncCountdownTimer) clearInterval(lanSyncCountdownTimer);
    lanSyncCountdownTimer = setInterval(() => {
      remaining--;
      if (timerText) timerText.textContent = `${t('lanSyncTimer')}${remaining}s`;
      if (remaining <= 0) {
        clearInterval(lanSyncCountdownTimer);
        lanSyncCountdownTimer = null;
      }
    }, 1000);
  } catch (err) {
    if (lanSyncCountdownTimer) {
      clearInterval(lanSyncCountdownTimer);
      lanSyncCountdownTimer = null;
    }
    if (overlay) overlay.classList.remove('open');
    if (api.stopLanSync) await api.stopLanSync();
    toast(t('toastSyncFailed') + err.message);
  }
}

function updateSyncModeUI() {
  window.FuinLanSyncUI.updateSyncModeUI(t);
}

async function setSyncMode() {
  try {
    localStorage.setItem('fuin-sync-mode', 'lan');
    if (api.setSyncMode) {
      await api.setSyncMode('lan');
    }
    updateSyncModeUI();
  } catch (e) {
    console.error('setSyncMode error:', e);
  }
}

async function loadSyncSettings() {
  localStorage.setItem('fuin-sync-mode', 'lan');
  if (api.setSyncMode) {
    try { await api.setSyncMode('lan'); } catch {}
  }
  updateSyncModeUI();
  await refreshPairedDevicesList();
}

async function refreshPairedDevicesList() {
  await window.FuinLanSyncUI.renderPairedDevicesList({
    api,
    t,
    esc,
    onRevoke: (devId) => window.revokePairedDevice(devId),
  });
}

window.revokePairedDevice = async function(deviceId) {
  if (!confirm(t('confirmRevokeDevice'))) return;
  if (!api.revokePairedDevice) return;
  try {
    await api.revokePairedDevice(deviceId);
    toast(t('toastDeviceRevoked'));
    await refreshPairedDevicesList();
  } catch (err) {
    toast(t('toastError') + ': ' + (err.message || ''));
  }
};

async function openPairingModal() {
  if (!master) { toast(t('toastLoginFirst')); return; }
  if (!api.generatePairingQR) return;

  try {
    if (entries && entries.length > 0) {
      await persist();
    }
    const exportSyncList = Array.isArray(entries) && entries.length > 0 ? await Promise.all(
      entries.map(serializeEntryPlain)
    ) : [];

    const res = await api.startLanSync(exportSyncList);
    const payload = await api.generatePairingQR({ port: res.port });
    window.FuinLanSyncUI.renderPairingQRToCanvas(JSON.stringify(payload));

    const infoEl = document.getElementById('pairDeviceInfo');
    if (infoEl) {
      infoEl.textContent = `${t('pairDeviceLabel')}: ${payload.deviceId} · Port: ${payload.port}`;
    }

    document.getElementById('pairOverlay')?.classList.add('open');
  } catch (err) {
    if (api.stopLanSync) await api.stopLanSync();
    toast(t('toastSyncFailed') + err.message);
  }
}

// ── IMPORT / EXPORT ───────────────────────────────────────────────
async function exportEncryptedBackup() {
  if (!master) { toast(t('toastLoginFirst')); return; }
  try {
    const exportEntries = await Promise.all(entries.map(serializeEntryPlain));
    const payload = {
      type: 'fuin/vault',
      exportedAt: Date.now(),
      categories: [],
      entries: exportEntries
    };
    const ciphertext = await api.encrypt(payload, master);
    const content = window.FuinBackupController?.buildEncryptedBackupEnvelope
      ? window.FuinBackupController.buildEncryptedBackupEnvelope(ciphertext)
      : JSON.stringify({ format: 'fuin-encrypted-backup', version: 1, exportedAt: Date.now(), ciphertext }, null, 2);
    const datePart = new Date().toISOString().slice(0, 10);
    const ok = await api.exportFile({
      content,
      defaultName: `fuin-kasa-${datePart}.fuin`,
      filters: [{ name: 'Fuin Encrypted Backup', extensions: ['fuin', 'bak', 'enc'] }]
    });
    if (ok) toast(t('toastEncBackupExported'));
  } catch (err) {
    toast(t('toastError') + ': ' + (err?.message || err));
  }
}

async function importEncryptedBackup() {
  if (!master) { toast(t('toastLoginFirst')); return; }
  const raw = await api.importFile({
    filters: [{ name: 'Fuin Encrypted Backup', extensions: ['fuin', 'bak', 'enc', 'json'] }]
  });
  if (!raw) return;
  let ciphertext = '';
  let kdf = null;
  try {
    if (window.FuinBackupController?.extractBackupMetadataFromFuinFile) {
      ({ ciphertext, kdf } = window.FuinBackupController.extractBackupMetadataFromFuinFile(raw));
    } else {
      ciphertext = window.FuinBackupController.extractCiphertextFromFuinFile(raw);
    }
  } catch {
    toast(t('toastInvalidFile') + ' (.fuin)');
    return;
  }

  const decryptWithKdf = (pw) => {
    if (typeof api.decryptBackup === 'function') {
      return api.decryptBackup(ciphertext, pw, kdf);
    }
    return api.decrypt(ciphertext, pw);
  };

  const applyDecryptedVault = async (parsed) => {
    const importers = window.FuinImporters || (typeof FuinImporters !== 'undefined' ? FuinImporters : null);
    let list;
    let meta = {};
    if (importers && typeof importers.importJSON === 'function') {
      const res = importers.importJSON(parsed);
      list = res.entries || [];
      meta = res;
    } else {
      list = (parsed && parsed.type === 'fuin/vault')
        ? (parsed.entries || [])
        : (Array.isArray(parsed) ? parsed : (parsed?.entries || []));
    }
    await processImportedEntries(list, 'Fuin (.fuin)', meta);
    toast(t('toastEncBackupRestored'));
  };

  try {
    const parsed = await decryptWithKdf(master);
    await applyDecryptedVault(parsed);
  } catch {
    // Mevcut ana şifre ile çözülemediyse yedeğin oluşturulduğu şifreyi sor
    repromptCustomVerifier = async (val, msgEl, inpEl) => {
      if (!val) return false;
      try {
        const parsed = await decryptWithKdf(val);
        await applyDecryptedVault(parsed);
        return true;
      } catch {
        if (msgEl) {
          msgEl.textContent = t('repromptWrongPw');
          msgEl.style.display = 'block';
        }
        if (inpEl) {
          inpEl.select();
          inpEl.focus();
        }
        return false;
      }
    };
    const overlay = document.getElementById('repromptOverlay');
    const inp = document.getElementById('repromptPwInp');
    const msg = document.getElementById('repromptMsg');
    if (inp) { inp.value = ''; inp.type = 'password'; }
    if (msg) {
      msg.textContent = t('promptEncBackupPassword');
      msg.style.display = 'block';
    }
    overlay?.classList.add('open');
    setTimeout(() => inp?.focus(), 80);
  }
}

async function exportKdbx() {
  if (!master) { toast(t('toastLoginFirst')); return; }
  try {
    const exportEntries = await Promise.all(entries.map(serializeEntryPlain));
    const datePart = new Date().toISOString().slice(0, 10);
    const res = await api.exportKdbxFile({
      entries: exportEntries,
      password: master,
      defaultName: `fuin-kasa-${datePart}.kdbx`
    });
    if (res && res.ok) toast(t('toastKdbxExported'));
  } catch (err) {
    toast(t('toastError') + ': ' + (err?.message || err));
  }
}

async function importKdbx() {
  if (!master) { toast(t('toastLoginFirst')); return; }
  const sel = await api.selectKdbxImportFile();
  if (!sel || !sel.ok) {
    if (sel && !sel.canceled && sel.error) {
      toast(t('toastInvalidFile') + ' (.kdbx)');
    }
    return;
  }

  repromptCancelAction = () => {
    api.clearPendingKdbxImport?.();
  };
  repromptCustomVerifier = async (val, msgEl, inpEl) => {
    if (!val) return false;
    try {
      const res = await api.decryptSelectedKdbx(val);
      if (res && res.ok) {
        await processImportedEntries(res.entries || [], 'KeePass (.kdbx)', { format: 'kdbx' });
        toast(t('toastKdbxImported'));
        return true;
      }
      if (msgEl) {
        msgEl.textContent = res?.error === 'unsupported-version'
          ? t('kdbxUnsupportedVersion')
          : t('kdbxWrongPassword');
        msgEl.style.display = 'block';
      }
      if (inpEl) {
        inpEl.select();
        inpEl.focus();
      }
      return false;
    } catch {
      if (msgEl) {
        msgEl.textContent = t('kdbxWrongPassword');
        msgEl.style.display = 'block';
      }
      if (inpEl) {
        inpEl.select();
        inpEl.focus();
      }
      return false;
    }
  };

  const overlay = document.getElementById('repromptOverlay');
  const inp = document.getElementById('repromptPwInp');
  const msg = document.getElementById('repromptMsg');
  if (inp) { inp.value = ''; inp.type = 'password'; }
  if (msg) {
    msg.textContent = t('promptKdbxPassword', { file: sel.fileName || '.kdbx' });
    msg.style.display = 'block';
  }
  overlay?.classList.add('open');
  setTimeout(() => inp?.focus(), 80);
}

async function exportJSON() {
  if (!master) { toast(t('toastLoginFirst')); return; }
  if(!confirm(t('confirmPlaintextExport'))) return;
  const exportEntries = await Promise.all(entries.map(serializeEntryPlain));
  const payload = { type: 'fuin/vault', categories: [], entries: exportEntries };
  const c=JSON.stringify(payload,null,2);
  await api.exportFile({content:c,defaultName:'fuin-yedek.json',filters:[{name:'JSON',extensions:['json']}]});
  toast(t('toastJsonExported'));
}
async function exportCSV() {
  if (!master) { toast(t('toastLoginFirst')); return; }
  if(!confirm(t('confirmPlaintextExport'))) return;
  const exportEntries = await Promise.all(entries.map(serializeEntryPlain));
  const content = window.FuinBackupController?.buildPlaintextCsv
    ? window.FuinBackupController.buildPlaintextCsv(exportEntries)
    : ['site,category,username,password,url,note', ...exportEntries.map(e=>[e.site,e.category||'Diğer',e.username,e.password,e.url||'',e.note||''].map(v=>`"${(v||'').replace(/"/g,'""')}"`).join(','))].join('\n');
  await api.exportFile({content,defaultName:'fuin-yedek.csv',filters:[{name:'CSV',extensions:['csv']}]});
  toast(t('toastCsvExported'));
}
// ── İçe Aktarım İşleyicileri (FuinImporters Servisi ile) ───────────
function isSameImportedEntry(candidate, existing) {
  if (!existing || existing.isDeleted) return false;
  const cType = candidate.type || 'login';
  const eType = existing.type || 'login';
  if (cType !== eType) return false;
  if (cType === 'ssh_key') {
    if (existing.sshFingerprint && candidate.sshFingerprint && existing.sshFingerprint === candidate.sshFingerprint) return true;
    if (existing.sshPublicKey && candidate.sshPublicKey && existing.sshPublicKey === candidate.sshPublicKey) return true;
  }
  if (cType === 'passkey') {
    if (existing.passkeyCredentialId && candidate.passkeyCredentialId && existing.passkeyCredentialId === candidate.passkeyCredentialId) return true;
    return (existing.passkeyRpId || '') === (candidate.passkeyRpId || '') &&
      (existing.passkeyUserName || '') === (candidate.passkeyUserName || '');
  }
  const sameTitle = (existing.site === candidate.site || existing.title === candidate.site);
  if (!sameTitle) return false;
  if (cType === 'card') {
    const eNum = String(existing.cardNumber || '').replace(/[\s-]/g, '');
    const cNum = String(candidate.cardNumber || '').replace(/[\s-]/g, '');
    return eNum === cNum && (existing.cardholderName || '') === (candidate.cardholderName || '');
  }
  if (cType === 'note') {
    const eNote = existing.secureNote != null ? String(existing.secureNote) : String(existing.note || existing.notes || '');
    const cNote = candidate.secureNote != null ? String(candidate.secureNote) : String(candidate.note || candidate.notes || '');
    return eNote === cNote;
  }
  return (existing.username || '') === (candidate.username || '') &&
    (existing.password || '') === (candidate.password || '');
}

async function processImportedEntries(imported, label, meta = {}) {
  if (meta.format === 'unknown' && (!Array.isArray(imported) || imported.length === 0)) {
    toast(meta.totalRows > 0 ? t('toastImportInvalidColumns') : t('toastEmptyFile'));
    return;
  }
  if (!Array.isArray(imported) || imported.length === 0) {
    toast((meta.totalRows > 0 || meta.skippedCount > 0) ? t('toastImportDuplicatesOnly') : t('toastEmptyFile'));
    return;
  }
  const currentDecrypted = await Promise.all(
    entries.map(e => serializeEntryPlain(e))
  );

  let newEntries = imported.filter(x =>
    x && x.site && (x.password || x.type === 'note' || x.type === 'card' || x.type === 'ssh_key' || x.type === 'passkey') &&
    !currentDecrypted.some(e => isSameImportedEntry(x, e))
  );

  if (newEntries.length === 0) {
    toast(t('toastImportDuplicatesOnly'));
    return;
  }

  const usedIds = new Set(entries.map(x => x && x.id).filter(Boolean));
  newEntries = await Promise.all(
    newEntries.map(e => {
      let safeId = e.id;
      while (!safeId || usedIds.has(safeId)) safeId = crypto.randomUUID();
      usedIds.add(safeId);
      return hydrateEntryMemory(e, safeId);
    })
  );

  entries = [...newEntries, ...entries];
  await persist();
  renderList();
  toast(`${label ? label + ' — ' : ''}${newEntries.length} ${t('toastEntriesAdded')}`);
}

async function importJSON() {
  if (!master) { toast(t('toastLoginFirst')); return; }
  const raw = await api.importFile({ filters: [{ name: 'JSON', extensions: ['json'] }] });
  if (!raw) return;
  try {
    const importers = window.FuinImporters || (typeof FuinImporters !== 'undefined' ? FuinImporters : null);
    const res = importers.importJSON(raw);
    const jsonFormatNames = { bitwarden: 'Bitwarden', proton: 'Proton Pass', fuin: 'Fuin' };
    await processImportedEntries(res.entries, jsonFormatNames[res.format] || 'Fuin', res);
  } catch (err) {
    toast(t('toastInvalidFile') + err.message);
  }
}

async function importCSV() {
  if (!master) { toast(t('toastLoginFirst')); return; }
  const raw = await api.importFile({ filters: [{ name: 'CSV', extensions: ['csv', 'txt'] }] });
  if (!raw) return;
  try {
    const importers = window.FuinImporters || (typeof FuinImporters !== 'undefined' ? FuinImporters : null);
    const res = importers.importCSV(raw);
    const formatNames = { bitwarden: 'Bitwarden', lastpass: 'LastPass', '1password': '1Password', proton: 'Proton Pass', chrome: 'Chrome/Edge', fuin: 'Fuin' };
    await processImportedEntries(res.entries, formatNames[res.format] || 'CSV', res);
  } catch (err) {
    toast(t('toastCsvUnreadable') + err.message);
  }
}

// ── HELPERS ───────────────────────────────────────────────────────
function setEyeIconSvg(btn, shown) {
  if (!btn) return;
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('width', '14');
  svg.setAttribute('height', '14');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  if (shown) {
    const p1 = document.createElementNS(ns, 'path');
    p1.setAttribute('d', 'M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24');
    const l1 = document.createElementNS(ns, 'line');
    l1.setAttribute('x1', '1'); l1.setAttribute('y1', '1');
    l1.setAttribute('x2', '23'); l1.setAttribute('y2', '23');
    svg.appendChild(p1);
    svg.appendChild(l1);
  } else {
    const p1 = document.createElementNS(ns, 'path');
    p1.setAttribute('d', 'M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z');
    const c1 = document.createElementNS(ns, 'circle');
    c1.setAttribute('cx', '12'); c1.setAttribute('cy', '12'); c1.setAttribute('r', '3');
    svg.appendChild(p1);
    svg.appendChild(c1);
  }
  btn.replaceChildren(svg);
}

function toggleEye(id) {
  const i = document.getElementById(id);
  if (!i) return;
  const isMasked = i.type === 'password';
  i.type = isMasked ? 'text' : 'password';
  const btn = document.getElementById('btnEyePw');
  if (btn && id === 'f-pw') {
    setEyeIconSvg(btn, isMasked);
    btn.style.color = isMasked ? 'var(--ac)' : '';
  }
}

function genPw(){
  document.getElementById('genOverlay').classList.add('open');
  generateAdvancedPw();
}

let _lastGenRes = null;

function renderGenStrengthUI(res) {
  if (!res) return;
  const pw = res.password;
  const score = res.score;

  const colors = ['var(--red)', '#e67e22', 'var(--amber)', '#5cb85c', 'var(--ac)'];
  const labels = getScoreLabels();
  const widths = ['20%', '40%', '60%', '80%', '100%'];

  const fill = document.getElementById('genStrengthFill');
  const label = document.getElementById('genStrengthLabel');
  if (fill && label) {
    if (!pw) {
      fill.style.width = '0%';
      fill.style.background = 'var(--red)';
      label.innerHTML = `<span>${esc(labels[0] || '...')}</span><span>0 bit</span>`;
      return;
    }
    const isEn = document.documentElement.lang === 'en';
    const crackText = isEn ? res.crackTime : res.crackTimeTr;
    const bitUnit = isEn ? 'bits' : 'bit';
    const tierText = labels[score] || '...';
    const metaText = `${Math.round(res.entropy || 0)} ${bitUnit} · ${t('strengthCrackTime')} ${crackText || ''}`;
    fill.style.width = widths[score] || '20%';
    fill.style.background = colors[score] || 'var(--red)';
    label.innerHTML = `<span style="color:${colors[score] || 'var(--mu)'}">${esc(tierText)}</span><span style="color:var(--mu);font-weight:500">${esc(metaText)}</span>`;
  }
}

function generateAdvancedPw() {
  const len = parseInt(document.getElementById('genLen').value) || 16;
  const useUpper = document.getElementById('genUpper').checked;
  const useLower = document.getElementById('genLower').checked;
  const useNum = document.getElementById('genNum').checked;
  const useSym = document.getElementById('genSym').checked;
  const exc = document.getElementById('genExc').checked;

  const res = PasswordGenerator.generatePassword({
    length: len,
    includeUpper: useUpper,
    includeLower: useLower,
    includeDigits: useNum,
    includeSymbols: useSym,
    excludeSimilar: exc
  });
  _lastGenRes = res;

  const hiddenGenInp = document.getElementById('genPwResult');
  if (hiddenGenInp) hiddenGenInp.value = res.password;
  renderSyntaxColoredPassword(document.getElementById('genPwDisplay'), res.password);
  renderGenStrengthUI(res);
}

function applyGeneratedPw() {
  const pw = document.getElementById('genPwResult').value;
  if (!pw) return;
  const inp=document.getElementById('f-pw');
  inp.value=pw; inp.type='text'; onPwInput();
  document.getElementById('genOverlay').classList.remove('open');
  toast(t('toastStrongPwGenerated'));
  setTimeout(()=>{inp.type='password';},2000);
}

function esc(s){return String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/'/g,'&#39;').replace(/"/g,'&quot;');}
function toLocaleUpper(s){const lang=(typeof document!=='undefined'&&document.documentElement&&document.documentElement.lang==='en')?'en-US':'tr-TR';return String(s==null?'':s).toLocaleUpperCase(lang);}

let toastT;
function toast(msg){
  clearTimeout(toastT);
  document.getElementById('toastMsg').textContent=msg;
  document.getElementById('toast').classList.add('show');
  toastT=setTimeout(()=>document.getElementById('toast').classList.remove('show'),3000);
}

document.addEventListener('keydown',e=>{
  if(e.key==='Escape'){
    if(document.getElementById('repromptOverlay')?.classList.contains('open'))cancelReprompt();
    if(pendingExtReveal)denyExtReveal();
    closeModal('addOverlay');closeModal('genOverlay');closeModal('pwHistoryOverlay');
    closeChangeMasterPwModal();
    document.getElementById('newCategoryOverlay')?.classList.remove('open');
    closeTOTP();closeForgot();closeHardReset();closeVerifyRecoveryModal();closeBackupHistoryModal();
    if(document.getElementById('pairOverlay')?.classList.contains('open')){
      document.getElementById('pairOverlay').classList.remove('open');
      if(api.stopLanSync) api.stopLanSync();
      refreshPairedDevicesList();
    }
    if(document.getElementById('lanSyncOverlay')?.classList.contains('open')){
      if(lanSyncCountdownTimer){ clearInterval(lanSyncCountdownTimer); lanSyncCountdownTimer = null; }
      document.getElementById('lanSyncOverlay').classList.remove('open');
      if(api.stopLanSync) api.stopLanSync();
    }
  }
  if((e.ctrlKey||e.metaKey)&&e.key==='n'){e.preventDefault();if(master)openAddModal();}
  if((e.ctrlKey||e.metaKey)&&(e.key==='k'||e.key==='K')){
    e.preventDefault();
    if(master){
      if(curView==='health'||curView==='io'||curView==='settings'||curView==='security'){
        setView('all', document.getElementById('nav-all'));
      }
      const sEl = document.getElementById('searchInp');
      if(sEl){ sEl.focus(); sEl.select(); }
    }
  }
  if((e.ctrlKey||e.metaKey)&&(e.key==='l'||e.key==='L')){e.preventDefault();if(master)lock();}
  if((e.key==='ArrowDown'||e.key==='ArrowUp')&&master&&!document.querySelector('.overlay.open')){
    const activeTag=(document.activeElement?.tagName||'').toLowerCase();
    if(activeTag!=='textarea'&&activeTag!=='select'&&curView!=='health'&&curView!=='io'&&curView!=='settings'&&curView!=='security'){
      const cards=Array.from(document.querySelectorAll('#pwList .pw-card'));
      if(cards.length){
        e.preventDefault();
        const curIdx=cards.findIndex(c=>c.classList.contains('active'));
        const nextIdx=e.key==='ArrowDown'
          ? (curIdx<0?0:Math.min(cards.length-1,curIdx+1))
          : (curIdx<0?0:Math.max(0,curIdx-1));
        const targetCard=cards[nextIdx];
        const targetId=targetCard?.getAttribute('data-id');
        if(targetId&&window.FuinAtelierInspector?.selectEntry){
          window.FuinAtelierInspector.selectEntry(targetId);
          targetCard.scrollIntoView({block:'nearest'});
        }
      }
    }
  }
});

// ── i18n.js tarafından dil değiştiğinde çağrılır — data-i18n
// özniteliğiyle kapsanmayan, JS içinde dinamik üretilen metinleri günceller
function refreshDynamicI18nLabels() {
  init();
  if (window.FuinWhatsNewController && typeof window.FuinWhatsNewController.onLanguageChanged === 'function') {
    window.FuinWhatsNewController.onLanguageChanged();
  }
  if (window.FuinRecoveryUI && typeof window.FuinRecoveryUI.onLanguageChanged === 'function') {
    window.FuinRecoveryUI.onLanguageChanged(t);
  }
  if (window.FuinLanSyncUI && typeof window.FuinLanSyncUI.onLanguageChanged === 'function') {
    window.FuinLanSyncUI.onLanguageChanged(t);
  }
  if (window.FuinSyncAnimation && typeof window.FuinSyncAnimation.onLanguageChanged === 'function') {
    window.FuinSyncAnimation.onLanguageChanged(t);
  }
  if (window.FuinUpdateManager && typeof window.FuinUpdateManager.onLanguageChanged === 'function') {
    window.FuinUpdateManager.onLanguageChanged(t);
  }
  if (window.FuinAtelierInspector && typeof window.FuinAtelierInspector.onLanguageChanged === 'function') {
    window.FuinAtelierInspector.onLanguageChanged();
  }
  if (!master) return; // kilit ekranındayken dinamik liste/kategori yok
  renderCategoryNav();
  if (curView === 'all' || curView === 'fav' || curView === 'trash') {
    const el = document.getElementById('viewTitle');
    if (el) el.textContent = curView === 'fav' ? t('viewTitleFav') : (curView === 'trash' ? t('viewTitleTrash') : t('viewTitleAll'));
  } else if (curView === 'type:login') {
    const el = document.getElementById('viewTitle');
    if (el) el.textContent = t('viewTitleLogins');
  } else if (curView === 'type:card') {
    const el = document.getElementById('viewTitle');
    if (el) el.textContent = t('viewTitleCards');
  } else if (curView === 'type:note') {
    const el = document.getElementById('viewTitle');
    if (el) el.textContent = t('viewTitleNotes');
  } else if (curView === 'type:ssh_key') {
    const el = document.getElementById('viewTitle');
    if (el) el.textContent = t('viewTitleSshKeys');
  } else if (curView === 'type:passkey') {
    const el = document.getElementById('viewTitle');
    if (el) el.textContent = t('viewTitlePasskeys');
  } else if (curView.startsWith('cat:')) {
    const el = document.getElementById('viewTitle');
    if (el) el.textContent = toLocaleUpper(catLabel(curView.slice(4)));
  }
  renderList();
  if (curView === 'settings') {
    refreshPairedDevicesList();
    updateExtStatusUI();
    refreshSshAgentSettingsUI().catch(() => {});
    refreshBackupSummaryBadge();
    checkRecoveryStatus();
    refreshSettingsCryptoSummary();
    getLocalAppVersion().then(ver => {
      const sub = document.getElementById('sysUpdateCheckSub');
      if (sub) sub.textContent = `${t('sysUpdateCheckSub')} ${t('sysUpdateCurrent', { v: normalizeVersion(ver) })}`;
    });
  } else if (curView === 'security') {
    renderSecurity();
  } else if (curView === 'health') {
    renderHealth();
  }
  if (typeof setModalType === 'function') {
    setModalType(currentModalType);
  }
  if (document.getElementById('addOverlay')?.classList.contains('open')) {
    const addModalTitle = document.getElementById('addModalTitle');
    if (addModalTitle) addModalTitle.textContent = editId ? t('modalEditEntry') : t('modalNewEntry');
    const labelEl = document.getElementById('pwHistoryBtnLabel');
    if (labelEl && editId) {
      const e = entries.find(x => x.id === editId);
      const histCount = e && e.history && Array.isArray(e.history) ? e.history.length : 0;
      labelEl.textContent = `${t('btnPwHistory')} (${histCount})`;
    }
  }
  if (document.getElementById('genOverlay')?.classList.contains('open') && _lastGenRes) {
    renderGenStrengthUI(_lastGenRes);
  }
  if (document.getElementById('backupHistoryOverlay')?.classList.contains('open')) {
    renderBackupHistoryList();
  }
  const mode = localStorage.getItem('fuin-sync-mode') || 'lan';
  updateSyncModeUI(mode);
}

// ── UPDATES ────────────────────────────────────────────────────────
function normalizeVersion(v) {
  return window.FuinUpdateManager ? window.FuinUpdateManager.normalizeVersion(v) : String(v || '').trim().replace(/^v/i, '');
}

function isNewerVersion(latest, current) {
  return window.FuinUpdateManager ? window.FuinUpdateManager.isNewerVersion(latest, current) : false;
}

async function getLocalAppVersion() {
  return window.FuinUpdateManager ? window.FuinUpdateManager.getLocalAppVersion() : '1.0.0-beta.17';
}

async function silentCheckForUpdates() {
  if (window.FuinUpdateManager) return window.FuinUpdateManager.silentCheckForUpdates();
}

async function checkForUpdates() {
  if (window.FuinUpdateManager) return window.FuinUpdateManager.checkForUpdates(t);
}
// ── EVENT DELEGATION FOR DYNAMIC BUTTONS & CARDS ───────────────────
document.addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-action]');
  if (!btn) {
    const dots = e.target.closest('.pw-dots');
    if (dots) {
      const card = dots.closest('.pw-card');
      const val = card?.getAttribute('data-id');
      if (val) {
        revealPw(val);
        return;
      }
    }
    const card = e.target.closest('.pw-card');
    if (card) {
      const val = card.getAttribute('data-id') || card.querySelector('button[data-action="edit-pw"]')?.getAttribute('data-val');
      if (val) {
        if (window.FuinAtelierInspector && typeof window.FuinAtelierInspector.selectEntry === 'function') {
          window.FuinAtelierInspector.selectEntry(val);
        } else {
          openAddModal(val);
        }
      }
    }
    return;
  }
  const action = btn.getAttribute('data-action');
  const val = btn.getAttribute('data-val');

  if (action === 'lock') lock();
  else if (action === 'set-view') setView(val, btn);
  else if (action === 'show-totp') showTOTP(val);
  else if (action === 'copy-pw') copyPw(val);
  else if (action === 'copy-card-num') copyCardNum(val);
  else if (action === 'copy-cvv') copyCardCvv(val);
  else if (action === 'copy-note') copyNote(val);
  else if (action === 'copy-ssh-pub') copySshPub(val);
  else if (action === 'reveal-pw') revealPw(val);
  else if (action === 'edit-pw') openAddModal(val);
  else if (action === 'inspect-entry') {
    if (val) {
      window.FuinAtelierInspector?.selectEntry?.(val);
      setView('all', document.getElementById('nav-all'));
    }
  }
  else if (action === 'del-pw') delEntry(val);
  else if (action === 'restore-pw') restoreEntry(val);
  else if (action === 'perm-del-pw') permDelEntry(val);
  else if (action === 'delete') deleteEntry(val);
});

document.addEventListener('dblclick', (e) => {
  const card = e.target.closest('.pw-card');
  if (!card) return;
  const val = card.getAttribute('data-id');
  const entry = val ? entries.find(x => x.id === val) : null;
  if (entry && entry.type === 'passkey') return;
  if (val && typeof openAddModal === 'function') {
    openAddModal(val);
  }
});

document.addEventListener('keydown', (e) => {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  const card = e.target.closest?.('.pw-card');
  if (!card) return;
  e.preventDefault();
  const val = card.getAttribute('data-id');
  if (val) {
    if (window.FuinAtelierInspector && typeof window.FuinAtelierInspector.selectEntry === 'function') {
      window.FuinAtelierInspector.selectEntry(val);
    } else if (typeof openAddModal === 'function') {
      openAddModal(val);
    }
  }
});

// ── GÜVENLİK: Inline onclick handler'lar kaldırıldı — addEventListener ile bağla ──
function initAppListeners() {
  initTouchId();

  if (window.FuinAtelierInspector && typeof window.FuinAtelierInspector.init === 'function') {
    window.FuinAtelierInspector.init({
      getEntries: () => entries,
      getCurView: () => curView,
      getScoreCache: () => _pwScoreCache,
      t,
      esc,
      catLabel,
      memDecrypt,
      copySecure,
      requireReprompt,
      openAddModal,
      delEntry,
      restoreEntry,
      permDelEntry,
      toggleFavoriteEntry,
      renderSyntaxColoredPassword,
      detectCardBrand,
      copyPw,
      copyCardNum,
      copyCardCvv,
      copyNote,
      copySshPub,
      openUrl: (u) => api?.openUrl?.(u),
      setView,
      renderList,
      toast,
    });
  }

  document.getElementById('entrySortSelect')?.addEventListener('change', (e) => {
    window.FuinAtelierInspector?.setSortMode?.(e.target.value);
    renderList();
  });
  document.getElementById('btnEmptyTrash')?.addEventListener('click', emptyTrashEntries);
  document.getElementById('settingsJumpNav')?.addEventListener('click', (e) => {
    const pill = e.target.closest('.jump-pill[data-target]');
    if (!pill) return;
    document.querySelectorAll('#settingsJumpNav .jump-pill').forEach(b => b.classList.toggle('active', b === pill));
    const targetEl = document.getElementById(pill.getAttribute('data-target'));
    targetEl?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  });
  const settingsViewEl = document.getElementById('view-settings');
  if (settingsViewEl) {
    const sectionIds = ['set-sec-vault', 'set-sec-dev', 'set-sec-sys', 'set-sec-crypto'];
    settingsViewEl.addEventListener('scroll', () => {
      const topOffset = settingsViewEl.getBoundingClientRect().top + 96;
      let activeId = sectionIds[0];
      for (const id of sectionIds) {
        const sec = document.getElementById(id);
        if (sec && sec.getBoundingClientRect().top <= topOffset) {
          activeId = id;
        }
      }
      document.querySelectorAll('#settingsJumpNav .jump-pill').forEach(b => {
        b.classList.toggle('active', b.getAttribute('data-target') === activeId);
      });
    }, { passive: true });
  }
  
  // Auto-Lock Timer Init
  const autoLockTimer = document.getElementById('autoLockTimer');
  if (autoLockTimer) {
    const saved = localStorage.getItem('autoLockSec');
    if (saved !== null) autoLockTimer.value = saved;
    if (api.setIdleLock) api.setIdleLock(autoLockTimer.value);
    
    autoLockTimer.addEventListener('change', () => {
      localStorage.setItem('autoLockSec', autoLockTimer.value);
      if (api.setIdleLock) api.setIdleLock(autoLockTimer.value);
    });
  }

  // Titlebar
  document.querySelector('.wbtn.close')?.addEventListener('click', () => window.kekkai?.close());
  document.querySelector('.wbtn.min')?.addEventListener('click', () => window.kekkai?.minimize());
  document.querySelector('.wbtn.max')?.addEventListener('click', () => window.kekkai?.maximize());
  document.getElementById('langToggle')?.addEventListener('click', toggleLanguage);
  document.getElementById('themeToggle')?.addEventListener('click', toggleTheme);

  // Lock screen
  document.getElementById('btnEyeMaster')?.addEventListener('click', () => toggleEye('masterInp'));
  document.getElementById('unlockBtn')?.addEventListener('click', unlock);
  document.getElementById('btnForgot')?.addEventListener('click', openForgot);
  document.getElementById('btnHardReset')?.addEventListener('click', openHardReset);

  // Sidebar nav
  document.getElementById('nav-all')?.addEventListener('click', function() { setView('all', this); });
  document.getElementById('nav-logins')?.addEventListener('click', function() { setView('type:login', this); });
  document.getElementById('nav-cards')?.addEventListener('click', function() { setView('type:card', this); });
  document.getElementById('nav-notes')?.addEventListener('click', function() { setView('type:note', this); });
  document.getElementById('nav-ssh')?.addEventListener('click', function() { setView('type:ssh_key', this); });
  document.getElementById('nav-passkeys')?.addEventListener('click', function() { setView('type:passkey', this); });
  document.getElementById('nav-fav')?.addEventListener('click', function() { setView('fav', this); });

  // Modal type switcher & eye toggles
  document.getElementById('btnTypeLogin')?.addEventListener('click', () => setModalType('login'));
  document.getElementById('btnTypeCard')?.addEventListener('click', () => setModalType('card'));
  document.getElementById('btnTypeNote')?.addEventListener('click', () => setModalType('note'));
  document.getElementById('btnTypeSsh')?.addEventListener('click', () => setModalType('ssh_key'));
  document.getElementById('btnGenerateSshKey')?.addEventListener('click', handleGenerateSshKey);
  document.getElementById('btnCopyModalSshPub')?.addEventListener('click', async () => {
    const pub = document.getElementById('f-ssh-pubkey')?.value;
    if (pub) await copySecure(pub, t('toastSshPubCopied'), 30000);
  });
  document.getElementById('f-ssh-privkey')?.addEventListener('change', handlePreviewSshPrivateKey);
  document.getElementById('f-ssh-privkey')?.addEventListener('blur', handlePreviewSshPrivateKey);
  document.getElementById('f-category')?.addEventListener('change', () => {
    modalCategoryManuallySet = true;
  });
  document.getElementById('btnEyeCard')?.addEventListener('click', () => {
    const inp = document.getElementById('f-card-number');
    if (inp) inp.type = inp.type === 'password' ? 'text' : 'password';
  });

  // Card auto-formatting & brand detection event listeners
  const cardNumInp = document.getElementById('f-card-number');
  if (cardNumInp) {
    cardNumInp.addEventListener('input', updateCardFormatting);
    cardNumInp.addEventListener('paste', () => setTimeout(updateCardFormatting, 0));
  }

  const cardExpInp = document.getElementById('f-card-expiry');
  if (cardExpInp) {
    let lastExpVal = '';
    cardExpInp.addEventListener('keydown', () => { lastExpVal = cardExpInp.value; });
    cardExpInp.addEventListener('input', (e) => {
      if (e.inputType === 'deleteContentBackward' && lastExpVal.endsWith('/') && cardExpInp.value.length === 2) {
        cardExpInp.value = cardExpInp.value.slice(0, 1);
        return;
      }
      cardExpInp.value = formatCardExpiry(cardExpInp.value);
    });
  }

  const cardCvvInp = document.getElementById('f-card-cvv');
  if (cardCvvInp) {
    cardCvvInp.addEventListener('input', () => {
      cardCvvInp.value = cardCvvInp.value.replace(/\D/g, '').slice(0, cardCvvInp.maxLength || 4);
    });
  }

  const cardPinInp = document.getElementById('f-card-pin');
  if (cardPinInp) {
    cardPinInp.addEventListener('input', () => {
      cardPinInp.value = cardPinInp.value.replace(/\D/g, '').slice(0, 6);
    });
  }
  document.getElementById('nav-settings')?.addEventListener('click', function() { setView('settings', this); });
  document.getElementById('nav-trash')?.addEventListener('click', function() { setView('trash', this); document.getElementById('viewTitle').textContent = t('viewTitleTrash'); });
  document.getElementById('nav-health')?.addEventListener('click', function() { setView('health', this); });
  document.getElementById('nav-security')?.addEventListener('click', function() { setView('security', this); });
  document.getElementById('nav-io')?.addEventListener('click', function() { setView('io', this); });
  document.getElementById('nav-sync')?.addEventListener('click', handleSyncClick);
  document.getElementById('nav-lock')?.addEventListener('click', lock);

  // Categories accordion & Settings quick-tools
  document.getElementById('btnToggleCategories')?.addEventListener('click', () => {
    toggleCategories();
  });
  document.getElementById('btnGoToIO')?.addEventListener('click', () => {
    setView('io', document.getElementById('nav-settings'));
  });
  document.getElementById('btnGoEncryptedBackup')?.addEventListener('click', () => {
    setView('io', document.getElementById('nav-io'));
  });
  document.getElementById('btnGoToSecurity')?.addEventListener('click', () => {
    setView('security', document.getElementById('nav-settings'));
  });
  document.getElementById('btnBackFromIO')?.addEventListener('click', () => {
    setView('settings', document.getElementById('nav-settings'));
  });
  document.getElementById('btnBackFromSec')?.addEventListener('click', () => {
    setView('settings', document.getElementById('nav-settings'));
  });

  // Pairing & LAN Sync UI listeners
  document.getElementById('btnOpenPairModal')?.addEventListener('click', openPairingModal);
  document.getElementById('btnStartLanSyncSettings')?.addEventListener('click', handleSyncClick);
  document.getElementById('btnClosePairModal')?.addEventListener('click', async () => {
    document.getElementById('pairOverlay')?.classList.remove('open');
    if (api.stopLanSync) await api.stopLanSync();
    refreshPairedDevicesList();
  });
  document.getElementById('btnClosePairModalBtn')?.addEventListener('click', async () => {
    document.getElementById('pairOverlay')?.classList.remove('open');
    if (api.stopLanSync) await api.stopLanSync();
    refreshPairedDevicesList();
  });
  document.getElementById('pairOverlay')?.addEventListener('click', async (e) => {
    if (e.target.id === 'pairOverlay') {
      document.getElementById('pairOverlay').classList.remove('open');
      if (api.stopLanSync) await api.stopLanSync();
      refreshPairedDevicesList();
    }
  });
  document.getElementById('btnCancelLanSync')?.addEventListener('click', async () => {
    if (lanSyncCountdownTimer) {
      clearInterval(lanSyncCountdownTimer);
      lanSyncCountdownTimer = null;
    }
    document.getElementById('lanSyncOverlay')?.classList.remove('open');
    if (api.stopLanSync) await api.stopLanSync();
  });
  document.getElementById('btnCloseLanSync')?.addEventListener('click', async () => {
    if (lanSyncCountdownTimer) {
      clearInterval(lanSyncCountdownTimer);
      lanSyncCountdownTimer = null;
    }
    document.getElementById('lanSyncOverlay')?.classList.remove('open');
    if (api.stopLanSync) await api.stopLanSync();
  });
  document.getElementById('lanSyncOverlay')?.addEventListener('click', async (e) => {
    if (e.target.id === 'lanSyncOverlay') {
      if (lanSyncCountdownTimer) {
        clearInterval(lanSyncCountdownTimer);
        lanSyncCountdownTimer = null;
      }
      document.getElementById('lanSyncOverlay').classList.remove('open');
      if (api.stopLanSync) await api.stopLanSync();
    }
  });

  // Main content
  document.getElementById('searchInp')?.addEventListener('input', renderList);
  document.getElementById('btnAddNew')?.addEventListener('click', () => openAddModal());
  document.getElementById('scanBtn')?.addEventListener('click', runHIBPScan);

  // IO buttons
  document.getElementById('btnExportEncrypted')?.addEventListener('click', exportEncryptedBackup);
  document.getElementById('btnImportEncrypted')?.addEventListener('click', importEncryptedBackup);
  document.getElementById('btnExportKdbx')?.addEventListener('click', exportKdbx);
  document.getElementById('btnImportKdbx')?.addEventListener('click', importKdbx);
  document.getElementById('btnExportJSON')?.addEventListener('click', exportJSON);
  document.getElementById('btnExportCSV')?.addEventListener('click', exportCSV);
  document.getElementById('btnImportJSON')?.addEventListener('click', importJSON);
  document.getElementById('btnImportCSV')?.addEventListener('click', importCSV);
  document.getElementById('updateBtn')?.addEventListener('click', checkForUpdates);
  document.getElementById('btnBackupFolder')?.addEventListener('click', () => window.kekkai?.openBackupFolder());
  document.getElementById('btnOpenBackupHistory')?.addEventListener('click', openBackupHistoryModal);
  document.getElementById('btnCreateBackupNow')?.addEventListener('click', handleCreateManualBackup);
  document.getElementById('btnModalCreateBackupNow')?.addEventListener('click', handleCreateManualBackup);
  document.getElementById('btnCloseBackupHistory')?.addEventListener('click', closeBackupHistoryModal);
  document.getElementById('btnDoneBackupHistory')?.addEventListener('click', closeBackupHistoryModal);
  document.getElementById('backupHistoryOverlay')?.addEventListener('mousedown', (e) => {
    if (e.target.id === 'backupHistoryOverlay') closeBackupHistoryModal();
  });
  window.FuinWhatsNewController?.init();
  document.getElementById('btnSupportFuin')?.addEventListener('click', () => {
    api.openUrl('https://fuindev.lemonsqueezy.com/checkout/buy/c898c753-098b-4c0b-a721-77332db06bdc');
  });

  const toggleAutoUpdate = document.getElementById('toggleAutoUpdateCheck');
  if (toggleAutoUpdate) {
    toggleAutoUpdate.checked = localStorage.getItem('fuin-auto-update-check') !== 'false';
    toggleAutoUpdate.addEventListener('change', (e) => {
      localStorage.setItem('fuin-auto-update-check', e.target.checked ? 'true' : 'false');
    });
  }

  const touchIdToggle = document.getElementById('touchIdSettingToggle');
  if (touchIdToggle) {
    touchIdToggle.checked = localStorage.getItem('fuin-touchid-enabled') === 'true';
    touchIdToggle.addEventListener('change', async (e) => {
      const checked = Boolean(e.target.checked);
      if (checked) {
        if (typeof master !== 'undefined' && master && api?.saveTouchIdKey) {
          let ok = false;
          try { ok = Boolean(await api.saveTouchIdKey(master)); } catch { ok = false; }
          if (!ok) {
            e.target.checked = false;
            localStorage.setItem('fuin-touchid-enabled', 'false');
            toast(t('toastTouchIdKeychainError'));
            return;
          }
          localStorage.setItem('fuin-touchid-enabled', 'true');
          toast(t('toastTouchIdEnabled'));
        } else {
          localStorage.setItem('fuin-touchid-enabled', 'true');
        }
      } else {
        localStorage.setItem('fuin-touchid-enabled', 'false');
        try { await api?.clearTouchIdKey?.(); } catch {}
      }
    });
  }

  // Add/Edit modal
  document.getElementById('btnCloseAddModal')?.addEventListener('click', () => closeModal('addOverlay'));
  document.getElementById('f-pw')?.addEventListener('input', onPwInput);
  document.getElementById('btnEyePw')?.addEventListener('click', () => toggleEye('f-pw'));
  document.getElementById('btnCopyModalPw')?.addEventListener('click', async () => {
    const pw = document.getElementById('f-pw').value;
    if (pw) {
      await copySecure(pw, t('toastPwCopied'), 45000);
    } else {
      toast(t('toastPwFieldEmpty'));
    }
  });
  document.getElementById('btnGenPw')?.addEventListener('click', genPw);
  document.getElementById('btnAddCustomField')?.addEventListener('click', () => renderCustomFieldRow());
  document.getElementById('f-2fa-toggle')?.addEventListener('change', toggle2FA);
  document.getElementById('btnCancelAdd')?.addEventListener('click', () => closeModal('addOverlay'));
  document.getElementById('btnSaveEntry')?.addEventListener('click', saveEntry);

  // Advanced Generator Modal
  document.getElementById('btnGenAdvRefresh')?.addEventListener('click', (e) => {
    const btn = e.currentTarget;
    btn.classList.remove('spin-anim');
    void btn.offsetWidth; // trigger reflow
    btn.classList.add('spin-anim');
    generateAdvancedPw();
  });
  document.getElementById('btnGenAdvCopy')?.addEventListener('click', async () => {
    const pw = document.getElementById('genPwResult').value;
    if (pw) {
      await copySecure(pw, t('toastPwCopied'), 30000);
    }
  });
  document.getElementById('genLen')?.addEventListener('input', (e) => {
    document.getElementById('genLenVal').innerText = e.target.value;
    generateAdvancedPw();
  });
  ['genUpper','genLower','genNum','genSym','genExc'].forEach(id => {
    document.getElementById(id)?.addEventListener('change', generateAdvancedPw);
  });
  document.getElementById('btnGenAdvCancel')?.addEventListener('click', () => document.getElementById('genOverlay').classList.remove('open'));
  document.getElementById('btnGenAdvCloseTop')?.addEventListener('click', () => document.getElementById('genOverlay').classList.remove('open'));
  document.getElementById('btnGenAdvApply')?.addEventListener('click', applyGeneratedPw);

  // New Category Modal
  document.getElementById('btnCloseNewCategory')?.addEventListener('click', () => document.getElementById('newCategoryOverlay').classList.remove('open'));
  document.getElementById('btnCancelNewCategory')?.addEventListener('click', () => document.getElementById('newCategoryOverlay').classList.remove('open'));
  document.getElementById('btnSaveNewCategory')?.addEventListener('click', confirmAddCustomCategory);
  document.getElementById('newCategoryInp')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') confirmAddCustomCategory();
  });

  // TOTP modal
  document.getElementById('btnCloseTOTP')?.addEventListener('click', closeTOTP);
  document.getElementById('totpCode')?.addEventListener('click', copyTOTP);

  // Recovery modal, Self-Test & Emergency Kit
  document.getElementById('recoveryKeyDisplay')?.addEventListener('click', copyRecoveryKey);
  document.getElementById('btnCloseRecovery')?.addEventListener('click', () => closeModal('recoveryOverlay'));
  document.getElementById('btnRegenRecovery')?.addEventListener('click', handleRegenerateRecovery);
  document.getElementById('btnVerifyRecoveryKey')?.addEventListener('click', openVerifyRecoveryModal);
  document.getElementById('btnCloseVerifyRecovery')?.addEventListener('click', closeVerifyRecoveryModal);
  document.getElementById('btnCancelVerifyRecovery')?.addEventListener('click', closeVerifyRecoveryModal);
  document.getElementById('btnConfirmVerifyRecovery')?.addEventListener('click', handleVerifyRecoveryKey);
  document.getElementById('verifyRecoveryInp')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') handleVerifyRecoveryKey();
    else if (e.key === 'Escape') closeVerifyRecoveryModal();
  });
  document.getElementById('verifyRecoveryOverlay')?.addEventListener('mousedown', (e) => {
    if (e.target.id === 'verifyRecoveryOverlay') closeVerifyRecoveryModal();
  });
  document.getElementById('btnDownloadEmergencyKit')?.addEventListener('click', exportEmergencyKit);
  document.getElementById('btnModalEmergencyKit')?.addEventListener('click', exportEmergencyKit);

  // Change Master Password modal
  document.getElementById('btnOpenChangePw')?.addEventListener('click', openChangeMasterPwModal);
  document.getElementById('btnCloseChangePw')?.addEventListener('click', closeChangeMasterPwModal);
  document.getElementById('btnCancelChangePw')?.addEventListener('click', closeChangeMasterPwModal);
  document.getElementById('btnConfirmChangePw')?.addEventListener('click', handleChangeMasterPw);
  document.getElementById('btnEyeCurPw')?.addEventListener('click', () => toggleEye('curPwInp'));
  document.getElementById('btnEyeNewMasterPw')?.addEventListener('click', () => toggleEye('newMasterPwInp'));
  document.getElementById('btnEyeConfirmMasterPw')?.addEventListener('click', () => toggleEye('newMasterPwConfirmInp'));
  ['curPwInp', 'newMasterPwInp', 'newMasterPwConfirmInp'].forEach(id => {
    const inp = document.getElementById(id);
    if (!inp) return;
    inp.addEventListener('input', () => showChangePwMsg(''));
    inp.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') handleChangeMasterPw();
      else if (e.key === 'Escape') closeChangeMasterPwModal();
    });
  });
  document.getElementById('changePwOverlay')?.addEventListener('mousedown', (e) => {
    if (e.target.id === 'changePwOverlay') closeChangeMasterPwModal();
  });

  // Master Password Reprompt modal
  document.getElementById('btnCloseReprompt')?.addEventListener('click', cancelReprompt);
  document.getElementById('btnCancelReprompt')?.addEventListener('click', cancelReprompt);
  document.getElementById('btnConfirmReprompt')?.addEventListener('click', verifyReprompt);
  document.getElementById('btnEyeReprompt')?.addEventListener('click', () => toggleEye('repromptPwInp'));
  document.getElementById('repromptPwInp')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') verifyReprompt();
    else if (e.key === 'Escape') cancelReprompt();
  });
  document.getElementById('repromptOverlay')?.addEventListener('mousedown', (e) => {
    if (e.target.id === 'repromptOverlay') cancelReprompt();
  });

  // Password History modal
  document.getElementById('btnOpenPwHistory')?.addEventListener('click', openPwHistory);
  document.getElementById('btnClosePwHistory')?.addEventListener('click', () => closeModal('pwHistoryOverlay'));
  document.getElementById('btnDonePwHistory')?.addEventListener('click', () => closeModal('pwHistoryOverlay'));
  document.getElementById('pwHistoryOverlay')?.addEventListener('mousedown', (e) => {
    if (e.target.id === 'pwHistoryOverlay') closeModal('pwHistoryOverlay');
  });
  document.getElementById('btnBannerGoSettings')?.addEventListener('click', () => {
    setView('settings');
    document.querySelectorAll('.nav-item').forEach(el => el.classList.toggle('active', el.id === 'nav-settings'));
  });

  // Forgot modal
  document.getElementById('btnCloseForgot')?.addEventListener('click', closeForgot);
  document.getElementById('btnEyeNewPw')?.addEventListener('click', () => toggleEye('newPwInp'));
  document.getElementById('btnCancelForgot')?.addEventListener('click', closeForgot);
  document.getElementById('forgotBtn')?.addEventListener('click', handleForgot);
  ['recoveryInp', 'newPwInp'].forEach(id => {
    document.getElementById(id)?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') handleForgot();
      else if (e.key === 'Escape') closeForgot();
    });
  });

  // Hard reset modal
  document.getElementById('btnCloseHardReset')?.addEventListener('click', closeHardReset);
  document.getElementById('hardResetInp')?.addEventListener('input', () => { document.getElementById('hardResetMsg').style.display='none'; });
  document.getElementById('btnCancelHardReset')?.addEventListener('click', closeHardReset);
  document.getElementById('btnConfirmHardReset')?.addEventListener('click', confirmHardReset);

  // Auto-lock modal
  document.getElementById('btnDismissAutoLock')?.addEventListener('click', dismissAutoLockWarning);

  // Extension reveal modal
  document.getElementById('btnDenyExtReveal')?.addEventListener('click', denyExtReveal);
  document.getElementById('btnApproveExtReveal')?.addEventListener('click', approveExtReveal);

  const togglePrompt = document.getElementById('toggleExtPromptApproval');
  if (togglePrompt) {
    togglePrompt.checked = localStorage.getItem('fuin-ext-prompt-approval') === 'true';
    togglePrompt.addEventListener('change', (e) => {
      localStorage.setItem('fuin-ext-prompt-approval', e.target.checked ? 'true' : 'false');
    });
  }

  // Extension Settings & Chrome Extension registration
  document.getElementById('btnRegisterChromeExt')?.addEventListener('click', handleRegisterChromeExt);
  document.getElementById('chromeExtIdInp')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') handleRegisterChromeExt();
  });

  initSshAgentSettingsUI();
}

async function handleGenerateSshKey() {
  if (!api.sshGenerateKey) return;
  try {
    const alg = document.getElementById('f-ssh-alg')?.value || 'ed25519';
    const site = document.getElementById('f-site')?.value.trim() || 'fuin';
    const res = await api.sshGenerateKey({ algorithm: alg, comment: site });
    if (res) {
      const pubEl = document.getElementById('f-ssh-pubkey');
      const privEl = document.getElementById('f-ssh-privkey');
      const fpEl = document.getElementById('f-ssh-fingerprint');
      if (pubEl) pubEl.value = res.authorizedKey || '';
      if (privEl) privEl.value = res.privateKeyPem || '';
      if (fpEl) fpEl.textContent = res.fingerprint ? `${t('fieldSshFingerprint')}: ${res.fingerprint}` : '';
      toast(t('toastSshGenerated'));
    }
  } catch (err) {
    toast(t('toastError') + ': ' + (err?.message || err));
  }
}

async function handlePreviewSshPrivateKey() {
  if (!api.sshParsePrivateKey) return;
  const privEl = document.getElementById('f-ssh-privkey');
  const pubEl = document.getElementById('f-ssh-pubkey');
  const fpEl = document.getElementById('f-ssh-fingerprint');
  const algEl = document.getElementById('f-ssh-alg');
  if (!privEl || !privEl.value.trim()) {
    if (pubEl) pubEl.value = '';
    if (fpEl) fpEl.textContent = '';
    return;
  }
  try {
    const site = document.getElementById('f-site')?.value.trim() || 'fuin';
    const parsed = await api.sshParsePrivateKey({ privateKeyPem: privEl.value.trim(), comment: site });
    if (pubEl) pubEl.value = parsed.authorizedKey || '';
    if (fpEl) fpEl.textContent = parsed.fingerprint ? `${t('fieldSshFingerprint')}: ${parsed.fingerprint}` : '';
    if (algEl && parsed.algorithm) algEl.value = parsed.algorithm;
  } catch {
    if (pubEl) pubEl.value = '';
    if (fpEl) fpEl.textContent = '';
  }
}

async function refreshSshAgentSettingsUI() {
  if (!api.sshAgentGetStatus) return;
  try {
    const status = await api.sshAgentGetStatus();
    const toggle = document.getElementById('sshAgentToggle');
    const approvalToggle = document.getElementById('sshAgentApprovalToggle');
    const badge = document.getElementById('sshAgentStatusBadge');
    const cmdEl = document.getElementById('sshAgentExportCmd');
    if (toggle) toggle.checked = Boolean(status.enabled);
    if (approvalToggle) approvalToggle.checked = Boolean(status.requireApproval);
    if (cmdEl && status.exportCommand) cmdEl.textContent = status.exportCommand;
    if (badge) {
      if (status.running) {
        badge.textContent = `${t('sshAgentActive')} (${status.keyCount || 0})`;
        badge.style.color = 'var(--ac)';
        badge.style.background = 'rgba(90, 154, 110, 0.14)';
        badge.style.borderColor = 'rgba(90, 154, 110, 0.35)';
      } else {
        badge.textContent = t('sshAgentInactive');
        badge.style.color = 'var(--mu)';
        badge.style.background = 'var(--paper)';
        badge.style.borderColor = 'var(--b)';
      }
    }
  } catch {}
}

function initSshAgentSettingsUI() {
  const toggle = document.getElementById('sshAgentToggle');
  const approvalToggle = document.getElementById('sshAgentApprovalToggle');
  const copyBtn = document.getElementById('btnCopySshExport');

  toggle?.addEventListener('change', async (e) => {
    if (!api.sshAgentSetConfig) return;
    try {
      await api.sshAgentSetConfig({ enabled: Boolean(e.target.checked) });
      if (e.target.checked) {
        await syncSshKeysToAgent();
      }
      await refreshSshAgentSettingsUI();
    } catch (err) {
      e.target.checked = !e.target.checked;
      toast(t('toastError') + ': ' + (err?.message || err));
    }
  });

  approvalToggle?.addEventListener('change', async (e) => {
    if (!api.sshAgentSetConfig) return;
    try {
      await api.sshAgentSetConfig({ requireApproval: Boolean(e.target.checked) });
      await refreshSshAgentSettingsUI();
    } catch (err) {
      e.target.checked = !e.target.checked;
      toast(t('toastError') + ': ' + (err?.message || err));
    }
  });

  copyBtn?.addEventListener('click', async () => {
    const cmd = document.getElementById('sshAgentExportCmd')?.textContent || '';
    if (cmd) {
      await copySecure(cmd, t('toastSshExportCopied'), 30000);
    }
  });

  refreshSshAgentSettingsUI().catch(() => {});
}

async function handleRegisterChromeExt() {
  const inp = document.getElementById('chromeExtIdInp');
  const msg = document.getElementById('extConnectMsg');
  if (!inp || !msg) return;
  const id = inp.value.trim().toLowerCase();
  if (!id || !/^[a-p]{32}$/.test(id)) {
    msg.textContent = t('extInvalidId');
    msg.style.color = 'var(--red)';
    msg.style.display = 'block';
    return;
  }
  try {
    const res = await api.registerChromeExtId(id);
    if (res?.ok) {
      msg.textContent = t('extConnectedSuccess');
      msg.style.color = 'var(--ac)';
      msg.style.display = 'block';
      inp.value = '';
      toast(t('extConnectedSuccess'));
      updateExtStatusUI();
    } else {
      msg.textContent = t('extRegisterFailed');
      msg.style.color = 'var(--red)';
      msg.style.display = 'block';
    }
  } catch (err) {
    msg.textContent = t('toastError') + ': ' + (err?.message || err);
    msg.style.color = 'var(--red)';
    msg.style.display = 'block';
  }
}

async function updateExtStatusUI() {
  try {
    const badge = document.getElementById('extStatusBadge');
    if (!badge || !api.getExtensionStatus) return;
    const status = await api.getExtensionStatus();
    if (status?.running) {
      badge.textContent = t('extStatusActive');
      badge.style.color = 'var(--ac)';
      badge.style.borderColor = 'rgba(90, 154, 110, 0.35)';
      badge.style.background = 'rgba(90, 154, 110, 0.14)';
    } else {
      badge.textContent = t('extStatusInactive');
      badge.style.color = 'var(--mu)';
      badge.style.borderColor = 'var(--b)';
      badge.style.background = 'var(--paper)';
    }
  } catch {}
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initAppListeners);
} else {
  initAppListeners();
}

// ═══════════════════════════════════════════════════════════════════
// AIR-GAP SYNC MODAL LOGIC
// ═══════════════════════════════════════════════════════════════════
let syncChunks       = [];
let syncCurrentIdx   = 0;
let syncFps          = 6;
let syncPaused       = false;
let syncAnimHandle   = null;
let syncLastFrameTime= 0;
let syncEncryptedB64 = null; 

if (api.onSyncChunksReady) {
  api.onSyncChunksReady(payload => {
    syncChunks = payload.chunks;
    syncEncryptedB64 = payload.encryptedB64; 
    document.getElementById('syncOverlay').classList.add('open');
    startSyncAnimation();
  });
}

if (api.onSyncError) {
  api.onSyncError(msg => {
    const preparingText = document.getElementById('preparingText');
    if (preparingText) {
      preparingText.textContent = t('syncErrorPrefix') + msg;
      preparingText.style.color = 'var(--red)';
    }
    const spin = document.querySelector('.qr-preparing .spin');
    if (spin) spin.style.display = 'none';
    toast(t('syncErrorPrefix') + msg);
  });
}

if (api.onSyncKeyExpired) {
  api.onSyncKeyExpired(() => {
    stopSyncAnimation();
    document.getElementById('expiredOverlay').classList.add('show');
    document.getElementById('stStatus').textContent = t('syncTimedOut');
    document.getElementById('stStatus').style.color = 'var(--red)';
  });
}

if (api.onLanSyncApplied) {
  api.onLanSyncApplied(async ({ entries: merged, stats }) => {
    if (lanSyncCountdownTimer) {
      clearInterval(lanSyncCountdownTimer);
      lanSyncCountdownTimer = null;
    }
    document.getElementById('lanSyncOverlay')?.classList.remove('open');
    document.getElementById('pairOverlay')?.classList.remove('open');

    try {
      const seenCreds = new Set();
      const dedupedMerged = [];
      for (const e of (Array.isArray(merged) ? merged : [])) {
        let key = e.id || '';
        if (!e.isDeleted && !e.deletedAt) {
          const type = String(e.type || '').trim().toLowerCase() || 'login';
          const site = (e.site || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/^www\./, '').replace(/\/+$/, '');
          const user = (e.username || '').trim().toLowerCase();
          if (type === 'card') {
            const digits = String(e.cardNumber || '').replace(/\D/g, '');
            if (site && digits) key = `card||${site}||${digits}`;
          } else if (type === 'note') {
            const body = String(e.secureNote || e.notes || e.note || '').trim();
            if (site && body) key = `note||${site}||${body}`;
            else if (site) key = `note_t||${site}`;
          } else if (type === 'ssh_key') {
            const fp = String(e.sshFingerprint || '').trim();
            if (fp) key = `ssh_fp||${fp}`;
          } else if (type === 'passkey') {
            const credId = String(e.passkeyCredentialId || '').trim();
            if (credId) key = `pk_id||${credId}`;
          } else if ((!e.type || e.type === 'login') && site && user) {
            key = `login||${site}||${user}`;
          } else if ((!e.type || e.type === 'login') && site && e.password) {
            key = `login_pw||${site}||${e.password}`;
          }
        }
        if (key && seenCreds.has(key)) continue;
        if (key) seenCreds.add(key);
        dedupedMerged.push(e);
      }

      entries = await Promise.all(
        dedupedMerged.map(e => hydrateEntryMemory(e))
      );
      await persist();
      renderList();
      await refreshPairedDevicesList();
      toast(t('toastLanSyncCompleted'));
    } catch (e) {
      toast(t('toastLanSyncProcessError') + e.message);
    }
  });
}

if (api.onLanSyncClosed) {
  api.onLanSyncClosed(({ reason }) => {
    if (lanSyncCountdownTimer) {
      clearInterval(lanSyncCountdownTimer);
      lanSyncCountdownTimer = null;
    }
    document.getElementById('lanSyncOverlay')?.classList.remove('open');
    document.getElementById('pairOverlay')?.classList.remove('open');
    if (reason === 'timeout') {
      toast(t('toastLanSyncTimeout'));
    }
  });
}

if (api.onLanDevicePaired) {
  api.onLanDevicePaired(() => {
    document.getElementById('pairOverlay')?.classList.remove('open');
    refreshPairedDevicesList();
    toast(t('toastDevicePaired'));
  });
}

function renderSyncChunkToCanvas(chunk) {
  return window.FuinSyncAnimation.renderSyncChunkToCanvas(chunk);
}

function animateSync(timestamp) {
  if (syncPaused || !syncChunks.length) { syncAnimHandle = requestAnimationFrame(animateSync); return; }
  const interval = 1000 / syncFps;
  if (timestamp - syncLastFrameTime >= interval) {
    syncLastFrameTime = timestamp;
    renderSyncFrame();
  }
  syncAnimHandle = requestAnimationFrame(animateSync);
}

function renderSyncFrame() {
  window.FuinSyncAnimation.renderSyncFrame({ chunk: syncChunks[syncCurrentIdx], syncFps, t });
  syncCurrentIdx = (syncCurrentIdx + 1) % syncChunks.length;
}

function startSyncAnimation() {
  document.getElementById('preparingOverlay').style.display = 'none';
  syncCurrentIdx = 0; syncLastFrameTime = 0;
  if (syncAnimHandle) cancelAnimationFrame(syncAnimHandle);
  syncAnimHandle = requestAnimationFrame(animateSync);
}

function stopSyncAnimation() {
  if (syncAnimHandle) { cancelAnimationFrame(syncAnimHandle); syncAnimHandle = null; }
}

function toggleSyncPause() {
  syncPaused = !syncPaused;
  window.FuinSyncAnimation.updatePauseUI({ syncPaused, t });
}

function setSyncFps(newFps, btn) {
  syncFps = newFps;
  window.FuinSyncAnimation.updateFpsUI(newFps, btn);
}

function resetSyncTransfer() {
  if (syncPaused) toggleSyncPause();
  syncCurrentIdx = 0;
  syncLastFrameTime = 0;
}

async function closeSyncModal() {
  stopSyncAnimation();
  await api.clearSyncKey();
  window.FuinSyncAnimation.resetSyncModalDOM(t);
}

async function initSyncUIListeners() {
  document.getElementById('btnCloseSync')?.addEventListener('click', closeSyncModal);
  document.getElementById('btnFps3')?.addEventListener('click', function() { setSyncFps(3, this); });
  document.getElementById('btnFps6')?.addEventListener('click', function() { setSyncFps(6, this); });
  document.getElementById('btnFps10')?.addEventListener('click', function() { setSyncFps(10, this); });
  document.getElementById('pauseBtn')?.addEventListener('click', toggleSyncPause);
  document.getElementById('btnResetTransfer')?.addEventListener('click', resetSyncTransfer);
  
  if (api?.cryptoInfo) {
    try {
      const info = await api.cryptoInfo();
      const badge = document.getElementById('syncBadge');
      if (badge && info) {
        badge.textContent = info.argon2 ? 'Argon2id · SyncKey' : 'PBKDF2 · SyncKey';
        badge.style.color  = info.argon2 ? 'var(--green)' : 'var(--amber)';
      }
    } catch {}
  }
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initSyncUIListeners);
} else {
  initSyncUIListeners();
}
