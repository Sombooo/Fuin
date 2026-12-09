'use strict';
// ═══════════════════════════════════════════════════════════════════
// Background service worker — Fuin native messaging host ile tek
// bağlantı noktası. Content script'ler ve popup buraya mesaj gönderir,
// bu da native host'a iletip cevabı geri döndürür.
//
// Not: MV3 service worker'lar boşta kalınca kapanır; her istek için
// native messaging bağlantısını (connectNative) yeniden açmak daha
// güvenilir, bu yüzden kalıcı port yerine sendNativeMessage kullanıyoruz.
// ═══════════════════════════════════════════════════════════════════
const HOST_NAME = 'com.fuin.nativehost';
const PROTOCOL_VERSION = 1;
let hostHandshakeState = null;

async function checkHostHandshake(force = false) {
  const now = Date.now();
  if (!force && hostHandshakeState && (now - hostHandshakeState.lastChecked < 30000)) {
    return hostHandshakeState;
  }
  const res = await askFuin({
    type: 'handshake',
    clientVersion: chrome.runtime?.getManifest?.()?.version || '1.0.4',
    protocolVersion: PROTOCOL_VERSION
  });
  if (res && res.ok) {
    const remoteProto = res.protocolVersion != null ? Number(res.protocolVersion) : PROTOCOL_VERSION;
    const compatible = (res.compatible !== false) && (remoteProto === PROTOCOL_VERSION);
    hostHandshakeState = {
      ok: true,
      compatible,
      protocolVersion: remoteProto,
      appVersion: res.appVersion || 'unknown',
      unlocked: !!res.unlocked,
      lastChecked: now,
      error: compatible ? null : 'protocol-mismatch'
    };
  } else {
    const hostProto = res?.hostProtocolVersion != null ? Number(res.hostProtocolVersion) : null;
    const compatible = (res?.error === 'protocol-mismatch')
      ? false
      : (hostProto !== null ? hostProto === PROTOCOL_VERSION : true);
    hostHandshakeState = {
      ok: false,
      compatible,
      protocolVersion: hostProto,
      appVersion: null,
      unlocked: false,
      lastChecked: now,
      error: compatible ? (res?.error || 'unreachable') : 'protocol-mismatch'
    };
  }
  return hostHandshakeState;
}

async function askFuinWithProtocol(payload) {
  if (hostHandshakeState && hostHandshakeState.compatible === false) {
    const refreshed = await checkHostHandshake(true);
    if (refreshed && refreshed.compatible === false) {
      return {
        error: 'protocol-mismatch',
        protocolVersion: refreshed.protocolVersion,
        clientProtocolVersion: PROTOCOL_VERSION,
        appVersion: refreshed.appVersion
      };
    }
  }
  const res = await askFuin(payload);
  const resProto = res?.protocolVersion ?? res?.hostProtocolVersion;
  const mismatchProto = resProto != null && Number.isFinite(Number(resProto)) && Number(resProto) !== PROTOCOL_VERSION;
  if (res && (res.error === 'protocol-mismatch' || mismatchProto)) {
    const remoteVer = resProto != null ? Number(resProto) : null;
    hostHandshakeState = {
      ok: false,
      compatible: false,
      protocolVersion: remoteVer,
      appVersion: res.appVersion || null,
      unlocked: false,
      lastChecked: Date.now(),
      error: 'protocol-mismatch'
    };
    if (res.error !== 'protocol-mismatch') {
      return {
        error: 'protocol-mismatch',
        protocolVersion: remoteVer,
        clientProtocolVersion: PROTOCOL_VERSION,
        appVersion: res.appVersion || null
      };
    }
  }
  return res;
}

try {
  checkHostHandshake(true).catch(() => {});
} catch {}

function askFuin(payload) {
  const wirePayload = (payload && typeof payload === 'object' && payload.protocolVersion === undefined)
    ? { ...payload, protocolVersion: PROTOCOL_VERSION }
    : payload;
  return new Promise((resolve) => {
    let resolved = false;
    const safeResolve = (val) => {
      if (!resolved) {
        resolved = true;
        resolve(val);
      }
    };
    const hasBrowserNative = typeof browser !== 'undefined' && typeof browser.runtime?.sendNativeMessage === 'function';
    try {
      if (hasBrowserNative) {
        browser.runtime.sendNativeMessage(HOST_NAME, wirePayload)
          .then((res) => safeResolve(res || { error: 'empty-response' }))
          .catch((err) => safeResolve({ error: 'native-host-unreachable', detail: err?.message || String(err) }));
        return;
      }
      const p = chrome.runtime.sendNativeMessage(HOST_NAME, wirePayload, (response) => {
        if (chrome.runtime?.lastError) {
          console.error('[Fuin] Native messaging hatası:', chrome.runtime.lastError.message);
          safeResolve({ error: 'native-host-unreachable', detail: chrome.runtime.lastError.message });
          return;
        }
        safeResolve(response || { error: 'empty-response' });
      });
      if (p && typeof p.then === 'function') {
        p.then((res) => safeResolve(res || { error: 'empty-response' }))
          .catch((err) => safeResolve({ error: 'native-host-unreachable', detail: err?.message || String(err) }));
      }
    } catch (err) {
      safeResolve({ error: 'native-host-unreachable', detail: err?.message || String(err) });
    }
  });
}

function sendTabMessage(tabId, message) {
  if (!tabId) return Promise.resolve(null);
  const hasBrowserTabs = typeof browser !== 'undefined' && browser.tabs && typeof browser.tabs.sendMessage === 'function';
  if (hasBrowserTabs) {
    return browser.tabs.sendMessage(tabId, message, { frameId: 0 }).catch(() => null);
  }
  return new Promise((resolve) => {
    try {
      chrome.tabs.sendMessage(tabId, message, { frameId: 0 }, (resp) => {
        if (chrome.runtime?.lastError) {}
        resolve(resp);
      });
    } catch {
      resolve(null);
    }
  });
}

async function getActiveTab() {
  if (typeof browser !== 'undefined' && browser.tabs && browser.tabs.query) {
    try {
      const tabs = await browser.tabs.query({ active: true, lastFocusedWindow: true });
      if (tabs && tabs[0]) return tabs[0];
      const fallback = await browser.tabs.query({ active: true, currentWindow: true });
      return fallback?.[0] || null;
    } catch {
      return null;
    }
  }
  return new Promise((resolve) => {
    try {
      chrome.tabs.query({ active: true, lastFocusedWindow: true }, (tabs) => {
        if (tabs?.[0]) return resolve(tabs[0]);
        chrome.tabs.query({ active: true, currentWindow: true }, (fallbackTabs) => {
          resolve(fallbackTabs?.[0] || null);
        });
      });
    } catch {
      resolve(null);
    }
  });
}

let pendingReveal = null;
const pendingSaveByTab = new Map(); // tabId -> { domain, username, password, action, entryId, timestamp, locked }
const inFlightSaveCheckByTab = new Map(); // tabId -> { domain, cancelled, promise }
const stagedUsernameByTab = new Map(); // tabId -> { domain, username, timestamp } (2 adımlı sayfa geçişli girişler için)
const dismissedFingerprints = new Map(); // key -> timestamp (session suppression for "Not Now" & just-saved)
const excludedDomainsMemory = new Set(); // normalized domains excluded via "Never for this site"
const DISMISS_TTL_MS = 60 * 60 * 1000; // 1 saat boyunca aynı şifre için tekrar sorma
const PENDING_SAVE_TTL_MS = 90 * 1000; // Yönlendirme veya kilit açma sonrası en fazla 90 saniye tut
const STAGED_USER_TTL_MS = 2 * 60 * 1000; // 2 adımlı girişte kullanıcı adını en fazla 2 dakika tut
const MAX_TRACKED_TABS = 64;
const MAX_DISMISSED_KEYS = 256;

const SESSION_DIGEST_SEED = (() => {
  try {
    if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
      const arr = new Uint32Array(4);
      crypto.getRandomValues(arr);
      return [arr[0] || 0x9e3779b9, arr[1] || 0x85ebca6b, arr[2] || 0xc2b2ae35, arr[3] || 0x27d4eb2f];
    }
  } catch {}
  return [0x9e3779b9, 0x85ebca6b, 0xc2b2ae35, 0x27d4eb2f];
})();

function hashDismissedKey(domain, username, password) {
  const input = `${domain}\0${String(username || '').trim().toLowerCase()}\0${String(password || '')}`;
  let h1 = SESSION_DIGEST_SEED[0] ^ 0xdeadbeef;
  let h2 = SESSION_DIGEST_SEED[1] ^ 0x41c6ce57;
  let h3 = SESSION_DIGEST_SEED[2] ^ 0x9e3779b9;
  let h4 = SESSION_DIGEST_SEED[3] ^ 0x85ebca6b;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
    h3 = Math.imul(h3 ^ (ch + i), 2246822507);
    h4 = Math.imul(h4 ^ (ch ^ i), 3266489909);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  h3 = Math.imul(h3 ^ (h3 >>> 16), 2246822507) ^ Math.imul(h4 ^ (h4 >>> 13), 3266489909);
  h4 = Math.imul(h4 ^ (h4 >>> 16), 2246822507) ^ Math.imul(h3 ^ (h3 >>> 13), 3266489909);
  return (
    (h1 >>> 0).toString(16).padStart(8, '0') +
    (h2 >>> 0).toString(16).padStart(8, '0') +
    (h3 >>> 0).toString(16).padStart(8, '0') +
    (h4 >>> 0).toString(16).padStart(8, '0')
  );
}

const MULTI_TENANT_SUFFIXES = new Set([
  'github.io', 'pages.dev', 'vercel.app', 'netlify.app', 'gitlab.io',
  'herokuapp.com', 'firebaseapp.com', 'fly.dev', 'render.com', 'onrender.com',
  'workers.dev', 'web.app', 'azurewebsites.net', 'cloudfront.net', 'railway.app',
  'up.railway.app', 'deno.dev', 'appspot.com', 'surge.sh', 'amplifyapp.com',
  'elasticbeanstalk.com', 's3.amazonaws.com', 'amazonaws.com', 'on.aws',
  'fastly.net', 'b-cdn.net', 'ngrok-free.app', 'ngrok-free.dev', 'ngrok.io',
  'glitch.me', 'myshopify.com', '000webhostapp.com', 'pipedream.net', 'pantheonsite.io',
  'wixsite.com', 'ghost.io', 'substack.com', 'azureedge.net', 'trafficmanager.net',
  'blob.core.windows.net', 'core.windows.net', 'azurestaticapps.net',
  'googleapis.com', 'cloudfunctions.net', 'r2.dev',
  'wordpress.com', 'blogspot.com', 'tumblr.com',
  'itch.io', 'notion.site', 'webflow.io', 'replit.app', 'run.app',
  'hf.space', 'trycloudflare.com', 'pythonanywhere.com',
  'eu.org', 'uk.com', 'us.com', 'duckdns.org', 'ddns.net',
  'csb.app', 'codesandbox.io', 'neocities.org', 'framer.app'
]);

const COMPOUND_CCTLD_SLDS = new Set([
  'co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'or', 'ne', 'go', 'gob',
  'mil', 'biz', 'info', 'gen', 'web', 'nom', 'bel', 'pol', 'k12', 'av',
  'dr', 'bbs', 'tsk', 'kep', 'me', 'firm', 'ind'
]);

function normDomainKey(d) {
  let s = String(d || '').trim().toLowerCase();
  if (!s) return '';
  if (!/^https?:\/\//.test(s)) s = 'https://' + s;
  try {
    return new URL(s).hostname.replace(/^www\./, '').replace(/\.+$/, '');
  } catch {
    const raw = String(d || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/^www\./, '').split('/')[0];
    if (raw.startsWith('[')) {
      const endBracket = raw.indexOf(']');
      return (endBracket !== -1 ? raw.slice(0, endBracket + 1) : raw).replace(/\.+$/, '');
    }
    if ((raw.match(/:/g) || []).length > 1) return raw.replace(/\.+$/, '');
    return raw.split(':')[0].trim().replace(/\.+$/, '');
  }
}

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

function getBaseSite(h) {
  const clean = normDomainKey(h);
  if (!clean) return '';
  if (clean === 'localhost' || isIpLiteralHost(clean)) return clean;
  if (isMultiTenantHost(clean)) return clean;
  const parts = clean.split('.');
  if (parts.length <= 2) return clean;
  const lastTwo = parts.slice(-2).join('.');
  if (isCompoundCcTldSuffix(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

function isSameSiteSafe(domainA, domainB) {
  const a = normDomainKey(domainA);
  const b = normDomainKey(domainB);
  if (!a || !b) return false;
  if (a === b) return true;
  if (isIpLiteralHost(a) || isIpLiteralHost(b)) return false;
  if (isMultiTenantHost(a) || isMultiTenantHost(b)) return false;
  if (isCompoundCcTldSuffix(a) || isCompoundCcTldSuffix(b)) return false;
  return getBaseSite(a) === getBaseSite(b);
}

function recordDismissedCredential(domain, username, password) {
  const nd = normDomainKey(domain);
  if (!nd || !password) return;
  sweepExpiredMemory();
  while (dismissedFingerprints.size >= MAX_DISMISSED_KEYS) {
    const oldestKey = dismissedFingerprints.keys().next().value;
    if (oldestKey === undefined) break;
    dismissedFingerprints.delete(oldestKey);
  }
  const now = Date.now();
  dismissedFingerprints.set(hashDismissedKey(nd, username, password), now);
  dismissedFingerprints.set(hashDismissedKey(nd, '', password), now);
}

function isCredentialDismissed(domain, username, password) {
  const nd = normDomainKey(domain);
  if (!nd) return false;
  if (excludedDomainsMemory.has(nd)) return true;
  if (!password) return false;
  const now = Date.now();
  const k1 = hashDismissedKey(nd, username, password);
  const k2 = hashDismissedKey(nd, '', password);
  for (const k of [k1, k2]) {
    const ts = dismissedFingerprints.get(k);
    if (ts) {
      if (now - ts < DISMISS_TTL_MS) return true;
      dismissedFingerprints.delete(k);
    }
  }
  return false;
}

function getActionApi() {
  return (typeof browser !== 'undefined' && browser.action) ? browser.action : (typeof chrome !== 'undefined' ? chrome.action : null);
}

function setPendingBadge(tabId) {
  if (!tabId) return;
  const actionApi = getActionApi();
  if (actionApi?.setBadgeText) {
    try {
      actionApi.setBadgeText({ text: '1', tabId });
      actionApi.setBadgeBackgroundColor?.({ color: '#5a9a6e', tabId });
    } catch {}
  }
}

function clearPendingForTab(tabId, notifyClose = false) {
  if (!tabId) return;
  const existing = pendingSaveByTab.get(tabId);
  if (existing) {
    existing.password = '';
    existing.username = '';
    pendingSaveByTab.delete(tabId);
  }
  const actionApi = getActionApi();
  if (actionApi?.setBadgeText) {
    try { actionApi.setBadgeText({ text: '', tabId }); } catch {}
  }
  if (notifyClose) {
    try {
      sendTabMessage(tabId, { type: 'fuin-close-save-prompt' });
    } catch {}
  }
}

function sweepExpiredMemory() {
  const now = Date.now();
  for (const [tabId, item] of pendingSaveByTab.entries()) {
    if (now - item.timestamp > PENDING_SAVE_TTL_MS) {
      clearPendingForTab(tabId, false);
    }
  }
  while (pendingSaveByTab.size > MAX_TRACKED_TABS) {
    const oldestTab = pendingSaveByTab.keys().next().value;
    if (oldestTab === undefined) break;
    clearPendingForTab(oldestTab, false);
  }
  for (const [tabId, staged] of stagedUsernameByTab.entries()) {
    if (now - staged.timestamp > STAGED_USER_TTL_MS) {
      staged.username = '';
      stagedUsernameByTab.delete(tabId);
    }
  }
  while (stagedUsernameByTab.size > MAX_TRACKED_TABS) {
    const oldestTab = stagedUsernameByTab.keys().next().value;
    if (oldestTab === undefined) break;
    const oldStaged = stagedUsernameByTab.get(oldestTab);
    if (oldStaged) oldStaged.username = '';
    stagedUsernameByTab.delete(oldestTab);
  }
  for (const [key, ts] of dismissedFingerprints.entries()) {
    if (now - ts > DISMISS_TTL_MS) {
      dismissedFingerprints.delete(key);
    }
  }
}

if (typeof chrome !== 'undefined' && chrome.tabs) {
  if (chrome.tabs.onUpdated) {
    chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
      sweepExpiredMemory();
      if (pendingReveal && pendingReveal.tabId === tabId) {
        const urlChanged = Boolean(changeInfo.url && pendingReveal.url && changeInfo.url !== pendingReveal.url);
        const loadingNew = Boolean(changeInfo.status === 'loading' && tab?.url && pendingReveal.url && tab.url !== pendingReveal.url);
        if (urlChanged || loadingNew) {
          pendingReveal.cancelled = true;
          try { pendingReveal.sendResponse({ error: 'navigation-cancelled' }); } catch {}
          pendingReveal = null;
        }
      }

      // Güvenlik: Sekme farklı bir siteye veya HTTP'ye geçerse bekleyen şifreyi ve 1. adım kullanıcı adını anında bellekten sil (Site Isolation koruması)
      const candidateUrl = changeInfo.url || tab?.url;
      if (candidateUrl && stagedUsernameByTab.has(tabId)) {
        const staged = stagedUsernameByTab.get(tabId);
        let keepStaged = false;
        try {
          const parsed = new URL(candidateUrl);
          if (parsed.protocol === 'https:' && isSameSiteSafe(parsed.hostname, staged.domain)) {
            keepStaged = true;
          }
        } catch {}
        if (!keepStaged) {
          staged.username = '';
          stagedUsernameByTab.delete(tabId);
        }
      }
      if (candidateUrl && inFlightSaveCheckByTab.has(tabId)) {
        const inFlight = inFlightSaveCheckByTab.get(tabId);
        let keepInFlight = false;
        try {
          const parsed = new URL(candidateUrl);
          if (parsed.protocol === 'https:' && isSameSiteSafe(parsed.hostname, inFlight.domain)) {
            keepInFlight = true;
          }
        } catch {}
        if (!keepInFlight) {
          inFlight.cancelled = true;
          inFlightSaveCheckByTab.delete(tabId);
        }
      }
      if (candidateUrl && pendingSaveByTab.has(tabId)) {
        const pending = pendingSaveByTab.get(tabId);
        let keep = false;
        try {
          const parsed = new URL(candidateUrl);
          if (parsed.protocol === 'https:' && isSameSiteSafe(parsed.hostname, pending.domain)) {
            keep = true;
          }
        } catch {}
        if (!keep) {
          clearPendingForTab(tabId, false);
          return;
        }
      }

      // Sayfa yönlendikten / yüklendikten sonra yalnızca aynı sitedeyse bekleyen kaydetme bildirimini tetikle
      // Not: Firefox'ta "tabs" izni olmadan tab.url undefined olabilir; bu durumda silme yapma (content script fuin-get-pending-save ile origin doğrulaması yapılır).
      if (changeInfo.status === 'complete') {
        const pending = pendingSaveByTab.get(tabId);
        if (pending) {
          const expiredOrDismissed =
            Date.now() - pending.timestamp >= PENDING_SAVE_TTL_MS ||
            isCredentialDismissed(pending.domain, pending.username, pending.password);
          if (expiredOrDismissed) {
            clearPendingForTab(tabId, false);
            return;
          }

          // Güvenlik: candidateUrl undefined ise (örn. Firefox'ta tabs izni yokken) düz metin şifre push edilmez.
          // Bunun yerine sıfır-gizli (zero-secret) bir kontrol sinyali gönderilir; content.js fuin-get-pending-save ile
          // sender.url doğrulaması yaptıktan sonra güvenli şekilde çeker.
          if (!candidateUrl) {
            setPendingBadge(tabId);
            sendTabMessage(tabId, { type: 'fuin-check-pending-save' });
            return;
          }

          let tabMatchesOrigin = false;
          try {
            const u = new URL(candidateUrl);
            tabMatchesOrigin = u.protocol === 'https:' && isSameSiteSafe(u.hostname, pending.domain);
          } catch {
            tabMatchesOrigin = false;
          }

          if (tabMatchesOrigin) {
            setPendingBadge(tabId);
            sendTabMessage(tabId, {
              type: 'fuin-trigger-save-prompt',
              candidate: pending,
              result: { action: pending.action, entryId: pending.entryId, shouldPrompt: true, locked: !!pending.locked }
            });
          } else {
            clearPendingForTab(tabId, false);
          }
        }
      }
    });
  }

  if (chrome.tabs.onRemoved) {
    chrome.tabs.onRemoved.addListener((tabId) => {
      const inFlight = inFlightSaveCheckByTab.get(tabId);
      if (inFlight) {
        inFlight.cancelled = true;
        inFlightSaveCheckByTab.delete(tabId);
      }
      clearPendingForTab(tabId, false);
      stagedUsernameByTab.delete(tabId);
      if (pendingReveal && pendingReveal.tabId === tabId) {
        pendingReveal.cancelled = true;
        try { pendingReveal.sendResponse({ error: 'navigation-cancelled' }); } catch {}
        pendingReveal = null;
      }
    });
  }
}

if (typeof chrome !== 'undefined' && chrome.commands?.onCommand) {
  chrome.commands.onCommand.addListener(async (command) => {
    if (command === 'autofill-credential') {
      const tab = await getActiveTab();
      if (tab?.id) {
        await sendTabMessage(tab.id, { type: 'fuin-trigger-fill' });
      }
    }
  });
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Güvenlik: Yalnızca Fuin uzantısının kendi ID'sinden gelen mesajları kabul et
  if (sender.id !== chrome.runtime.id) return;
  sweepExpiredMemory();

  const isInternalExtension = sender.id === chrome.runtime.id && !sender.tab;
  
  if (isInternalExtension) {
    if (msg.type === 'fuin-lookup' && msg.domain) {
      askFuinWithProtocol({ type: 'lookup', domain: String(msg.domain).slice(0, 253) }).then(sendResponse);
      return true;
    }
    if (msg.type === 'fuin-reveal' && msg.entryId && msg.domain) {
      askFuinWithProtocol({ type: 'reveal', entryId: String(msg.entryId).slice(0, 128), domain: String(msg.domain).slice(0, 253) }).then(sendResponse);
      return true;
    }
    if (msg.type === 'fuin-copy-secure' && msg.entryId) {
      const allowedFields = new Set(['username', 'password', 'totp', 'cardNumber', 'cardCvv', 'secureNote']);
      const field = allowedFields.has(msg.field) ? msg.field : 'password';
      if ((field === 'username' || field === 'password' || field === 'totp') && !msg.domain) return;
      askFuinWithProtocol({
        type: 'copy-secure',
        entryId: String(msg.entryId).slice(0, 128),
        domain: String(msg.domain || '').slice(0, 253),
        field
      }).then(sendResponse);
      return true;
    }
    if (msg.type === 'fuin-list-vault-items') {
      askFuinWithProtocol({ type: 'list-vault-items' }).then(sendResponse);
      return true;
    }
    if (msg.type === 'fuin-open-app') {
      askFuin({ type: 'open-app' }).then(sendResponse);
      return true;
    }
    if (msg.type === 'fuin-handshake') {
      checkHostHandshake(!!msg.force).then(sendResponse);
      return true;
    }
    if (msg.type === 'fuin-get-pending-save-popup') {
      (async () => {
        if (inFlightSaveCheckByTab.size > 0) {
          const matchingFlights = [];
          for (const entry of inFlightSaveCheckByTab.values()) {
            if (!msg.domain || isSameSiteSafe(entry.domain, msg.domain)) {
              matchingFlights.push(Promise.resolve(entry.promise).catch(() => null));
            }
          }
          if (matchingFlights.length > 0) {
            await Promise.all(matchingFlights);
          }
        }
        let found = null;
        for (const [tId, p] of pendingSaveByTab.entries()) {
          if (msg.domain && isSameSiteSafe(p.domain, msg.domain)) {
            if (Date.now() - p.timestamp < PENDING_SAVE_TTL_MS && !isCredentialDismissed(p.domain, p.username, p.password)) {
              found = { ...p, tabId: tId };
              break;
            }
          }
        }
        sendResponse(found ? { hasPending: true, item: found } : { hasPending: false });
      })();
      return true;
    }
    if (msg.type === 'fuin-save-credential' && msg.password) {
      if (typeof msg.password !== 'string' || msg.password.length > 1024) return;
      const tabId = msg.tabId;
      askFuinWithProtocol({
        type: 'save-credential',
        domain: String(msg.domain || '').slice(0, 253),
        username: String(msg.username || '').slice(0, 512),
        password: msg.password,
        updateEntryId: msg.updateEntryId ? String(msg.updateEntryId).slice(0, 128) : undefined
      }).then((res) => {
        if (res && res.ok) {
          recordDismissedCredential(msg.domain, msg.username, msg.password);
          clearPendingForTab(tabId, true);
        }
        sendResponse(res);
      });
      return true;
    }
    if (msg.type === 'fuin-dismiss-save') {
      const tabId = msg.tabId;
      const existing = tabId ? pendingSaveByTab.get(tabId) : null;
      if (existing) {
        recordDismissedCredential(existing.domain, existing.username, existing.password);
      } else if (msg.domain && msg.password) {
        recordDismissedCredential(msg.domain, msg.username, msg.password);
      }
      clearPendingForTab(tabId, true);
      sendResponse({ ok: true });
      return true;
    }
    return;
  }

  // Content script'lerden gelen mesajlar
  // Güvenlik: Yalnızca en üst pencereden (top frame) gelen mesajları kabul et.
  // Alt iframelerden (subframe) gelen istekler domain taklidi riskine karşı engellenir.
  if (sender.frameId !== undefined && sender.frameId !== 0) return;

  // Not: Firefox MV3'te "tabs" izni olmadan sender.tab.url undefined olabilir;
  // top-frame (sender.frameId === 0) content script'in sender.url alanı kullanılır.
  const rawTabUrl = sender.tab?.url || (sender.tab && sender.frameId === 0 ? sender.url : null);
  if (!rawTabUrl) return;

  let actualDomain;
  let actualOrigin;
  try {
    const parsedTabUrl = new URL(rawTabUrl);
    if (parsedTabUrl.protocol !== 'https:') return;
    if (sender.url) {
      const parsedSenderUrl = new URL(sender.url);
      const sameSiteSubmit = (msg.type === 'fuin-form-submitted' || msg.type === 'fuin-stage-username') &&
        isSameSiteSafe(parsedSenderUrl.hostname, parsedTabUrl.hostname);
      if (parsedSenderUrl.protocol !== 'https:' || (parsedSenderUrl.origin !== parsedTabUrl.origin && !sameSiteSubmit)) return;
      actualDomain = sameSiteSubmit ? parsedSenderUrl.hostname : parsedTabUrl.hostname;
      actualOrigin = sameSiteSubmit ? parsedSenderUrl.origin : parsedTabUrl.origin;
    } else {
      actualDomain = parsedTabUrl.hostname;
      actualOrigin = parsedTabUrl.origin;
    }
  } catch { return; }

  if (!actualDomain || typeof actualDomain !== 'string' || actualDomain.length > 253) return;
  if (!actualOrigin || typeof actualOrigin !== 'string' || actualOrigin.length > 260) return;

  if (msg.type === 'fuin-lookup') {
    askFuinWithProtocol({ type: 'lookup', domain: actualDomain }).then(sendResponse);
    return true;
  }
  if (msg.type === 'fuin-passkey-create') {
    const p = msg.payload && typeof msg.payload === 'object' ? msg.payload : {};
    askFuinWithProtocol({
      type: 'passkey-create',
      origin: actualOrigin,
      hostname: actualDomain,
      rpId: typeof p.rpId === 'string' ? p.rpId.slice(0, 253) : actualDomain,
      rpName: typeof p.rpName === 'string' ? p.rpName.slice(0, 128) : actualDomain,
      userIdB64u: typeof p.userIdB64u === 'string' ? p.userIdB64u.slice(0, 256) : '',
      userName: typeof p.userName === 'string' ? p.userName.slice(0, 256) : '',
      userDisplayName: typeof p.userDisplayName === 'string' ? p.userDisplayName.slice(0, 256) : '',
      challengeB64u: typeof p.challengeB64u === 'string' ? p.challengeB64u.slice(0, 512) : '',
      pubKeyCredParams: Array.isArray(p.pubKeyCredParams) ? p.pubKeyCredParams.slice(0, 16) : [],
      excludeCredentials: Array.isArray(p.excludeCredentials) ? p.excludeCredentials.slice(0, 32) : []
    }).then((res) => {
      if (res && res.ok && res.credential && !res.fallback) {
        sendResponse({ ok: true, credential: res.credential });
      } else {
        sendResponse({ fallback: true, error: res?.error || 'unavailable' });
      }
    });
    return true;
  }
  if (msg.type === 'fuin-passkey-get') {
    const p = msg.payload && typeof msg.payload === 'object' ? msg.payload : {};
    askFuinWithProtocol({
      type: 'passkey-get',
      origin: actualOrigin,
      hostname: actualDomain,
      rpId: typeof p.rpId === 'string' ? p.rpId.slice(0, 253) : actualDomain,
      challengeB64u: typeof p.challengeB64u === 'string' ? p.challengeB64u.slice(0, 512) : '',
      allowCredentials: Array.isArray(p.allowCredentials) ? p.allowCredentials.slice(0, 32) : []
    }).then((res) => {
      if (res && res.ok && res.credential && !res.fallback) {
        sendResponse({ ok: true, credential: res.credential });
      } else {
        sendResponse({ fallback: true, error: res?.error || 'unavailable' });
      }
    });
    return true;
  }
  if (msg.type === 'fuin-open-app') {
    askFuin({ type: 'open-app' }).then(sendResponse);
    return true;
  }
  if (msg.type === 'fuin-stage-username' && msg.username) {
    const tabId = sender.tab?.id;
    const cleanUser = typeof msg.username === 'string' ? msg.username.trim().slice(0, 512) : '';
    if (tabId && cleanUser) {
      stagedUsernameByTab.set(tabId, {
        domain: actualDomain,
        username: cleanUser,
        timestamp: Date.now()
      });
    }
    sendResponse({ ok: true });
    return true;
  }
  if (msg.type === 'fuin-get-pending-save') {
    const tabId = sender.tab?.id;
    (async () => {
      if (tabId && inFlightSaveCheckByTab.has(tabId)) {
        try { await inFlightSaveCheckByTab.get(tabId)?.promise; } catch {}
      }
      if (tabId && pendingSaveByTab.has(tabId)) {
        const p = pendingSaveByTab.get(tabId);
        if (
          isSameSiteSafe(actualDomain, p.domain) &&
          Date.now() - p.timestamp < PENDING_SAVE_TTL_MS &&
          !isCredentialDismissed(p.domain, p.username, p.password)
        ) {
          setPendingBadge(tabId);
          sendResponse({ hasPending: true, candidate: p, result: { action: p.action, entryId: p.entryId, shouldPrompt: true, locked: !!p.locked } });
          return;
        } else {
          clearPendingForTab(tabId, false);
        }
      }
      sendResponse({ hasPending: false });
    })();
    return true;
  }
  if (msg.type === 'fuin-dismiss-save') {
    const tabId = sender.tab?.id;
    const existing = tabId ? pendingSaveByTab.get(tabId) : null;
    if (existing) {
      recordDismissedCredential(existing.domain, existing.username, existing.password);
    }
    if (msg.password) {
      recordDismissedCredential(actualDomain, msg.username, msg.password);
    }
    clearPendingForTab(tabId, false);
    sendResponse({ ok: true });
    return true;
  }
  if (msg.type === 'fuin-exclude-domain') {
    const tabId = sender.tab?.id;
    const existing = tabId ? pendingSaveByTab.get(tabId) : null;
    const targetDom = normDomainKey(existing?.domain || actualDomain);
    if (targetDom && targetDom.length <= 253) {
      excludedDomainsMemory.add(targetDom);
      askFuinWithProtocol({ type: 'exclude-domain', domain: targetDom }).catch(() => {});
    }
    clearPendingForTab(tabId, true);
    sendResponse({ ok: true });
    return true;
  }
  if (msg.type === 'fuin-form-submitted' && msg.password) {
    if (typeof msg.password !== 'string' || msg.password.length > 1024 || msg.password.length < 2) return;
    let cleanUser = typeof msg.username === 'string' ? msg.username.trim().slice(0, 512) : '';
    const tabId = sender.tab?.id;
    if (!cleanUser && tabId && stagedUsernameByTab.has(tabId)) {
      const staged = stagedUsernameByTab.get(tabId);
      if (staged && isSameSiteSafe(actualDomain, staged.domain) && (Date.now() - staged.timestamp < STAGED_USER_TTL_MS)) {
        cleanUser = staged.username;
      }
      stagedUsernameByTab.delete(tabId);
    } else if (tabId) {
      stagedUsernameByTab.delete(tabId);
    }
    if (isCredentialDismissed(actualDomain, cleanUser, msg.password)) {
      sendResponse({ shouldPrompt: false, dismissed: true });
      return true;
    }
    const inFlightEntry = { domain: actualDomain, cancelled: false, promise: null };
    const checkPromise = askFuinWithProtocol({
      type: 'check-save-candidate',
      domain: actualDomain,
      username: cleanUser,
      password: msg.password
    }).then((res) => {
      if (inFlightEntry.cancelled) {
        sendResponse({ shouldPrompt: false, cancelled: true });
        return;
      }
      const isLockedState = res && (res.error === 'locked' || res.error === 'fuin-not-running' || res.error === 'native-host-unreachable');
      const shouldStage = Boolean((res && res.shouldPrompt) || isLockedState);
      if (shouldStage && !isCredentialDismissed(actualDomain, cleanUser, msg.password)) {
        const finalUser = (res && res.username) || cleanUser || '';
        const item = {
          domain: actualDomain,
          username: finalUser,
          password: msg.password,
          action: (res && res.action) || 'save',
          entryId: (res && res.entryId) || null,
          locked: Boolean(isLockedState),
          timestamp: Date.now()
        };
        const promptResult = isLockedState
          ? { shouldPrompt: true, action: 'save', entryId: null, locked: true, username: finalUser }
          : res;
        if (tabId) {
          pendingSaveByTab.set(tabId, item);
          setPendingBadge(tabId);
          sendTabMessage(tabId, { type: 'fuin-trigger-save-prompt', candidate: item, result: promptResult }).then((ack) => {
            if (!ack && pendingSaveByTab.get(tabId) === item && !isCredentialDismissed(item.domain, item.username, item.password)) {
              setTimeout(() => {
                if (pendingSaveByTab.get(tabId) === item && !isCredentialDismissed(item.domain, item.username, item.password)) {
                  sendTabMessage(tabId, { type: 'fuin-trigger-save-prompt', candidate: item, result: promptResult });
                }
              }, 400);
            }
          });
        }
        sendResponse(promptResult);
        return;
      }
      sendResponse(res);
    }).catch(() => {
      sendResponse({ shouldPrompt: false });
    }).finally(() => {
      if (tabId && inFlightSaveCheckByTab.get(tabId) === inFlightEntry) {
        inFlightSaveCheckByTab.delete(tabId);
      }
    });
    inFlightEntry.promise = checkPromise;
    if (tabId) {
      inFlightSaveCheckByTab.set(tabId, inFlightEntry);
    }
    return true;
  }
  if (msg.type === 'fuin-check-save-candidate' && msg.password) {
    if (typeof msg.password !== 'string' || msg.password.length > 1024) return;
    askFuinWithProtocol({
      type: 'check-save-candidate',
      domain: actualDomain,
      username: typeof msg.username === 'string' ? msg.username.slice(0, 512) : '',
      password: msg.password
    }).then(sendResponse);
    return true;
  }
  if (msg.type === 'fuin-save-credential' && msg.password) {
    if (typeof msg.password !== 'string' || msg.password.length > 1024 || msg.password.length < 2) return;
    const cleanUser = typeof msg.username === 'string' ? msg.username.slice(0, 512) : '';
    const cleanUpdateId = typeof msg.updateEntryId === 'string' ? msg.updateEntryId.slice(0, 128) : undefined;
    const tabId = sender.tab?.id;
    const pendingItem = tabId ? pendingSaveByTab.get(tabId) : null;
    const saveDomain = (pendingItem && isSameSiteSafe(actualDomain, pendingItem.domain))
      ? pendingItem.domain
      : actualDomain;
    askFuinWithProtocol({
      type: 'save-credential',
      domain: saveDomain,
      username: cleanUser,
      password: msg.password,
      updateEntryId: cleanUpdateId
    }).then((res) => {
      if (res && res.ok) {
        recordDismissedCredential(saveDomain, cleanUser, msg.password);
        clearPendingForTab(tabId, false);
      }
      sendResponse(res);
    });
    return true;
  }
  if (msg.type === 'fuin-reveal') {
    if (!msg.entryId || typeof msg.entryId !== 'string' || msg.entryId.length > 128) {
      sendResponse({ error: 'invalid-entry-id' });
      return;
    }
    if (pendingReveal !== null) {
      sendResponse({ error: 'busy' });
      return;
    }
    // Reveal işlemi kullanıcı onayı (user gesture) doğrulaması gerektirir, 
    // bunu content.js e.isTrusted ile sağlar
    const tabId = sender.tab?.id;
    const reqUrl = rawTabUrl || sender.tab?.url || sender.url;
    const currentReveal = {
      tabId,
      url: reqUrl,
      domain: actualDomain,
      sendResponse,
      cancelled: false
    };
    pendingReveal = currentReveal;

    askFuinWithProtocol({ type: 'reveal', entryId: msg.entryId, domain: actualDomain }).then((res) => {
      if (pendingReveal === currentReveal) {
        pendingReveal = null;
      }
      if (currentReveal.cancelled) {
        try { sendResponse({ error: 'navigation-cancelled' }); } catch {}
        return;
      }
      sendResponse(res);
    }).catch(() => {
      if (pendingReveal === currentReveal) {
        pendingReveal = null;
      }
      sendResponse({ error: 'internal-error' });
    });
    return true;
  }
});
