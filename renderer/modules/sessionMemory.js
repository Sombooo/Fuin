// ═══════════════════════════════════════════════════════════════════
// FUIN SESSION MEMORY MODULE
// renderer/modules/sessionMemory.js
//
// RAM-only AES-GCM secret field protection, legacy artifact scrubbing,
// tag normalization, custom field secret transforms, and attachment
// secret transforms.
// ═══════════════════════════════════════════════════════════════════

(function (global) {
  'use strict';

  const RAM_SECRET_FIELDS = [
    'password',
    'totp',
    'cardNumber',
    'cardCvv',
    'cardPin',
    'secureNote',
    'sshPrivateKey',
    'passkeyPrivateKey',
  ];

  const ATT_MAX_PER_ENTRY = 5;

  function resolveCrypto() {
    if (typeof globalThis !== 'undefined' && globalThis.crypto) return globalThis.crypto;
    if (typeof crypto !== 'undefined') return crypto;
    return null;
  }

  function scrubLegacySecret(field, val) {
    return field !== 'password' && val === '[object Object]' ? '' : val;
  }

  async function memDecrypt(encObj, sessionKey) {
    if (!encObj) return '';
    if (typeof encObj === 'string') return encObj;
    const webCrypto = resolveCrypto();
    if (!webCrypto || !webCrypto.subtle || !sessionKey) return '';
    try {
      const iv = new Uint8Array(encObj.iv);
      const data = new Uint8Array(encObj.data);
      const dec = await webCrypto.subtle.decrypt({ name: 'AES-GCM', iv }, sessionKey, data);
      const str = new TextDecoder().decode(dec);
      new Uint8Array(dec).fill(0);
      return str;
    } catch {
      return '';
    }
  }

  async function memEncrypt(text, sessionKey) {
    if (text === null || text === undefined || text === '') return null;
    if (typeof text === 'object') {
      // Recover valid session-encrypted object instead of coercing to "[object Object]"
      if (Array.isArray(text.iv) && Array.isArray(text.data)) {
        const recovered = await memDecrypt(text, sessionKey);
        if (!recovered) return null;
        text = recovered;
      } else {
        return null;
      }
    }
    const webCrypto = resolveCrypto();
    if (!webCrypto || !webCrypto.subtle || !sessionKey) {
      throw new Error('Session encryption key unavailable');
    }
    const iv = webCrypto.getRandomValues(new Uint8Array(12));
    const encoded = new TextEncoder().encode(String(text));
    try {
      const cipher = await webCrypto.subtle.encrypt({ name: 'AES-GCM', iv }, sessionKey, encoded);
      return { iv: Array.from(iv), data: Array.from(new Uint8Array(cipher)) };
    } finally {
      encoded.fill(0);
    }
  }

  async function transformAttachmentsSecrets(list, fn, maxPerEntry = ATT_MAX_PER_ENTRY) {
    if (!Array.isArray(list) || list.length === 0) return [];
    const webCrypto = resolveCrypto();
    const out = [];
    for (const att of list.slice(0, maxPerEntry)) {
      if (!att || typeof att !== 'object') continue;
      const rawData = att.data;
      if (!rawData) continue;
      const converted = await fn(rawData);
      if (!converted) continue;
      out.push({
        id:
          typeof att.id === 'string' && att.id.trim()
            ? att.id
            : webCrypto && typeof webCrypto.randomUUID === 'function'
              ? webCrypto.randomUUID()
              : `att-${Date.now()}-${out.length}`,
        name: typeof att.name === 'string' && att.name.trim() ? att.name.trim().slice(0, 128) : 'attachment.bin',
        mime: typeof att.mime === 'string' && att.mime.trim() ? att.mime.trim().slice(0, 80) : 'application/octet-stream',
        size: Number.isFinite(Number(att.size)) ? Math.max(0, Math.floor(Number(att.size))) : 0,
        sha256: typeof att.sha256 === 'string' ? att.sha256 : '',
        addedAt: Number.isFinite(Number(att.addedAt)) ? Math.floor(Number(att.addedAt)) : 0,
        data: converted,
      });
    }
    return out;
  }

  async function transformHistorySecrets(history, fn, fallbackEmpty) {
    if (!Array.isArray(history)) return [];
    return Promise.all(
      history.map(async (h) => {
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
        if (Array.isArray(h.attachments)) {
          out.attachments = await transformAttachmentsSecrets(h.attachments, fn);
        }
        return out;
      })
    );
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
      const label =
        typeof f.label === 'string'
          ? f.label.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 64)
          : '';
      if (!label || label === '__proto__' || label === 'constructor' || label === 'prototype') continue;
      const hidden = Boolean(f.hidden);
      const val = f.value === undefined || f.value === null ? '' : f.value;
      out.push({ label, value: val, hidden });
      if (out.length >= 20) break;
    }
    return out;
  }

  async function transformCustomFieldsSecrets(fields, fn, sessionKey) {
    const clean = normalizeCustomFields(fields);
    return Promise.all(
      clean.map(async (f) => {
        if (!f.hidden) {
          const plain = typeof f.value === 'string' ? f.value : f.value ? await memDecrypt(f.value, sessionKey) : '';
          return { label: f.label, value: plain, hidden: false };
        }
        const raw = typeof f.value === 'string' ? scrubLegacySecret('password', f.value) : f.value;
        const converted = await fn(raw);
        return { label: f.label, value: converted, hidden: true };
      })
    );
  }

  const exported = {
    RAM_SECRET_FIELDS,
    ATT_MAX_PER_ENTRY,
    memEncrypt,
    memDecrypt,
    scrubLegacySecret,
    transformHistorySecrets,
    normalizeTags,
    normalizeCustomFields,
    transformCustomFieldsSecrets,
    transformAttachmentsSecrets,
  };

  if (typeof window !== 'undefined') {
    window.FuinSessionMemory = exported;
  }
  if (typeof global !== 'undefined') {
    global.FuinSessionMemory = exported;
  }
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exported;
  }
})(typeof window !== 'undefined' ? window : globalThis);
