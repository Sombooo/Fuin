'use strict';

/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * FUIN IMPORT SERVICE: onePuxImporter.js
 *
 * Pure Node.js (zero external deps) 1Password `.1pux` ZIP + `export.data` parser:
 *   - Central Directory ZIP reader (supports 1Password 8 streaming bit-3 descriptors)
 *   - Rejects encrypted ZIP entries, path traversal, NUL/backslash names, bad CRCs
 *   - Strict decompression caps (50 MB export.data, 512 KB/attachment, 8 MB total)
 *   - Supports Logins (001), Passwords (005), Credit Cards (002), Secure Notes (003),
 *     SSH Keys (110), Identity / API Credential / other items (as structured note)
 *   - Preserves password whitespace verbatim, TOTP, password history (cap 5),
 *     custom fields (cap 20, concealed->hidden), tags, favorites, and attachments
 * ═══════════════════════════════════════════════════════════════════════════════
 */

const crypto = require('crypto');
const zlib = require('zlib');
const path = require('path');
const attachmentService = require('../attachmentService');

const MAX_ZIP_ENTRIES = 10000;
const MAX_EXPORT_DATA_BYTES = 50 * 1024 * 1024;
const MAX_TOTAL_ARCHIVE_BYTES = 64 * 1024 * 1024;
const MAX_CUSTOM_FIELDS = 20;
const MAX_PASSWORD_HISTORY = 5;
const MAX_TAGS = 20;
const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function generateUUID() {
  if (typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  const b = crypto.randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = b.toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

function validateZipEntryName(rawName) {
  if (typeof rawName !== 'string' || !rawName) {
    throw new Error('Invalid ZIP entry name');
  }
  if (rawName.includes('\0') || rawName.includes('\\')) {
    throw new Error(`Unsafe ZIP entry path: ${rawName}`);
  }
  if (rawName.startsWith('/') || /^[a-zA-Z]:/.test(rawName)) {
    throw new Error(`Absolute ZIP entry path rejected: ${rawName}`);
  }
  const normalized = path.posix.normalize(rawName);
  if (normalized === '..' || normalized.startsWith('../') || normalized.includes('/../')) {
    throw new Error(`ZIP path traversal rejected: ${rawName}`);
  }
  return normalized;
}

function findEocdOffset(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 22) {
    throw new Error('Invalid .1pux archive: file too small');
  }
  const minOffset = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= minOffset; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      const commentLen = buf.readUInt16LE(i + 20);
      if (i + 22 + commentLen === buf.length) {
        return i;
      }
    }
  }
  throw new Error('Invalid .1pux archive: End of Central Directory not found');
}

/**
 * Extracts entries from a ZIP buffer strictly via Central Directory headers
 * so streaming data-descriptor (GP flag bit 3) `.1pux` archives work reliably.
 */
function extractZipEntries(buf, opts = {}) {
  const input = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  if (input.length === 0 || input.length > MAX_TOTAL_ARCHIVE_BYTES) {
    throw new Error('Invalid .1pux archive size');
  }

  const maxExportBytes = opts.maxExportDataBytes || MAX_EXPORT_DATA_BYTES;
  const maxAttBytes = opts.maxAttachmentBytes || attachmentService.MAX_ATTACHMENT_BYTES;
  const maxVaultAttBytes = opts.maxVaultAttachmentBytes || attachmentService.MAX_VAULT_ATTACHMENT_BYTES;

  const eocdOffset = findEocdOffset(input);
  const totalEntries = input.readUInt16LE(eocdOffset + 10);
  const cdSize = input.readUInt32LE(eocdOffset + 12);
  const cdOffset = input.readUInt32LE(eocdOffset + 16);

  if (totalEntries === 0 || totalEntries > MAX_ZIP_ENTRIES) {
    throw new Error('Invalid .1pux archive entry count');
  }
  if (cdOffset + cdSize > eocdOffset) {
    throw new Error('Invalid .1pux archive: corrupt Central Directory bounds');
  }

  let exportDataBuf = null;
  const fileEntries = new Map();
  const seenNames = new Set();
  let totalAttBytes = 0;
  let totalDecompressedBytes = 0;
  let attDecompressAttempts = 0;
  const maxTotalDecompress = opts.maxTotalDecompressedBytes || MAX_TOTAL_ARCHIVE_BYTES;
  const maxAttAttempts = opts.maxAttachmentAttempts || 200;
  const cdEnd = cdOffset + cdSize;
  let pos = cdOffset;

  try {
    for (let i = 0; i < totalEntries; i++) {
      if (pos + 46 > cdEnd) {
        throw new Error('Truncated Central Directory entry');
      }
      const sig = input.readUInt32LE(pos);
      if (sig !== 0x02014b50) {
        throw new Error('Invalid Central Directory signature');
      }

      const flags = input.readUInt16LE(pos + 8);
      const method = input.readUInt16LE(pos + 10);
      const expectedCrc = input.readUInt32LE(pos + 16);
      const compressedSize = input.readUInt32LE(pos + 20);
      const uncompressedSize = input.readUInt32LE(pos + 24);
      const nameLen = input.readUInt16LE(pos + 28);
      const extraLen = input.readUInt16LE(pos + 30);
      const commentLen = input.readUInt16LE(pos + 32);
      const localHeaderOffset = input.readUInt32LE(pos + 42);

      if (pos + 46 + nameLen + extraLen + commentLen > cdEnd) {
        throw new Error('Truncated Central Directory metadata');
      }

      const rawName = input.subarray(pos + 46, pos + 46 + nameLen).toString('utf8');
      pos += 46 + nameLen + extraLen + commentLen;

      const entryName = validateZipEntryName(rawName);
      if (entryName.endsWith('/')) continue; // directory entry

      if ((flags & 0x01) !== 0) {
        throw new Error('Encrypted .1pux ZIP entries are not supported');
      }

      const isExportData = entryName === 'export.data';
      const isAttachment = entryName.startsWith('files/') && entryName.length > 6;
      if (!isExportData && !isAttachment) {
        continue;
      }

      if (seenNames.has(entryName)) {
        throw new Error(`Duplicate ZIP entry rejected: ${entryName}`);
      }
      seenNames.add(entryName);

      const sizeLimit = isExportData ? maxExportBytes : maxAttBytes;
      if (uncompressedSize > sizeLimit) {
        if (isExportData) {
          throw new Error('export.data exceeds maximum allowed size');
        }
        continue;
      }
      if (isAttachment) {
        if (attDecompressAttempts >= maxAttAttempts) continue;
        if (totalAttBytes + uncompressedSize > maxVaultAttBytes) continue;
      }
      if (totalDecompressedBytes >= maxTotalDecompress) {
        if (isExportData) throw new Error('Archive exceeds total decompression budget');
        continue;
      }

      if (method !== 0 && method !== 8) {
        if (isExportData) {
          throw new Error(`Unsupported ZIP compression method: ${method}`);
        }
        continue;
      }

      if (localHeaderOffset + 30 > input.length) {
        throw new Error('Invalid local file header offset');
      }
      if (input.readUInt32LE(localHeaderOffset) !== 0x04034b50) {
        throw new Error('Invalid local file header signature');
      }
      const lfhNameLen = input.readUInt16LE(localHeaderOffset + 26);
      const lfhExtraLen = input.readUInt16LE(localHeaderOffset + 28);
      const dataStart = localHeaderOffset + 30 + lfhNameLen + lfhExtraLen;
      const dataEnd = dataStart + compressedSize;
      if (dataStart > input.length || dataEnd > input.length || dataEnd < dataStart) {
        throw new Error('ZIP entry payload out of bounds');
      }

      const effectiveLimit = Math.min(sizeLimit, maxTotalDecompress - totalDecompressedBytes);
      const compressed = input.subarray(dataStart, dataEnd);
      if (isAttachment) attDecompressAttempts += 1;

      let data;
      if (method === 0) {
        if (compressed.length > effectiveLimit) {
          if (isExportData) throw new Error('export.data exceeds maximum allowed size');
          totalDecompressedBytes += effectiveLimit;
          continue;
        }
        data = Buffer.from(compressed);
      } else {
        try {
          data = zlib.inflateRawSync(compressed, { maxOutputLength: effectiveLimit });
        } catch (err) {
          totalDecompressedBytes += effectiveLimit;
          if (isExportData) {
            throw new Error(`Failed to decompress export.data: ${err.message}`);
          }
          continue;
        }
      }

      totalDecompressedBytes += data.length;
      if (data.length > effectiveLimit) {
        data.fill(0);
        if (isExportData) throw new Error('export.data exceeds maximum allowed size');
        continue;
      }

      const actualCrc = crc32(data);
      if (actualCrc !== expectedCrc) {
        data.fill(0);
        throw new Error(`CRC-32 mismatch for ZIP entry: ${entryName}`);
      }

      if (isExportData) {
        exportDataBuf = data;
      } else {
        if (totalAttBytes + data.length > maxVaultAttBytes) {
          data.fill(0);
          continue;
        }
        totalAttBytes += data.length;
        fileEntries.set(entryName, data);
      }
    }

    if (!exportDataBuf) {
      throw new Error('Missing export.data inside .1pux archive');
    }

    return { exportDataBuf, fileEntries };
  } catch (err) {
    if (exportDataBuf) exportDataBuf.fill(0);
    for (const b of fileEntries.values()) b.fill(0);
    fileEntries.clear();
    throw err;
  }
}

function safeJsonParse(str) {
  return JSON.parse(str, (key, value) => {
    if (DANGEROUS_KEYS.has(key)) return undefined;
    return value;
  });
}

function normalizeTimestampMs(val, fallback) {
  const n = Number(val);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return n < 1e12 ? Math.round(n * 1000) : Math.round(n);
}

function deriveTitleFromUrl(url) {
  if (!url) return '';
  const androidMatch = String(url).match(/^android:\/\/[^@]+@([^/\s?#]+)/i);
  if (androidMatch && androidMatch[1]) return androidMatch[1];
  try {
    return new URL(url).hostname || url;
  } catch {
    return url;
  }
}

function normalizeCardBrand(raw) {
  if (typeof raw !== 'string') return '';
  const lower = raw.trim().toLowerCase();
  const map = {
    mc: 'Mastercard',
    mastercard: 'Mastercard',
    'master card': 'Mastercard',
    visa: 'Visa',
    amex: 'Amex',
    'american express': 'Amex',
    discover: 'Discover',
    troy: 'Troy',
    jcb: 'JCB',
    maestro: 'Maestro',
  };
  return Object.prototype.hasOwnProperty.call(map, lower) ? map[lower] : '';
}

function formatCardExpiry(monthYear, monthVal, yearVal) {
  if (monthYear !== undefined && monthYear !== null && monthYear !== '') {
    const s = String(monthYear).replace(/\D/g, '');
    if (s.length === 6) {
      const y = s.slice(2, 4);
      const m = s.slice(4, 6);
      return `${m}/${y}`;
    }
    if (s.length === 4) {
      return `${s.slice(2, 4)}/${s.slice(0, 2)}`;
    }
  }
  const m = monthVal !== undefined && monthVal !== null ? String(monthVal).replace(/\D/g, '') : '';
  const y = yearVal !== undefined && yearVal !== null ? String(yearVal).replace(/\D/g, '') : '';
  if (m && y) {
    return `${m.padStart(2, '0')}/${y.length > 2 ? y.slice(-2) : y.padStart(2, '0')}`;
  }
  return '';
}

function extractPrimaryUrl(overview) {
  if (!overview || typeof overview !== 'object') return '';
  if (typeof overview.url === 'string' && overview.url.trim()) {
    return overview.url.trim();
  }
  if (Array.isArray(overview.urls)) {
    for (const u of overview.urls) {
      if (typeof u === 'string' && u.trim()) return u.trim();
      if (u && typeof u === 'object' && typeof u.url === 'string' && u.url.trim()) {
        return u.url.trim();
      }
    }
  }
  return '';
}

function sanitizeTags(rawTags) {
  if (!Array.isArray(rawTags)) return [];
  const seen = new Set();
  const out = [];
  for (const t of rawTags) {
    if (out.length >= MAX_TAGS) break;
    if (typeof t !== 'string') continue;
    const clean = t.trim().slice(0, 48);
    if (!clean) continue;
    const key = clean.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(clean);
    }
  }
  return out;
}

function extractFieldScalar(field) {
  if (!field || typeof field !== 'object') return { text: '', hidden: false, totp: '', sshKey: null, file: null };
  const val = field.value;
  if (typeof val === 'string') {
    return { text: val, hidden: false, totp: '', sshKey: null, file: null };
  }
  if (typeof val === 'number' || typeof val === 'boolean') {
    return { text: String(val), hidden: false, totp: '', sshKey: null, file: null };
  }
  if (!val || typeof val !== 'object') {
    return { text: '', hidden: false, totp: '', sshKey: null, file: null };
  }
  if (typeof val.totp === 'string' && val.totp.trim()) {
    return { text: '', hidden: true, totp: val.totp.trim(), sshKey: null, file: null };
  }
  if (val.sshKey && typeof val.sshKey === 'object') {
    return { text: '', hidden: true, totp: '', sshKey: val.sshKey, file: null };
  }
  if (val.file && typeof val.file === 'object') {
    return { text: '', hidden: false, totp: '', sshKey: null, file: val.file };
  }
  if (typeof val.concealed === 'string') {
    return { text: val.concealed, hidden: true, totp: '', sshKey: null, file: null };
  }
  if (typeof val.creditCardNumber === 'string') {
    return { text: val.creditCardNumber, hidden: true, totp: '', sshKey: null, file: null };
  }
  if (typeof val.creditCardType === 'string') {
    return { text: val.creditCardType, hidden: false, totp: '', sshKey: null, file: null };
  }
  if (typeof val.string === 'string') {
    return { text: val.string, hidden: false, totp: '', sshKey: null, file: null };
  }
  if (typeof val.email === 'object' && val.email && typeof val.email.email_address === 'string') {
    return { text: val.email.email_address, hidden: false, totp: '', sshKey: null, file: null };
  }
  if (typeof val.url === 'string') {
    return { text: val.url, hidden: false, totp: '', sshKey: null, file: null };
  }
  if (typeof val.phone === 'string') {
    return { text: val.phone, hidden: false, totp: '', sshKey: null, file: null };
  }
  if (val.monthYear !== undefined && val.monthYear !== null) {
    return { text: formatCardExpiry(val.monthYear), hidden: false, totp: '', sshKey: null, file: null };
  }
  if (typeof val.date === 'number' && Number.isFinite(val.date)) {
    const ms = normalizeTimestampMs(val.date, 0);
    return { text: ms ? new Date(ms).toISOString().slice(0, 10) : '', hidden: false, totp: '', sshKey: null, file: null };
  }
  return { text: '', hidden: false, totp: '', sshKey: null, file: null };
}

function buildPasswordHistory(details) {
  if (!details || !Array.isArray(details.passwordHistory)) return [];
  const out = [];
  for (const h of details.passwordHistory) {
    if (!h || typeof h !== 'object') continue;
    if (typeof h.value !== 'string' || !h.value) continue;
    out.push({
      password: h.value,
      date: normalizeTimestampMs(h.time, Date.now()),
    });
  }
  out.sort((a, b) => b.date - a.date);
  return out.slice(0, MAX_PASSWORD_HISTORY);
}

function lookupFileAttachment(fileMap, documentId, fileName, vaultAttBudget) {
  if (!fileMap || fileMap.size === 0 || !documentId) return null;
  if (vaultAttBudget.count >= attachmentService.MAX_ATTACHMENTS_PER_ENTRY) return null;

  const prefix = `files/${documentId}___`;
  let matchedKey = null;
  if (fileName) {
    const exact = `${prefix}${fileName}`;
    if (fileMap.has(exact)) matchedKey = exact;
  }
  if (!matchedKey) {
    for (const k of fileMap.keys()) {
      if (k.startsWith(prefix)) {
        matchedKey = k;
        break;
      }
    }
  }
  if (!matchedKey) return null;

  const bin = fileMap.get(matchedKey);
  if (!bin || bin.length === 0 || bin.length > attachmentService.MAX_ATTACHMENT_BYTES) return null;
  if (vaultAttBudget.totalBytes + bin.length > attachmentService.MAX_VAULT_ATTACHMENT_BYTES) return null;

  const resolvedName = fileName || matchedKey.slice(prefix.length) || 'attachment.bin';
  const att = attachmentService.buildAttachmentFromBuffer(resolvedName, bin);
  vaultAttBudget.count += 1;
  vaultAttBudget.totalBytes += bin.length;
  return att;
}

function collectAttachments(details, fileMap, globalBudget) {
  if (!fileMap || fileMap.size === 0 || !details || typeof details !== 'object') return [];
  const entryBudget = { count: 0, totalBytes: globalBudget.totalBytes };
  const attachments = [];

  if (details.documentAttributes && typeof details.documentAttributes === 'object') {
    const docAttr = details.documentAttributes;
    const att = lookupFileAttachment(fileMap, docAttr.documentId, docAttr.fileName, entryBudget);
    if (att) attachments.push(att);
  }

  if (Array.isArray(details.sections)) {
    for (const sec of details.sections) {
      if (!sec || !Array.isArray(sec.fields)) continue;
      for (const f of sec.fields) {
        if (attachments.length >= attachmentService.MAX_ATTACHMENTS_PER_ENTRY) break;
        const scalar = extractFieldScalar(f);
        if (scalar.file && scalar.file.documentId) {
          const att = lookupFileAttachment(fileMap, scalar.file.documentId, scalar.file.fileName, entryBudget);
          if (att) attachments.push(att);
        }
      }
    }
  }

  globalBudget.totalBytes = entryBudget.totalBytes;
  return attachments;
}

function isDuplicateEntry(candidate, existingEntries) {
  const candType = candidate.type || 'login';
  return existingEntries.some((e) => {
    if (!e || e.isDeleted) return false;
    const eType = e.type || 'login';
    if (eType !== candType) return false;
    if (candType === 'ssh_key') {
      if (e.sshFingerprint && candidate.sshFingerprint && e.sshFingerprint === candidate.sshFingerprint) return true;
      if (e.sshPublicKey && candidate.sshPublicKey && e.sshPublicKey === candidate.sshPublicKey) return true;
    }
    const sameTitle = e.site === candidate.site || e.title === candidate.site;
    if (!sameTitle) return false;
    if (candType === 'card') {
      const eNum = String(e.cardNumber || '').replace(/[\s-]/g, '');
      const cNum = String(candidate.cardNumber || '').replace(/[\s-]/g, '');
      return eNum === cNum && (e.cardholderName || '') === (candidate.cardholderName || '');
    }
    if (candType === 'note') {
      const eNote = e.secureNote != null ? String(e.secureNote) : String(e.note || e.notes || '');
      const cNote = candidate.secureNote != null ? String(candidate.secureNote) : String(candidate.note || candidate.notes || '');
      return eNote === cNote;
    }
    return (e.username || '') === (candidate.username || '') &&
      (e.password || '') === (candidate.password || '');
  });
}

function convertOnePuxItem(item, vaultName, fileMap, globalAttBudget, options) {
  if (!item || typeof item !== 'object') return null;
  const state = typeof item.state === 'string' ? item.state.toLowerCase() : 'active';
  if (state === 'trashed' || state === 'deleted') return null;

  const now = typeof options.now === 'number' && Number.isFinite(options.now) ? options.now : Date.now();
  const defaultCat = options.defaultCategory || 'Diğer';
  const overview = (item.overview && typeof item.overview === 'object') ? item.overview : {};
  const details = (item.details && typeof item.details === 'object') ? item.details : {};
  const categoryUuid = String(item.categoryUuid || '').trim();
  const category = String(vaultName || defaultCat).trim() || defaultCat;
  const fav = Number(item.favIndex) > 0 || Boolean(item.favorite);
  const created = normalizeTimestampMs(item.createdAt, now);
  const updated = normalizeTimestampMs(item.updatedAt, created);
  const url = extractPrimaryUrl(overview);
  let title = String(overview.title || '').trim();
  if (!title && url) title = deriveTitleFromUrl(url);
  const tags = sanitizeTags(overview.tags);
  const notesPlain = typeof details.notesPlain === 'string' ? details.notesPlain : '';
  const attachments = collectAttachments(details, fileMap, globalAttBudget);

  const id = (typeof options.generateId === 'function' ? options.generateId() : generateUUID()) || generateUUID();
  const base = {
    id,
    title: title || '1Password Item',
    site: title || '1Password Item',
    username: '',
    password: '',
    url: '',
    notes: notesPlain,
    note: notesPlain,
    totp: '',
    category,
    fav,
    isDeleted: false,
    deletedAt: null,
    created,
    createdAt: created,
    updated,
    updatedAt: updated,
  };
  if (tags.length > 0) base.tags = tags;
  if (attachments.length > 0) base.attachments = attachments;

  // ── Login (001) & Password (005) ───────────────────────────────────────
  if (categoryUuid === '001' || categoryUuid === '005' || categoryUuid === 'Login' || categoryUuid === 'Password') {
    let username = '';
    let password = '';
    if (Array.isArray(details.loginFields)) {
      for (const f of details.loginFields) {
        if (!f || typeof f !== 'object') continue;
        const desig = String(f.designation || '').toLowerCase();
        const fType = String(f.fieldType || '').toUpperCase();
        const fName = String(f.name || '').toLowerCase();
        const val = typeof f.value === 'string' ? f.value : '';
        if (!username && (desig === 'username' || fName === 'username' || fName === 'email')) {
          username = val.trim();
        } else if (!password && (desig === 'password' || fType === 'P' || fName === 'password')) {
          // Preserve exact whitespace in passwords
          password = val;
        }
      }
    }
    if (!password && typeof details.password === 'string') {
      password = details.password;
    }

    let totp = '';
    const customFields = [];
    if (Array.isArray(details.sections)) {
      for (const sec of details.sections) {
        if (!sec || !Array.isArray(sec.fields)) continue;
        for (const f of sec.fields) {
          if (!f || typeof f !== 'object') continue;
          const scalar = extractFieldScalar(f);
          if (scalar.totp && !totp) {
            totp = scalar.totp;
            continue;
          }
          if (scalar.file) continue;
          if (scalar.text && customFields.length < MAX_CUSTOM_FIELDS) {
            const label = String(f.title || f.name || f.id || 'Field').trim().slice(0, 64);
            customFields.push({ label, value: scalar.text, hidden: scalar.hidden });
          }
        }
      }
    }

    if (!password && attachments.length === 0) return null;
    const history = buildPasswordHistory(details);
    const entry = {
      ...base,
      type: 'login',
      username,
      password,
      url,
      totp,
    };
    if (customFields.length > 0) entry.customFields = customFields;
    if (history.length > 0) entry.history = history;
    return entry;
  }

  // ── Credit Card (002) ──────────────────────────────────────────────────
  if (categoryUuid === '002' || categoryUuid === 'CreditCard') {
    let cardholderName = '';
    let cardNumber = '';
    let cardExpiry = '';
    let expMonth = '';
    let expYear = '';
    let cardCvv = '';
    let cardPin = '';
    let cardBrand = '';
    const customFields = [];

    if (Array.isArray(details.sections)) {
      for (const sec of details.sections) {
        if (!sec || !Array.isArray(sec.fields)) continue;
        for (const f of sec.fields) {
          if (!f || typeof f !== 'object') continue;
          const idKey = String(f.id || f.name || '').trim().toLowerCase();
          const titleKey = String(f.title || '').trim().toLowerCase();
          const scalar = extractFieldScalar(f);
          const rawVal = f.value;

          if (rawVal && typeof rawVal === 'object' && rawVal.monthYear !== undefined && rawVal.monthYear !== null) {
            cardExpiry = formatCardExpiry(rawVal.monthYear);
            continue;
          }
          if (idKey === 'ccnum' || titleKey === 'card number' || idKey === 'cc_number') {
            cardNumber = scalar.text.trim();
          } else if (idKey === 'cardholder' || titleKey === 'cardholder name') {
            cardholderName = scalar.text.trim();
          } else if (idKey === 'cvv' || titleKey === 'verification number') {
            cardCvv = scalar.text.trim();
          } else if (idKey === 'pin' || titleKey === 'pin') {
            cardPin = scalar.text.trim();
          } else if (idKey === 'type' || titleKey === 'card type') {
            cardBrand = normalizeCardBrand(scalar.text);
          } else if (idKey === 'expiry' || titleKey === 'expiry date') {
            if (!cardExpiry) cardExpiry = scalar.text.trim();
          } else if (idKey === 'expiry_month' || titleKey === 'expiration month') {
            expMonth = scalar.text.trim();
          } else if (idKey === 'expiry_year' || titleKey === 'expiration year') {
            expYear = scalar.text.trim();
          } else if (scalar.text && !scalar.file && customFields.length < MAX_CUSTOM_FIELDS) {
            customFields.push({
              label: String(f.title || f.id || 'Field').trim().slice(0, 64),
              value: scalar.text,
              hidden: scalar.hidden,
            });
          }
        }
      }
    }

    if (!cardExpiry && (expMonth || expYear)) {
      cardExpiry = formatCardExpiry(null, expMonth, expYear);
    }
    if (!cardBrand && cardNumber) {
      const digits = cardNumber.replace(/\D/g, '');
      if (/^4/.test(digits)) cardBrand = 'Visa';
      else if (/^(5[1-5]|2[2-7])/.test(digits)) cardBrand = 'Mastercard';
      else if (/^3[47]/.test(digits)) cardBrand = 'Amex';
      else if (/^9792/.test(digits)) cardBrand = 'Troy';
    }
    if (!cardNumber && !cardholderName && !notesPlain && attachments.length === 0) return null;
    const digitsOnly = cardNumber.replace(/\D/g, '');
    const entry = {
      ...base,
      type: 'card',
      title: title || cardBrand || cardholderName || 'Card',
      site: title || cardBrand || cardholderName || 'Card',
      cardholderName,
      cardNumber,
      cardExpiry,
      cardCvv,
      cardPin,
    };
    if (cardBrand) entry.cardBrand = cardBrand;
    if (digitsOnly.length >= 4) entry.cardLastFour = digitsOnly.slice(-4);
    if (customFields.length > 0) entry.customFields = customFields;
    return entry;
  }

  // ── SSH Key (110) ──────────────────────────────────────────────────────
  if (categoryUuid === '110' || categoryUuid === 'SSHKey') {
    let sshPrivateKey = '';
    let sshPublicKey = '';
    let sshFingerprint = '';
    let sshKeyType = '';
    const noteLines = notesPlain ? [notesPlain] : [];

    if (Array.isArray(details.sections)) {
      for (const sec of details.sections) {
        if (!sec || !Array.isArray(sec.fields)) continue;
        for (const f of sec.fields) {
          if (!f || typeof f !== 'object') continue;
          const scalar = extractFieldScalar(f);
          if (scalar.sshKey) {
            if (typeof scalar.sshKey.privateKey === 'string') sshPrivateKey = scalar.sshKey.privateKey;
            if (scalar.sshKey.metadata && typeof scalar.sshKey.metadata === 'object') {
              const md = scalar.sshKey.metadata;
              if (typeof md.publicKey === 'string') sshPublicKey = md.publicKey;
              if (typeof md.fingerprint === 'string') sshFingerprint = md.fingerprint;
              if (typeof md.keyType === 'string') sshKeyType = md.keyType;
            }
            continue;
          }
          const key = String(f.id || f.title || '').toLowerCase();
          if (key.includes('private') && scalar.text) sshPrivateKey = scalar.text;
          else if (key.includes('public') && scalar.text) sshPublicKey = scalar.text;
          else if (key.includes('fingerprint') && scalar.text) sshFingerprint = scalar.text;
          else if (key.includes('type') && scalar.text) sshKeyType = scalar.text;
          else if (scalar.text) noteLines.push(`${f.title || f.id}: ${scalar.text}`);
        }
      }
    }

    if (sshPrivateKey || sshPublicKey) {
      return {
        ...base,
        type: 'ssh_key',
        notes: noteLines.join('\n'),
        note: noteLines.join('\n'),
        sshPrivateKey,
        sshPublicKey,
        sshFingerprint,
        sshKeyType: sshKeyType || (sshPublicKey.split(/\s+/)[0] || ''),
      };
    }
    const fallbackNote = noteLines.join('\n').trim();
    if (!fallbackNote && attachments.length === 0) return null;
    return { ...base, type: 'note', notes: fallbackNote, note: fallbackNote, secureNote: fallbackNote };
  }

  // ── Secure Note (003) & Structured Fallback (Identity, API Cred, Doc) ─
  const noteParts = [];
  if (notesPlain.trim()) noteParts.push(notesPlain);
  if (Array.isArray(details.sections)) {
    for (const sec of details.sections) {
      if (!sec || !Array.isArray(sec.fields)) continue;
      for (const f of sec.fields) {
        if (!f || typeof f !== 'object') continue;
        const scalar = extractFieldScalar(f);
        if (scalar.file) continue;
        if (scalar.totp) {
          noteParts.push(`${f.title || f.id || 'OTP'}: ${scalar.totp}`);
        } else if (scalar.text) {
          noteParts.push(`${f.title || f.id || 'Field'}: ${scalar.text}`);
        }
      }
    }
  }
  const combinedNote = noteParts.join('\n').trim();
  if (!combinedNote && attachments.length === 0) return null;
  return {
    ...base,
    type: 'note',
    notes: combinedNote,
    note: combinedNote,
    secureNote: combinedNote,
  };
}

function parseOnePuxExportData(jsonTextOrObj, options = {}, fileMap = null) {
  const parsed = typeof jsonTextOrObj === 'string'
    ? safeJsonParse(jsonTextOrObj.charCodeAt(0) === 0xFEFF ? jsonTextOrObj.slice(1) : jsonTextOrObj)
    : jsonTextOrObj;

  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.accounts)) {
    throw new Error('Invalid 1Password .1pux export.data structure');
  }

  const existingEntries = Array.isArray(options.existingEntries) ? options.existingEntries : [];
  const entries = [];
  const categories = [];
  let skippedCount = 0;
  const globalAttBudget = { totalBytes: 0 };
  const now = Date.now();
  const itemOpts = Object.assign({}, options, { now });

  for (const account of parsed.accounts) {
    if (!account || typeof account !== 'object' || !Array.isArray(account.vaults)) continue;
    for (const vault of account.vaults) {
      if (!vault || typeof vault !== 'object') continue;
      const vaultName = vault.attrs && typeof vault.attrs.name === 'string'
        ? vault.attrs.name.trim()
        : '';
      if (vaultName && !categories.includes(vaultName)) categories.push(vaultName);
      if (!Array.isArray(vault.items)) continue;

      for (const item of vault.items) {
        const entry = convertOnePuxItem(item, vaultName, fileMap, globalAttBudget, itemOpts);
        if (!entry) {
          skippedCount++;
          continue;
        }
        if (isDuplicateEntry(entry, existingEntries)) {
          skippedCount++;
          continue;
        }
        entries.push(entry);
      }
    }
  }

  return {
    format: '1password-1pux',
    entries,
    categories,
    count: entries.length,
    skippedCount,
  };
}

function importOnePuxBuffer(buf, options = {}) {
  const { exportDataBuf, fileEntries } = extractZipEntries(buf, options);
  try {
    const jsonText = exportDataBuf.toString('utf8');
    return parseOnePuxExportData(jsonText, options, fileEntries);
  } finally {
    exportDataBuf.fill(0);
    for (const b of fileEntries.values()) {
      b.fill(0);
    }
    fileEntries.clear();
  }
}

module.exports = {
  MAX_ZIP_ENTRIES,
  MAX_EXPORT_DATA_BYTES,
  MAX_TOTAL_ARCHIVE_BYTES,
  crc32,
  extractZipEntries,
  parseOnePuxExportData,
  importOnePuxBuffer,
};
