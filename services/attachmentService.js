'use strict';

/**
 * FUIN — Encrypted File Attachments Service
 *
 * Shared schema & strict bounds (1:1 parity with Mobile `lib/services/attachment_service.dart`):
 *   - Max single attachment: 512 KB (524,288 bytes)
 *   - Max attachments per entry: 5
 *   - Max total attachments per vault: 8 MB (8,388,608 bytes)
 *   - Filename sanitized against path traversal & control chars
 *   - Zero external dependencies; Node built-in `crypto` + `path` only
 */

const crypto = require('crypto');
const path = require('path');

const MAX_ATTACHMENT_BYTES = 512 * 1024; // 524,288 bytes
const MAX_ATTACHMENTS_PER_ENTRY = 5;
const MAX_VAULT_ATTACHMENT_BYTES = 8 * 1024 * 1024; // 8,388,608 bytes
const MAX_ATTACHMENT_NAME_LEN = 128;

const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g;
const WIN_RESERVED_NAME_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i;
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

const EXT_MIME_MAP = Object.freeze({
  '.txt': 'text/plain',
  '.md': 'text/markdown',
  '.pdf': 'application/pdf',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.gif': 'image/gif',
  '.json': 'application/json',
  '.csv': 'text/csv',
  '.xml': 'application/xml',
  '.key': 'application/octet-stream',
  '.keyx': 'application/octet-stream',
  '.pem': 'application/x-pem-file',
  '.pub': 'text/plain',
  '.asc': 'application/pgp-keys',
  '.gpg': 'application/pgp-encrypted',
  '.p12': 'application/x-pkcs12',
  '.pfx': 'application/x-pkcs12',
  '.crt': 'application/x-x509-ca-cert',
  '.cer': 'application/x-x509-ca-cert',
  '.zip': 'application/zip',
  '.7z': 'application/x-7z-compressed',
  '.tar': 'application/x-tar',
  '.gz': 'application/gzip',
});

function sanitizeAttachmentName(raw) {
  let s = typeof raw === 'string' ? raw : 'attachment.bin';
  s = s.replace(/\\/g, '/');
  s = path.posix.basename(s);
  s = s.replace(CONTROL_CHARS_RE, '').replace(/\.\.+/g, '.').trim();
  s = s.replace(/^\.+/, '');
  if (!s) s = 'attachment.bin';
  if (WIN_RESERVED_NAME_RE.test(s)) s = `_${s}`;
  if (s.length > MAX_ATTACHMENT_NAME_LEN) {
    const ext = path.posix.extname(s).slice(0, 16);
    const stemMax = Math.max(1, MAX_ATTACHMENT_NAME_LEN - ext.length);
    s = s.slice(0, stemMax) + ext;
  }
  return s;
}

function guessMimeFromFilename(name) {
  const ext = path.posix.extname(sanitizeAttachmentName(name)).toLowerCase();
  return EXT_MIME_MAP[ext] || 'application/octet-stream';
}

function sanitizeAttachmentMime(raw, name) {
  if (typeof raw === 'string') {
    const clean = raw.replace(CONTROL_CHARS_RE, '').trim().toLowerCase();
    if (/^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/.test(clean) && clean.length <= 80) {
      return clean;
    }
  }
  return guessMimeFromFilename(name);
}

function decodedBase64ByteLength(b64) {
  if (typeof b64 !== 'string') return -1;
  const clean = b64.replace(/\s+/g, '');
  if (!clean || clean.length % 4 !== 0 || !BASE64_RE.test(clean)) return -1;
  let pad = 0;
  if (clean.endsWith('==')) pad = 2;
  else if (clean.endsWith('=')) pad = 1;
  return (clean.length / 4) * 3 - pad;
}

function computeSha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function verifySha256Hex(buf, expectedHex) {
  if (expectedHex === null || expectedHex === undefined || expectedHex === '') {
    return true; // No hash provided to verify
  }
  if (typeof expectedHex !== 'string' || !SHA256_HEX_RE.test(expectedHex)) {
    return false; // Malformed non-empty hash must fail closed
  }
  const actual = Buffer.from(computeSha256Hex(buf), 'ascii');
  const expected = Buffer.from(expectedHex.toLowerCase(), 'ascii');
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

function buildAttachmentFromBuffer(rawName, buf, options = {}) {
  if (!Buffer.isBuffer(buf) && !(buf instanceof Uint8Array)) {
    throw new Error('Attachment data must be a Buffer or Uint8Array');
  }
  const bin = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  if (bin.length === 0) {
    throw new Error('empty');
  }
  if (bin.length > MAX_ATTACHMENT_BYTES) {
    throw new Error('too-large');
  }
  const name = sanitizeAttachmentName(rawName);
  const mime = sanitizeAttachmentMime(options.mime, name);
  const sha256 = computeSha256Hex(bin);
  const id = typeof options.id === 'string' && options.id.trim()
    ? options.id.replace(CONTROL_CHARS_RE, '').trim().slice(0, 64)
    : crypto.randomUUID();
  const addedAt = Number.isFinite(Number(options.addedAt)) && Number(options.addedAt) > 0
    ? Math.floor(Number(options.addedAt))
    : Date.now();
  return {
    id,
    name,
    mime,
    size: bin.length,
    sha256,
    addedAt,
    data: bin.toString('base64'),
  };
}

function normalizeAttachment(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const safe = {};
  for (const [k, v] of Object.entries(raw)) {
    if (!DANGEROUS_KEYS.has(k)) safe[k] = v;
  }
  if (typeof safe.data !== 'string') return null;
  const cleanB64 = safe.data.replace(/\s+/g, '');
  const decodedLen = decodedBase64ByteLength(cleanB64);
  if (decodedLen <= 0 || decodedLen > MAX_ATTACHMENT_BYTES) return null;

  const rawBuf = Buffer.from(cleanB64, 'base64');
  try {
    if (rawBuf.length === 0 || rawBuf.length > MAX_ATTACHMENT_BYTES) return null;
    const actualSha = computeSha256Hex(rawBuf);
    if (safe.sha256 !== undefined && safe.sha256 !== null && safe.sha256 !== '') {
      if (typeof safe.sha256 !== 'string' || !SHA256_HEX_RE.test(safe.sha256)) {
        return null;
      }
      const a = Buffer.from(safe.sha256.toLowerCase(), 'ascii');
      const b = Buffer.from(actualSha, 'ascii');
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    }
    const name = sanitizeAttachmentName(safe.name);
    const mime = sanitizeAttachmentMime(safe.mime, name);
    const id = typeof safe.id === 'string' && safe.id.trim()
      ? safe.id.replace(CONTROL_CHARS_RE, '').trim().slice(0, 64)
      : actualSha.slice(0, 16);
    const addedAt = Number.isFinite(Number(safe.addedAt)) && Number(safe.addedAt) > 0
      ? Math.floor(Number(safe.addedAt))
      : 0;
    return {
      id,
      name,
      mime,
      size: rawBuf.length,
      sha256: actualSha,
      addedAt,
      data: cleanB64,
    };
  } finally {
    rawBuf.fill(0);
  }
}

function normalizeAttachments(list) {
  if (!Array.isArray(list)) return [];
  const out = [];
  const seenIds = new Set();
  for (const item of list) {
    if (out.length >= MAX_ATTACHMENTS_PER_ENTRY) break;
    const norm = normalizeAttachment(item);
    if (!norm) continue;
    if (seenIds.has(norm.id)) continue;
    seenIds.add(norm.id);
    out.push(norm);
  }
  return out;
}

function computeVaultAttachmentBytes(entries, excludeEntryId = null) {
  if (!Array.isArray(entries)) return 0;
  let total = 0;
  for (const e of entries) {
    if (!e || e.isDeleted) continue;
    if (excludeEntryId && e.id === excludeEntryId) continue;
    if (!Array.isArray(e.attachments)) continue;
    for (const att of e.attachments) {
      if (att && Number.isFinite(Number(att.size)) && Number(att.size) > 0) {
        total += Math.floor(Number(att.size));
      }
    }
  }
  return total;
}

module.exports = {
  MAX_ATTACHMENT_BYTES,
  MAX_ATTACHMENTS_PER_ENTRY,
  MAX_VAULT_ATTACHMENT_BYTES,
  MAX_ATTACHMENT_NAME_LEN,
  sanitizeAttachmentName,
  guessMimeFromFilename,
  sanitizeAttachmentMime,
  decodedBase64ByteLength,
  computeSha256Hex,
  verifySha256Hex,
  buildAttachmentFromBuffer,
  normalizeAttachment,
  normalizeAttachments,
  computeVaultAttachmentBytes,
};
