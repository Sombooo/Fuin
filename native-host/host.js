#!/usr/bin/env node
'use strict';
// ═══════════════════════════════════════════════════════════════════
// FUIN NATIVE MESSAGING HOST
//
// Tarayıcı bu process'i kendi başlatır ve stdin/stdout üzerinden
// Chrome'un "Native Messaging" protokolüyle konuşur:
//   [4 byte little-endian uzunluk][UTF-8 JSON mesaj]
//
// Bu host, gelen her mesajı Fuin'in yerel socket'ine (main.js'de
// başlatılan extServer) iletir, cevabı alır ve aynı protokolle
// tarayıcıya geri yazar. Kendisi hiçbir veri saklamaz veya görmez
// dışında yalnızca aktarım anındaki JSON payload.
// ═══════════════════════════════════════════════════════════════════
const net = require('net');
const fs  = require('fs');
const os  = require('os');
const path = require('path');
const crypto = require('crypto');

const PRODUCT_NAME = 'Fuin';
const MAX_MSG_SIZE = 1024 * 1024; // 1 MB güvenlik sınırı
const PROTOCOL_VERSION = 1; // Native-host & eklenti protokol sürümü

function getUserDataPath() {
  const home = os.homedir();
  const baseDir = process.platform === 'darwin'
    ? path.join(home, 'Library', 'Application Support')
    : process.platform === 'win32'
      ? (process.env.APPDATA || path.join(home, 'AppData', 'Roaming'))
      : (process.env.XDG_CONFIG_HOME || path.join(home, '.config'));
  const prodDir = path.join(baseDir, PRODUCT_NAME);
  if (fs.existsSync(path.join(prodDir, 'fuin.ext-token'))) {
    return prodDir;
  }
  const devDir = path.join(baseDir, PRODUCT_NAME.toLowerCase());
  if (fs.existsSync(path.join(devDir, 'fuin.ext-token'))) {
    return devDir;
  }
  return prodDir;
}

const USER_DATA    = getUserDataPath();
const TOKEN_FILE   = path.join(USER_DATA, 'fuin.ext-token');

function getSocketPath(token) {
  if (process.platform === 'win32') {
    const pipeTag = crypto.createHmac('sha256', String(token)).update('fuin-win32-pipe-v1').digest('hex').slice(0, 24);
    return `\\\\.\\pipe\\fuin-ext-${pipeTag}`;
  }
  return path.join(USER_DATA, 'fuin-ext.sock');
}

// ── Chrome Native Messaging stdio protokolü ─────────────────────────
function readMessages(onMessage) {
  let buf = Buffer.alloc(0);
  process.stdin.on('data', (chunk) => {
    if (buf.length + chunk.length > MAX_MSG_SIZE + 4) {
      process.stderr.write('Message buffer exceeded limit\n');
      process.exit(1);
    }
    buf = Buffer.concat([buf, chunk]);
    while (true) {
      if (buf.length < 4) return;
      const len = buf.readUInt32LE(0);
      if (len > MAX_MSG_SIZE) { process.stderr.write('Message too large\n'); process.exit(1); }
      if (buf.length < 4 + len) return;
      const msgBuf = buf.slice(4, 4 + len);
      buf = buf.slice(4 + len);
      try { onMessage(JSON.parse(msgBuf.toString('utf8'))); } catch { /* bozuk mesajı yoksay */ }
    }
  });
}

function writeMessage(obj) {
  let json = Buffer.from(JSON.stringify(obj), 'utf8');
  if (json.length > MAX_MSG_SIZE) {
    json = Buffer.from(JSON.stringify({ error: 'response-too-large', hostProtocolVersion: PROTOCOL_VERSION, hostOk: true }), 'utf8');
  }
  const len = Buffer.alloc(4);
  len.writeUInt32LE(json.length, 0);
  process.stdout.write(Buffer.concat([len, json]));
}

// ── Fuin'e bağlan ve isteği ilet ────────────────────────────────────
function forwardToFuin(request, cb) {
  let done = false;
  const safeCb = (res) => {
    if (!done) {
      done = true;
      cb(res);
    }
  };

  let token;
  try {
    // Güvenlik: Token dosyasının varlığını, tipini (symlink reddi), izinlerini ve sahipliğini doğrula
    const stat = fs.lstatSync(TOKEN_FILE);
    if (!stat.isFile() || stat.isSymbolicLink()) {
      return safeCb({ error: 'token-file-invalid', hostProtocolVersion: PROTOCOL_VERSION, hostOk: true });
    }
    if (process.platform !== 'win32') {
      if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) {
        return safeCb({ error: 'token-file-wrong-owner', hostProtocolVersion: PROTOCOL_VERSION, hostOk: true });
      }
      const mode = stat.mode & 0o777;
      if (mode !== 0o600) {
        return safeCb({ error: 'token-file-insecure-permissions', hostProtocolVersion: PROTOCOL_VERSION, hostOk: true });
      }
    }
    token = fs.readFileSync(TOKEN_FILE, 'utf8').trim();
    if (!token || !/^[0-9a-f]{64}$/i.test(token)) {
      return safeCb({ error: 'token-file-invalid', hostProtocolVersion: PROTOCOL_VERSION, hostOk: true });
    }
  } catch { return safeCb({ error: 'fuin-not-installed-or-never-run', hostProtocolVersion: PROTOCOL_VERSION, hostOk: true }); }

  const socketPath = getSocketPath(token);
  if (process.platform !== 'win32') {
    let sockStat;
    try {
      sockStat = fs.lstatSync(socketPath);
    } catch {
      return safeCb({ error: 'fuin-not-running', hostProtocolVersion: PROTOCOL_VERSION, hostOk: true });
    }
    if (sockStat.isSymbolicLink() || !sockStat.isSocket()) {
      return safeCb({ error: 'socket-path-invalid', hostProtocolVersion: PROTOCOL_VERSION, hostOk: true });
    }
    if (typeof process.getuid === 'function' && sockStat.uid !== process.getuid()) {
      return safeCb({ error: 'socket-path-wrong-owner', hostProtocolVersion: PROTOCOL_VERSION, hostOk: true });
    }
  }

  const socket = net.createConnection(socketPath);
  const chunks = [];
  let totalBytes = 0;
  const reqId = request.id || crypto.randomBytes(8).toString('hex');

  socket.on('connect', () => {
    socket.write(JSON.stringify({ ...request, id: reqId, token }) + '\n');
  });
  socket.on('data', (chunk) => {
    const chunkBuf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += chunkBuf.length;
    if (totalBytes > MAX_MSG_SIZE) {
      socket.destroy();
      return safeCb({ error: 'response-too-large' });
    }
    chunks.push(chunkBuf);
    const merged = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, totalBytes);
    const nl = merged.indexOf(0x0a);
    if (nl >= 0) {
      try { safeCb(JSON.parse(merged.subarray(0, nl).toString('utf8'))); } catch { safeCb({ error: 'bad-response' }); }
      socket.end();
    }
  });
  socket.on('close', () => safeCb({ error: 'connection-closed', hostProtocolVersion: PROTOCOL_VERSION, hostOk: true }));
  socket.on('error', () => safeCb({ error: 'fuin-not-running', hostProtocolVersion: PROTOCOL_VERSION, hostOk: true }));
  socket.on('timeout', () => { socket.destroy(); safeCb({ error: 'timeout' }); });
  socket.setTimeout(32000);
}

const ALLOWED_TYPES = new Set([
  'lookup',
  'list-vault-items',
  'reveal',
  'open-app',
  'check-save-candidate',
  'save-credential',
  'exclude-domain',
  'copy-secure',
  'passkey-create',
  'passkey-get',
  'handshake',
  'ping'
]);

function clampField(val, maxLen) {
  return String(val || '').slice(0, maxLen);
}

function sanitizeIdList(list) {
  if (!Array.isArray(list)) return [];
  return list
    .filter((x) => typeof x === 'string' && /^[A-Za-z0-9_-]{1,512}$/.test(x))
    .slice(0, 32);
}

function sanitizeAlgList(list) {
  if (!Array.isArray(list)) return [];
  return list
    .map((x) => Number(x && typeof x === 'object' ? x.alg : x))
    .filter((n) => Number.isInteger(n))
    .slice(0, 16);
}

let inFlightCount = 0;
let stdinEnded = false;

function maybeExitOnDrain() {
  if (stdinEnded && inFlightCount === 0) {
    process.exit(0);
  }
}

readMessages((msg) => {
  if (!msg || typeof msg.type !== 'string') return writeMessage({ error: 'bad-request' });
  if (!ALLOWED_TYPES.has(msg.type)) return writeMessage({ error: 'unknown-type' });

  // Protokol uyumluluk kontrolü: istemci protocolVersion gönderdiğinde host sürümüyle eşleşmelidir
  if (msg.type !== 'handshake' && msg.type !== 'ping' && msg.type !== 'open-app' && msg.protocolVersion !== undefined) {
    const reqProto = Number(msg.protocolVersion);
    if (!Number.isFinite(reqProto) || reqProto !== PROTOCOL_VERSION) {
      return writeMessage({
        error: 'protocol-mismatch',
        hostProtocolVersion: PROTOCOL_VERSION,
        protocolVersion: PROTOCOL_VERSION,
        clientProtocolVersion: Number.isFinite(reqProto) ? reqProto : null,
        compatible: false
      });
    }
  }

  // Güvenlik: İletilen mesajlarda yalnızca bilinen alanları ve güvenli uzunluk sınırlarını geçir
  const sanitized = { type: msg.type };
  if (msg.protocolVersion !== undefined && Number.isFinite(Number(msg.protocolVersion))) {
    sanitized.protocolVersion = Number(msg.protocolVersion);
  }
  if (msg.type === 'lookup') {
    sanitized.domain = clampField(msg.domain, 253);
  } else if (msg.type === 'reveal') {
    sanitized.entryId = clampField(msg.entryId, 128);
    sanitized.domain = clampField(msg.domain, 253);
  } else if (msg.type === 'copy-secure') {
    const allowedFields = new Set(['username', 'password', 'totp', 'cardNumber', 'cardCvv', 'secureNote']);
    sanitized.entryId = clampField(msg.entryId, 128);
    sanitized.domain = clampField(msg.domain, 253);
    sanitized.field = allowedFields.has(msg.field) ? msg.field : 'password';
  } else if (msg.type === 'list-vault-items') {
    // Ek parametre yok; masaüstünden yalnızca maskelenmiş kart/not özetleri döner
  } else if (msg.type === 'check-save-candidate') {
    sanitized.domain = clampField(msg.domain, 253);
    sanitized.username = clampField(msg.username, 512);
    sanitized.password = clampField(msg.password, 1024);
  } else if (msg.type === 'save-credential') {
    sanitized.domain = clampField(msg.domain, 253);
    sanitized.username = clampField(msg.username, 512);
    sanitized.password = clampField(msg.password, 1024);
    if (msg.updateEntryId) sanitized.updateEntryId = clampField(msg.updateEntryId, 128);
  } else if (msg.type === 'exclude-domain') {
    sanitized.domain = clampField(msg.domain, 253);
  } else if (msg.type === 'passkey-create') {
    sanitized.origin = clampField(msg.origin, 256);
    sanitized.hostname = clampField(msg.hostname, 253);
    sanitized.rpId = clampField(msg.rpId, 253);
    sanitized.rpName = clampField(msg.rpName, 128);
    sanitized.userIdB64u = clampField(msg.userIdB64u, 256);
    sanitized.userName = clampField(msg.userName, 256);
    sanitized.userDisplayName = clampField(msg.userDisplayName, 256);
    sanitized.challengeB64u = clampField(msg.challengeB64u, 512);
    sanitized.pubKeyCredParams = sanitizeAlgList(msg.pubKeyCredParams);
    sanitized.excludeCredentials = sanitizeIdList(msg.excludeCredentials);
  } else if (msg.type === 'passkey-get') {
    sanitized.origin = clampField(msg.origin, 256);
    sanitized.hostname = clampField(msg.hostname, 253);
    sanitized.rpId = clampField(msg.rpId, 253);
    sanitized.challengeB64u = clampField(msg.challengeB64u, 512);
    sanitized.allowCredentials = sanitizeIdList(msg.allowCredentials);
  } else if (msg.type === 'handshake') {
    sanitized.clientVersion = clampField(msg.clientVersion, 32);
    sanitized.protocolVersion = Number.isFinite(Number(msg.protocolVersion)) ? Number(msg.protocolVersion) : 1;
    sanitized.hostProtocolVersion = PROTOCOL_VERSION;
  } else if (msg.type === 'ping') {
    sanitized.timestamp = Date.now();
  }
  inFlightCount++;
  forwardToFuin(sanitized, (result) => {
    try {
      writeMessage(result);
    } finally {
      inFlightCount = Math.max(0, inFlightCount - 1);
      maybeExitOnDrain();
    }
  });
});

// stdin kapanınca (tarayıcı eklentiyi/portu kapattı) bekleyen yanıtlar bitince sessizce çık
process.stdin.on('end', () => {
  stdinEnded = true;
  maybeExitOnDrain();
});
