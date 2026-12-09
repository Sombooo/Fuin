'use strict';

/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * FUIN SSH AGENT: main/sshAgent.js
 *
 * Local OpenSSH Agent (`SSH_AUTH_SOCK`) implementation:
 * - Unix domain socket (0o600) in 0o700 ~/.fuin/ directory (symlink-checked)
 * - Windows Named Pipe (readableAll: false, writableAll: false)
 * - Private keys pinned inside libsodium GuardedKeyStore (sodium_malloc + PROT_NONE)
 * - Fail-closed on lock, unknown keys, ADD_IDENTITY/write commands, or user denial
 * ═══════════════════════════════════════════════════════════════════════════════
 */

const net = require('net');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const secureMemory = require('../services/secureMemory');
const sshKeyEngine = require('../services/sshKeyEngine');

const SSH_AGENT_FAILURE = 5;
const SSH_AGENTC_REQUEST_IDENTITIES = 11;
const SSH_AGENT_IDENTITIES_ANSWER = 12;
const SSH_AGENTC_SIGN_REQUEST = 13;
const SSH_AGENT_SIGN_RESPONSE = 14;

const MAX_FRAME_BYTES = 256 * 1024;
const MAX_SIGN_DATA_BYTES = 128 * 1024;
const SOCKET_IDLE_TIMEOUT_MS = 30000;
const MAX_CONNECTIONS = 16;
const MAX_PENDING_PER_SOCKET = 8;

function getDefaultSocketPath() {
  if (process.platform === 'win32') {
    let user = 'user';
    try { user = os.userInfo().username || 'user'; } catch {}
    const h = crypto.createHash('sha256').update(user).digest('hex').slice(0, 12);
    return `\\\\.\\pipe\\fuin-ssh-agent-${h}`;
  }
  return path.join(os.homedir(), '.fuin', 'ssh-agent.sock');
}

function ensurePrivateDirSync(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    const st = fs.lstatSync(dirPath);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error('Refusing symlink or non-directory SSH agent socket directory');
    }
    if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
      throw new Error('SSH agent socket directory is not owned by current user');
    }
    try { fs.chmodSync(dirPath, 0o700); } catch {}
  }
}

function removeStaleSocketSync(socketPath) {
  if (process.platform === 'win32') return;
  try {
    const st = fs.lstatSync(socketPath);
    if (st.isSymbolicLink() || st.isSocket() || st.isFile()) {
      fs.unlinkSync(socketPath);
    } else {
      throw new Error('Unexpected non-socket entry at SSH agent socket path');
    }
  } catch (err) {
    if (err && err.code !== 'ENOENT') throw err;
  }
}

function frameSshAgentMessage(type, payloadBuf = Buffer.alloc(0)) {
  const totalLen = 1 + payloadBuf.length;
  const header = Buffer.allocUnsafe(5);
  header.writeUInt32BE(totalLen, 0);
  header.writeUInt8(type, 4);
  return payloadBuf.length > 0 ? Buffer.concat([header, payloadBuf]) : header;
}

function createSshAgentServer(options = {}) {
  const socketPath = options.socketPath || getDefaultSocketPath();
  const getIsUnlocked = typeof options.getIsUnlocked === 'function' ? options.getIsUnlocked : () => false;
  const onSignApproval = typeof options.onSignApproval === 'function' ? options.onSignApproval : null;
  const onActivity = typeof options.onActivity === 'function' ? options.onActivity : null;

  const keyStore = new secureMemory.GuardedKeyStore();
  const keyMetaById = new Map();
  const keyIdByBlobHex = new Map();
  const activeSockets = new Set();

  let server = null;
  let running = false;
  let signApprovalInFlight = false;

  function wipeKeys() {
    keyStore.wipeAll();
    keyMetaById.clear();
    keyIdByBlobHex.clear();
  }

  function syncKeys(sshEntries) {
    wipeKeys();
    if (!getIsUnlocked()) {
      return 0;
    }
    if (!Array.isArray(sshEntries)) {
      return 0;
    }
    let loaded = 0;
    for (const entry of sshEntries) {
      if (!entry || entry.isDeleted || !entry.id || !entry.sshPrivateKey) continue;
      let parsed = null;
      let pemBuf = null;
      try {
        const title = String(entry.title || entry.site || 'Fuin SSH Key').trim().slice(0, 80);
        parsed = sshKeyEngine.parsePrivateKey(entry.sshPrivateKey, title || 'fuin');
        pemBuf = Buffer.from(parsed.privateKeyPem, 'utf8');
        parsed.privateKeyPem = null;

        keyStore.set(String(entry.id), pemBuf, { zeroSource: true });
        const blobHex = parsed.publicKeyBlob.toString('hex');
        keyMetaById.set(String(entry.id), {
          id: String(entry.id),
          title: title || 'Fuin SSH Key',
          keyType: parsed.keyType,
          publicKeyBlob: parsed.publicKeyBlob,
          fingerprint: parsed.fingerprint,
          comment: `Fuin: ${title || 'SSH Key'}`,
        });
        keyIdByBlobHex.set(blobHex, String(entry.id));
        loaded += 1;
      } catch {
        secureMemory.zeroBuffer(pemBuf);
      }
    }
    return loaded;
  }

  async function handleMessage(msgType, payload) {
    if (msgType === SSH_AGENTC_REQUEST_IDENTITIES) {
      if (!getIsUnlocked()) {
        const empty = Buffer.alloc(4);
        return frameSshAgentMessage(SSH_AGENT_IDENTITIES_ANSWER, empty);
      }
      if (onActivity) {
        try { onActivity(); } catch {}
      }
      const metas = Array.from(keyMetaById.values());
      const countBuf = Buffer.allocUnsafe(4);
      countBuf.writeUInt32BE(metas.length, 0);
      const parts = [countBuf];
      for (const m of metas) {
        parts.push(sshKeyEngine.encodeSshString(m.publicKeyBlob));
        parts.push(sshKeyEngine.encodeSshString(m.comment));
      }
      return frameSshAgentMessage(SSH_AGENT_IDENTITIES_ANSWER, Buffer.concat(parts));
    }

    if (msgType === SSH_AGENTC_SIGN_REQUEST) {
      if (!getIsUnlocked()) {
        return frameSshAgentMessage(SSH_AGENT_FAILURE);
      }
      let off = 0;
      const keyBlobRes = sshKeyEngine.readSshString(payload, off);
      off = keyBlobRes.nextOffset;
      const dataRes = sshKeyEngine.readSshString(payload, off);
      off = dataRes.nextOffset;
      const flags = off + 4 <= payload.length ? payload.readUInt32BE(off) : 0;

      if (dataRes.data.length > MAX_SIGN_DATA_BYTES) {
        return frameSshAgentMessage(SSH_AGENT_FAILURE);
      }

      const keyId = keyIdByBlobHex.get(keyBlobRes.data.toString('hex'));
      if (!keyId || !keyStore.has(keyId)) {
        return frameSshAgentMessage(SSH_AGENT_FAILURE);
      }
      const meta = keyMetaById.get(keyId);
      if (!meta) {
        return frameSshAgentMessage(SSH_AGENT_FAILURE);
      }

      if (onActivity) {
        try { onActivity(); } catch {}
      }

      if (onSignApproval) {
        if (signApprovalInFlight) {
          return frameSshAgentMessage(SSH_AGENT_FAILURE);
        }
        signApprovalInFlight = true;
        let approved = false;
        try {
          approved = Boolean(await onSignApproval({
            id: meta.id,
            title: meta.title,
            keyType: meta.keyType,
            fingerprint: meta.fingerprint,
            flags,
            dataLength: dataRes.data.length,
          }));
        } catch {
          approved = false;
        } finally {
          signApprovalInFlight = false;
        }
        if (!approved) {
          return frameSshAgentMessage(SSH_AGENT_FAILURE);
        }
      }

      if (!getIsUnlocked() || !keyStore.has(keyId)) {
        return frameSshAgentMessage(SSH_AGENT_FAILURE);
      }

      const sigBlob = keyStore.withSecret(keyId, (pemBuf) =>
        sshKeyEngine.signWithPrivateKeyBuffer(pemBuf, meta.keyType, dataRes.data)
      );
      return frameSshAgentMessage(SSH_AGENT_SIGN_RESPONSE, sshKeyEngine.encodeSshString(sigBlob));
    }

    // Fail closed for write/mutation commands (ADD_IDENTITY, REMOVE_IDENTITY, LOCK, etc.)
    return frameSshAgentMessage(SSH_AGENT_FAILURE);
  }

  function handleConnection(socket) {
    if (activeSockets.size >= MAX_CONNECTIONS) {
      socket.destroy();
      return;
    }
    activeSockets.add(socket);
    socket.setTimeout(SOCKET_IDLE_TIMEOUT_MS);

    let recvBuf = Buffer.alloc(0);
    let msgQueue = Promise.resolve();
    let pendingCount = 0;

    socket.on('timeout', () => socket.destroy());
    socket.on('error', () => socket.destroy());
    socket.on('close', () => {
      activeSockets.delete(socket);
      secureMemory.zeroBuffer(recvBuf);
      recvBuf = Buffer.alloc(0);
    });

    socket.on('data', (chunk) => {
      if (recvBuf.length + chunk.length > MAX_FRAME_BYTES + 4) {
        socket.destroy();
        return;
      }
      recvBuf = Buffer.concat([recvBuf, chunk]);

      while (recvBuf.length >= 4) {
        const msgLen = recvBuf.readUInt32BE(0);
        if (msgLen === 0 || msgLen > MAX_FRAME_BYTES) {
          socket.destroy();
          return;
        }
        if (recvBuf.length < 4 + msgLen) {
          break;
        }
        if (pendingCount >= MAX_PENDING_PER_SOCKET) {
          socket.destroy();
          return;
        }
        const frame = Buffer.from(recvBuf.subarray(4, 4 + msgLen));
        recvBuf = recvBuf.length === 4 + msgLen
          ? Buffer.alloc(0)
          : Buffer.from(recvBuf.subarray(4 + msgLen));

        const msgType = frame.readUInt8(0);
        const payload = frame.subarray(1);

        pendingCount += 1;
        msgQueue = msgQueue.then(async () => {
          if (socket.destroyed) return;
          let response;
          try {
            response = await handleMessage(msgType, payload);
          } catch {
            response = frameSshAgentMessage(SSH_AGENT_FAILURE);
          }
          if (!socket.destroyed) {
            socket.write(response);
          }
        }).finally(() => {
          pendingCount = Math.max(0, pendingCount - 1);
        });
      }
    });
  }

  function start() {
    if (running && server) {
      return Promise.resolve(getStatus());
    }
    return new Promise((resolve, reject) => {
      try {
        if (process.platform !== 'win32') {
          ensurePrivateDirSync(path.dirname(socketPath));
          removeStaleSocketSync(socketPath);
        }
      } catch (err) {
        reject(err);
        return;
      }

      const srv = net.createServer(handleConnection);
      srv.maxConnections = MAX_CONNECTIONS;

      const onErr = (err) => {
        running = false;
        server = null;
        reject(err);
      };
      srv.once('error', onErr);

      const listenOpts = process.platform === 'win32'
        ? { path: socketPath, readableAll: false, writableAll: false }
        : { path: socketPath };

      srv.listen(listenOpts, () => {
        srv.removeListener('error', onErr);
        if (process.platform !== 'win32') {
          try { fs.chmodSync(socketPath, 0o600); } catch {}
        }
        server = srv;
        running = true;
        srv.on('error', () => {});
        resolve(getStatus());
      });
    });
  }

  function stop() {
    wipeKeys();
    for (const sock of activeSockets) {
      try { sock.destroy(); } catch {}
    }
    activeSockets.clear();
    const srv = server;
    server = null;
    running = false;

    return new Promise((resolve) => {
      const cleanupSock = () => {
        if (process.platform !== 'win32') {
          try {
            const st = fs.lstatSync(socketPath);
            if (!st.isSymbolicLink() && (st.isSocket() || st.isFile())) {
              fs.unlinkSync(socketPath);
            }
          } catch {}
        }
        resolve(getStatus());
      };

      if (srv) {
        try {
          srv.close(cleanupSock);
        } catch {
          cleanupSock();
        }
      } else {
        cleanupSock();
      }
    });
  }

  function getStatus() {
    const exportCommand = process.platform === 'win32'
      ? `$env:SSH_AUTH_SOCK="${socketPath}"`
      : `export SSH_AUTH_SOCK="${socketPath}"`;
    return {
      running,
      socketPath,
      keyCount: keyMetaById.size,
      exportCommand,
    };
  }

  return {
    start,
    stop,
    syncKeys,
    wipeKeys,
    getStatus,
    getSocketPath: () => socketPath,
  };
}

module.exports = {
  SSH_AGENT_FAILURE,
  SSH_AGENTC_REQUEST_IDENTITIES,
  SSH_AGENT_IDENTITIES_ANSWER,
  SSH_AGENTC_SIGN_REQUEST,
  SSH_AGENT_SIGN_RESPONSE,
  getDefaultSocketPath,
  frameSshAgentMessage,
  createSshAgentServer,
};
