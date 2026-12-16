'use strict';
const assert = require('assert');
const crypto = require('crypto');
const fs     = require('fs');
const path   = require('path');
const os     = require('os');
const net    = require('net');

console.log('═'.repeat(60));
console.log('FUIN NATIVE HOST, ATOMIC STORAGE & PORTABILITY TEST SUITE');
console.log('═'.repeat(60));

// ── 1. safeCompare tests ─────────────────────────────────────────────
function safeCompare(a, b) {
  const key = crypto.randomBytes(32);
  const h1 = crypto.createHmac('sha256', key).update(String(a)).digest();
  const h2 = crypto.createHmac('sha256', key).update(String(b)).digest();
  return crypto.timingSafeEqual(h1, h2);
}

const tokA = crypto.randomBytes(32).toString('hex');
const tokB = crypto.randomBytes(32).toString('hex');
const alteredTokA = tokA.slice(0, 63) + (tokA[63] === '0' ? '1' : '0');

assert.strictEqual(safeCompare(tokA, tokA), true, 'Identical token must match');
assert.strictEqual(safeCompare(tokA, tokB), false, 'Different token must not match');
assert.strictEqual(safeCompare(tokA, alteredTokA), false, '1-char altered token must not match');
assert.strictEqual(safeCompare('', tokA), false, 'Empty string must not match');
assert.strictEqual(safeCompare(tokA.slice(0, 32), tokA), false, 'Truncated token must not match');
console.log('✓ 1. safeCompare timingSafeEqual validation passed');

// ── 2. Native host permission check logic tests ──────────────────────
function validateHostPermissions(stat, platform, currentUid) {
  if (!stat.isFile()) return { error: 'token-file-invalid' };
  if (platform !== 'win32') {
    if (typeof currentUid === 'number' && typeof stat.uid === 'number' && stat.uid !== currentUid) {
      return { error: 'token-file-wrong-owner' };
    }
    const mode = stat.mode & 0o777;
    if (mode !== 0o600) {
      return { error: 'token-file-insecure-permissions' };
    }
  }
  return { ok: true };
}

// POSIX checks
assert.deepStrictEqual(validateHostPermissions({ isFile: () => true, uid: 501, mode: 0o100600 }, 'darwin', 501), { ok: true });
assert.deepStrictEqual(validateHostPermissions({ isFile: () => true, uid: 501, mode: 0o100644 }, 'darwin', 501), { error: 'token-file-insecure-permissions' });
assert.deepStrictEqual(validateHostPermissions({ isFile: () => true, uid: 501, mode: 0o100666 }, 'darwin', 501), { error: 'token-file-insecure-permissions' });
assert.deepStrictEqual(validateHostPermissions({ isFile: () => true, uid: 501, mode: 0o100777 }, 'darwin', 501), { error: 'token-file-insecure-permissions' });
assert.deepStrictEqual(validateHostPermissions({ isFile: () => true, uid: 502, mode: 0o100600 }, 'linux', 501), { error: 'token-file-wrong-owner' });
assert.deepStrictEqual(validateHostPermissions({ isFile: () => false, uid: 501, mode: 0o40700 }, 'darwin', 501), { error: 'token-file-invalid' });

// Windows checks
assert.deepStrictEqual(validateHostPermissions({ isFile: () => true, uid: undefined, mode: 0o100666 }, 'win32', undefined), { ok: true }, 'Windows 0o666 NTFS file must pass');
assert.deepStrictEqual(validateHostPermissions({ isFile: () => true, uid: undefined, mode: 0o100444 }, 'win32', undefined), { ok: true }, 'Windows 0o444 read-only file must pass');
assert.deepStrictEqual(validateHostPermissions({ isFile: () => false, uid: undefined, mode: 0o40777 }, 'win32', undefined), { error: 'token-file-invalid' });
console.log('✓ 2. Native host permission checks (POSIX 0o600 & Windows 0o666 bypass) passed');

// ── 3. Token file generation, load, and corruption recovery ──────────
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fuin-token-test-'));
const testTokenPath = path.join(tmpDir, 'fuin.ext-token');

function getOrCreateTokenSim(filePath, platform) {
  if (fs.existsSync(filePath)) {
    try {
      const raw = fs.readFileSync(filePath, 'utf8').trim();
      if (/^[0-9a-f]{64}$/i.test(raw)) {
        if (platform !== 'win32') {
          try { fs.chmodSync(filePath, 0o600); } catch {}
        }
        return raw;
      }
    } catch {}
  }
  const tok = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(filePath, tok, { mode: 0o600, encoding: 'utf8' });
  if (platform !== 'win32') {
    try { fs.chmodSync(filePath, 0o600); } catch {}
  }
  return tok;
}

const createdTok = getOrCreateTokenSim(testTokenPath, process.platform);
assert.strictEqual(createdTok.length, 64, 'Token must be 64 hex characters (32 bytes)');
assert(/^[0-9a-f]{64}$/i.test(createdTok), 'Token must be valid hex');

const loadedTok = getOrCreateTokenSim(testTokenPath, process.platform);
assert.strictEqual(loadedTok, createdTok, 'Loading existing valid file must return identical token');

// Simulate recovery from corrupted/safeStorage ciphertext (83 bytes of binary data)
fs.writeFileSync(testTokenPath, Buffer.from('v10' + '\x00\x01\x02'.repeat(26) + 'end'), { mode: 0o600 });
const recoveredTok = getOrCreateTokenSim(testTokenPath, process.platform);
assert.strictEqual(recoveredTok.length, 64);
assert(/^[0-9a-f]{64}$/i.test(recoveredTok));
assert.notStrictEqual(recoveredTok, createdTok, 'Corrupted token must trigger fresh token generation');

fs.rmSync(tmpDir, { recursive: true, force: true });
console.log('✓ 3. Token generation, loading, and recovery from safeStorage ciphertext passed');

// ── 4. Atomic write & Crash Recovery Simulation ──────────────────────
const storageTmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fuin-storage-test-'));
const testDataFile = path.join(storageTmpDir, 'fuin.enc');
const testBackupDir = path.join(storageTmpDir, 'backups');
fs.mkdirSync(testBackupDir, { recursive: true, mode: 0o700 });

function writeAtomicSync(targetPath, data, options = {}) {
  const mode = options.mode || 0o600;
  const encoding = options.encoding || 'utf8';
  const dir = path.dirname(targetPath);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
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
    if (fd !== undefined) try { fs.closeSync(fd); } catch {}
  }
  fs.renameSync(tempPath, targetPath);
}

// Atomic write test
writeAtomicSync(testDataFile, 'VAULT_CONTENT_ORIGINAL', { mode: 0o600 });
assert.strictEqual(fs.readFileSync(testDataFile, 'utf8'), 'VAULT_CONTENT_ORIGINAL');

// Simulate backup before crash
fs.writeFileSync(path.join(testBackupDir, 'fuin.enc.2026-09-11T12-00-00-000Z.bak'), 'VAULT_BACKUP_CONTENT');

// Simulate 0-byte truncation crash
fs.writeFileSync(testDataFile, '');
assert.strictEqual(fs.statSync(testDataFile).size, 0);

// Test crash recovery logic
function simulateLoadDataWithRecovery(dataFile, backupDir) {
  if (!fs.existsSync(dataFile)) return null;
  const stat = fs.statSync(dataFile);
  if (stat.size === 0) {
    if (fs.existsSync(backupDir)) {
      const files = fs.readdirSync(backupDir)
        .filter(f => f.startsWith('fuin.enc.') && f.endsWith('.bak'))
        .map(f => ({ name: f, path: path.join(backupDir, f), stat: fs.statSync(path.join(backupDir, f)) }))
        .filter(f => f.stat.size > 0)
        .sort((a, b) => b.stat.mtime.getTime() - a.stat.mtime.getTime());
      if (files.length > 0) {
        const recovered = fs.readFileSync(files[0].path, 'utf8');
        writeAtomicSync(dataFile, recovered, { mode: 0o600 });
        return recovered;
      }
    }
  }
  return fs.readFileSync(dataFile, 'utf8');
}

const recoveredData = simulateLoadDataWithRecovery(testDataFile, testBackupDir);
assert.strictEqual(recoveredData, 'VAULT_BACKUP_CONTENT', 'Must recover latest non-empty backup');
assert.strictEqual(fs.readFileSync(testDataFile, 'utf8'), 'VAULT_BACKUP_CONTENT', 'Must persist recovered content to target file');
fs.rmSync(storageTmpDir, { recursive: true, force: true });
console.log('✓ 4. Atomic storage write and 0-byte crash-recovery passed');

// ── 5. End-to-end socket auth simulation ─────────────────────────────
const sockPath = process.platform === 'win32'
  ? '\\\\.\\pipe\\fuin-test-sock-' + Date.now()
  : path.join(os.tmpdir(), 'fuin-test-' + Date.now() + '.sock');

const serverToken = crypto.randomBytes(32).toString('hex');
let isUnlocked = true;

const server = net.createServer((socket) => {
  let buf = '';
  socket.on('data', (chunk) => {
    buf += chunk.toString('utf8');
    let nl;
    while ((nl = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, nl);
      buf = buf.slice(nl + 1);
      if (!line.trim()) continue;
      const msg = JSON.parse(line);
      const reply = (obj) => socket.write(JSON.stringify(obj) + '\n');
      if (!msg.token || typeof msg.token !== 'string' || !safeCompare(msg.token, serverToken)) {
        return reply({ id: msg.id, error: 'unauthorized' });
      }
      if (msg.type === 'ping') {
        return reply({ id: msg.id, ok: true, pong: true, timestamp: Date.now() });
      }
      if (msg.type === 'handshake') {
        const clientProto = Number(msg.protocolVersion) || 1;
        const compatible = (clientProto === 1);
        return reply({
          id: msg.id,
          ok: true,
          protocolVersion: 1,
          appVersion: '1.0.0-test',
          unlocked: !!isUnlocked,
          compatible
        });
      }
      if (!isUnlocked) {
        return reply({ id: msg.id, error: 'locked' });
      }
      if (msg.type === 'lookup') {
        reply({ id: msg.id, matches: [{ id: 'entry-1', site: 'example.com', username: 'user@example.com' }] });
      } else if (msg.type === 'reveal') {
        reply({ id: msg.id, requiresConfirmation: true });
      }
    }
  });
});

server.listen(sockPath, async () => {
  function querySocket(payload) {
    return new Promise((resolve) => {
      const client = net.createConnection(sockPath, () => {
        client.write(JSON.stringify(payload) + '\n');
      });
      client.on('data', (data) => {
        const res = JSON.parse(data.toString('utf8').trim());
        client.end();
        resolve(res);
      });
    });
  }

  // Valid token
  const res1 = await querySocket({ id: '1', type: 'lookup', domain: 'example.com', token: serverToken });
  assert.strictEqual(res1.error, undefined);
  assert.strictEqual(res1.matches.length, 1);

  // Missing token
  const res2 = await querySocket({ id: '2', type: 'lookup', domain: 'example.com' });
  assert.strictEqual(res2.error, 'unauthorized');

  // Invalid / Tampered token
  const res3 = await querySocket({ id: '3', type: 'lookup', domain: 'example.com', token: 'bad-token' });
  assert.strictEqual(res3.error, 'unauthorized');

  // Locked vault
  isUnlocked = false;
  const res4 = await querySocket({ id: '4', type: 'lookup', domain: 'example.com', token: serverToken });
  assert.strictEqual(res4.error, 'locked');

  // Handshake when locked (must still succeed and report unlocked: false)
  const res5 = await querySocket({ id: '5', type: 'handshake', protocolVersion: 1, token: serverToken });
  assert.strictEqual(res5.ok, true);
  assert.strictEqual(res5.compatible, true);
  assert.strictEqual(res5.unlocked, false);
  assert.strictEqual(res5.protocolVersion, 1);

  // Handshake with incompatible protocol version
  const res6 = await querySocket({ id: '6', type: 'handshake', protocolVersion: 99, token: serverToken });
  assert.strictEqual(res6.ok, true);
  assert.strictEqual(res6.compatible, false);

  // Ping test
  const res7 = await querySocket({ id: '7', type: 'ping', token: serverToken });
  assert.strictEqual(res7.ok, true);
  assert.strictEqual(res7.pong, true);

  server.close(async () => {
    if (process.platform !== 'win32' && fs.existsSync(sockPath)) {
      try { fs.unlinkSync(sockPath); } catch {}
    }
    console.log('✓ 5. Socket IPC authentication, missing token, tamper rejection, lockout handling, and handshake passed');

    // ── 6. Real extensionBridge & Native Host protocol-mismatch tests ────
    const extBridge = require('../../main/extensionBridge');
    assert.strictEqual(extBridge.PROTOCOL_VERSION, 1);

    const bridgeTmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fuin-ext-bridge-'));
    const mockApp = {
      getPath: () => bridgeTmpDir,
      getVersion: () => '1.0.3-test'
    };
    const bridgeToken = extBridge.getOrCreateExtToken(mockApp);
    const bridgeSock = extBridge.getExtSocketPath(mockApp);
    extBridge.startExtensionBridge({
      app: mockApp,
      getMainWindow: () => null,
      getIsUnlocked: () => false,
      onActivity: () => {}
    });

    async function queryRealBridge(payload) {
      for (let attempt = 0; attempt < 25; attempt++) {
        if (process.platform === 'win32' || fs.existsSync(bridgeSock)) break;
        await new Promise((r) => setTimeout(r, 20));
      }
      return new Promise((resolve, reject) => {
        const client = net.createConnection(bridgeSock, () => {
          client.write(JSON.stringify(payload) + '\n');
        });
        let buf = '';
        client.on('data', (chunk) => {
          buf += chunk.toString('utf8');
          const nl = buf.indexOf('\n');
          if (nl >= 0) {
            client.end();
            resolve(JSON.parse(buf.slice(0, nl)));
          }
        });
        client.on('error', reject);
      });
    }

    try {
      const eb1 = await queryRealBridge({ id: 'eb1', type: 'lookup', domain: 'github.com', protocolVersion: 99, token: bridgeToken });
      assert.strictEqual(eb1.error, 'protocol-mismatch');
      assert.strictEqual(eb1.compatible, false);
      assert.strictEqual(eb1.protocolVersion, 1);
      assert.strictEqual(eb1.clientProtocolVersion, 99);

      const eb2 = await queryRealBridge({ id: 'eb2', type: 'handshake', protocolVersion: 1, hostProtocolVersion: 99, token: bridgeToken });
      assert.strictEqual(eb2.ok, true);
      assert.strictEqual(eb2.compatible, false);
      assert.strictEqual(eb2.hostProtocolVersion, 99);

      const eb3 = await queryRealBridge({ id: 'eb3', type: 'handshake', protocolVersion: 1, hostProtocolVersion: 1, token: bridgeToken });
      assert.strictEqual(eb3.ok, true);
      assert.strictEqual(eb3.compatible, true);
      assert.strictEqual(eb3.appVersion, '1.0.3-test');
    } finally {
      extBridge.stopExtensionBridge();
      fs.rmSync(bridgeTmpDir, { recursive: true, force: true });
    }

    const { spawnSync } = require('child_process');
    const hostReqJson = JSON.stringify({ type: 'lookup', domain: 'github.com', protocolVersion: 99 });
    const hostReqBuf = Buffer.from(hostReqJson, 'utf8');
    const frame = Buffer.alloc(4 + hostReqBuf.length);
    frame.writeUInt32LE(hostReqBuf.length, 0);
    hostReqBuf.copy(frame, 4);
    const hostProc = spawnSync(process.execPath, [path.join(__dirname, '..', '..', 'native-host', 'host.js')], {
      input: frame,
      timeout: 5000
    });
    assert.strictEqual(hostProc.status, 0, `native-host exited with ${hostProc.status}: ${hostProc.stderr?.toString()}`);
    assert.ok(hostProc.stdout && hostProc.stdout.length > 4, 'native-host should write framed JSON response');
    const outLen = hostProc.stdout.readUInt32LE(0);
    const outPayload = JSON.parse(hostProc.stdout.slice(4, 4 + outLen).toString('utf8'));
    assert.strictEqual(outPayload.error, 'protocol-mismatch');
    assert.strictEqual(outPayload.hostProtocolVersion, 1);
    assert.strictEqual(outPayload.compatible, false);

    // Verify native-host allowlist includes list-vault-items and copy-secure card/note fields
    const hostCode = fs.readFileSync(path.join(__dirname, '..', '..', 'native-host', 'host.js'), 'utf8');
    assert.ok(hostCode.includes("'list-vault-items'"), 'ALLOWED_TYPES must include list-vault-items');
    for (const f of ['cardNumber', 'cardCvv', 'secureNote']) {
      assert.ok(hostCode.includes(`'${f}'`), `copy-secure must allow ${f}`);
    }
    const vaultItemsFrameReq = Buffer.from(JSON.stringify({ type: 'list-vault-items', protocolVersion: 99 }), 'utf8');
    const vaultItemsFrame = Buffer.alloc(4 + vaultItemsFrameReq.length);
    vaultItemsFrame.writeUInt32LE(vaultItemsFrameReq.length, 0);
    vaultItemsFrameReq.copy(vaultItemsFrame, 4);
    const vaultItemsProc = spawnSync(process.execPath, [path.join(__dirname, '..', '..', 'native-host', 'host.js')], {
      input: vaultItemsFrame,
      timeout: 5000
    });
    assert.strictEqual(vaultItemsProc.status, 0);
    const viLen = vaultItemsProc.stdout.readUInt32LE(0);
    const viPayload = JSON.parse(vaultItemsProc.stdout.slice(4, 4 + viLen).toString('utf8'));
    assert.strictEqual(viPayload.error, 'protocol-mismatch');
    console.log('✓ 6. Real extensionBridge & Native Host protocol-mismatch + list-vault-items guards passed');

    // ── 7. Tray Manager and Localized Notifications i18n tests ────────────
    const trayManager = require('../../main/trayManager');
    assert.strictEqual(typeof trayManager.TRAY_I18N, 'object');
    assert.strictEqual(trayManager.TRAY_I18N.tr.lock, 'Kilitle');
    assert.strictEqual(trayManager.TRAY_I18N.en.lock, 'Lock');
    assert.strictEqual(trayManager.TRAY_I18N.tr.vaultLockedTitle, 'Kasa Kilitlendi');
    assert.strictEqual(trayManager.TRAY_I18N.en.vaultLockedTitle, 'Vault Locked');

    // Test language toggle
    trayManager.updateLanguage('en');
    assert.strictEqual(trayManager.getLanguage(), 'en');
    trayManager.updateLanguage('tr');
    assert.strictEqual(trayManager.getLanguage(), 'tr');
    console.log('✓ 7. Tray manager dynamic i18n and notification keys passed');

    console.log('═'.repeat(60));
    console.log('ALL NATIVE HOST & STORAGE TEST CASES PASSED (100%)');
    console.log('═'.repeat(60));
  });
});
