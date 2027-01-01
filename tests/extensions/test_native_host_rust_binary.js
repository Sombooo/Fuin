'use strict';

/**
 * FUIN Extension Test: Standalone Rust Native Messaging Host Binary
 * Verifies framing, protocol validation, clamping, mock Unix socket relay,
 * strict POSIX 0600/symlink rejection, and extensionBridge binary selection.
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const extensionBridge = require('../../main/extensionBridge');
const { OUT_PATH, buildNativeHost } = require('../../scripts/build-native-host');

let passed = 0;
let failed = 0;

async function test(label, fn) {
  try {
    await fn();
    console.log(`  ✓ [PASS] ${label}`);
    passed++;
  } catch (err) {
    console.error(`  ✗ [FAIL] ${label}`);
    console.error(`    -> ${err.message}`);
    failed++;
  }
}

function encodeFrame(obj) {
  const json = Buffer.from(JSON.stringify(obj), 'utf8');
  const len = Buffer.alloc(4);
  len.writeUInt32LE(json.length, 0);
  return Buffer.concat([len, json]);
}

function runHostOnce(binPath, env, msgObj) {
  return new Promise((resolve, reject) => {
    const child = spawn(binPath, [], { env: { ...process.env, ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    const chunks = [];
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error('Native host timed out'));
    }, 5000);

    child.stdout.on('data', (c) => chunks.push(c));
    child.stderr.on('data', (c) => { stderr += c.toString('utf8'); });
    child.on('error', (err) => { clearTimeout(timer); reject(err); });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (code !== 0) return reject(new Error(`Exit ${code}: ${stderr}`));
      const buf = Buffer.concat(chunks);
      if (buf.length < 4) return reject(new Error(`Short response (${buf.length}B)`));
      const len = buf.readUInt32LE(0);
      if (buf.length < 4 + len) return reject(new Error('Truncated frame'));
      try {
        resolve(JSON.parse(buf.subarray(4, 4 + len).toString('utf8')));
      } catch (e) {
        reject(new Error(`Invalid JSON response: ${e.message}`));
      }
    });
    child.stdin.write(encodeFrame(msgObj));
    child.stdin.end();
  });
}

async function run() {
  console.log('═══════════════════════════════════════════════════════════════════');
  console.log('RUST NATIVE MESSAGING HOST BINARY TESTS');
  console.log('═══════════════════════════════════════════════════════════════════\n');

  if (!fs.existsSync(OUT_PATH)) {
    buildNativeHost();
  }
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fuin-rust-host-'));
  const token = crypto.randomBytes(32).toString('hex');
  const tokenPath = path.join(tmpDir, 'fuin.ext-token');
  const sockPath = path.join(tmpDir, 'fuin-ext.sock');

  let server = null;
  let received = [];

  try {
    await new Promise((resolve, reject) => {
      server = net.createServer((socket) => {
        let buf = '';
        socket.on('data', (chunk) => {
          buf += chunk.toString('utf8');
          const nl = buf.indexOf('\n');
          if (nl >= 0) {
            const req = JSON.parse(buf.slice(0, nl));
            received.push(req);
            socket.write(JSON.stringify({ ok: true, echoType: req.type, id: req.id }) + '\n');
            socket.end();
          }
        });
      });
      server.on('error', reject);
      server.listen(sockPath, () => {
        if (process.platform !== 'win32') {
          try { fs.chmodSync(sockPath, 0o600); } catch {}
        }
        resolve();
      });
    });
    fs.writeFileSync(tokenPath, token, { encoding: 'utf8', mode: 0o600 });
    fs.chmodSync(tokenPath, 0o600);

    await test('handshake relays cleanly with hostProtocolVersion and token', async () => {
      received = [];
      const res = await runHostOnce(OUT_PATH, { FUIN_USER_DATA_DIR: tmpDir }, {
        type: 'handshake',
        clientVersion: '1.0.6',
        protocolVersion: 1,
      });
      assert.strictEqual(res.ok, true);
      assert.strictEqual(received[0].type, 'handshake');
      assert.strictEqual(received[0].hostProtocolVersion, 1);
      assert.strictEqual(received[0].token, token);
    });

    await test('ping relays with timestamp', async () => {
      received = [];
      const res = await runHostOnce(OUT_PATH, { FUIN_USER_DATA_DIR: tmpDir }, { type: 'ping' });
      assert.strictEqual(res.ok, true);
      assert.strictEqual(typeof received[0].timestamp, 'number');
    });

    await test('lookup clamps domain length and strips unknown fields', async () => {
      received = [];
      const longDomain = 'a'.repeat(400) + '.example.com';
      const res = await runHostOnce(OUT_PATH, { FUIN_USER_DATA_DIR: tmpDir }, {
        type: 'lookup',
        domain: longDomain,
        evilField: 'should-be-dropped',
      });
      assert.strictEqual(res.ok, true);
      assert.strictEqual(received[0].domain.length, 253);
      assert.strictEqual(received[0].evilField, undefined);
    });

    await test('passkey-get sanitizes allowCredentials and clamps challenge', async () => {
      received = [];
      const res = await runHostOnce(OUT_PATH, { FUIN_USER_DATA_DIR: tmpDir }, {
        type: 'passkey-get',
        origin: 'https://example.com',
        rpId: 'example.com',
        challengeB64u: 'c'.repeat(700),
        allowCredentials: ['valid_id-1', 'bad!id', 'good2'],
      });
      assert.strictEqual(res.ok, true);
      assert.strictEqual(received[0].challengeB64u.length, 512);
      assert.deepStrictEqual(received[0].allowCredentials, ['valid_id-1', 'good2']);
    });

    await test('rejects protocol-mismatch, unknown-type, and bad-request', async () => {
      const mm = await runHostOnce(OUT_PATH, { FUIN_USER_DATA_DIR: tmpDir }, { type: 'lookup', protocolVersion: 99, domain: 'a.com' });
      assert.strictEqual(mm.error, 'protocol-mismatch');
      assert.strictEqual(mm.compatible, false);

      const unk = await runHostOnce(OUT_PATH, { FUIN_USER_DATA_DIR: tmpDir }, { type: 'shell-exec' });
      assert.strictEqual(unk.error, 'unknown-type');

      const bad = await runHostOnce(OUT_PATH, { FUIN_USER_DATA_DIR: tmpDir }, { foo: 'bar' });
      assert.strictEqual(bad.error, 'bad-request');
    });

    await test('rejects insecure 0644 token permissions on POSIX', async () => {
      if (process.platform === 'win32') return;
      fs.chmodSync(tokenPath, 0o644);
      const res = await runHostOnce(OUT_PATH, { FUIN_USER_DATA_DIR: tmpDir }, { type: 'ping' });
      assert.strictEqual(res.error, 'token-file-insecure-permissions');
      fs.chmodSync(tokenPath, 0o600);
    });

    await test('rejects symlink token file and symlink socket path', async () => {
      if (process.platform === 'win32') return;
      const symDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fuin-rust-sym-'));
      try {
        fs.symlinkSync(tokenPath, path.join(symDir, 'fuin.ext-token'));
        const tRes = await runHostOnce(OUT_PATH, { FUIN_USER_DATA_DIR: symDir }, { type: 'ping' });
        assert.strictEqual(tRes.error, 'token-file-invalid');

        const symSockDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fuin-rust-symsock-'));
        try {
          fs.writeFileSync(path.join(symSockDir, 'fuin.ext-token'), token, { mode: 0o600 });
          fs.chmodSync(path.join(symSockDir, 'fuin.ext-token'), 0o600);
          fs.symlinkSync(sockPath, path.join(symSockDir, 'fuin-ext.sock'));
          const sRes = await runHostOnce(OUT_PATH, { FUIN_USER_DATA_DIR: symSockDir }, { type: 'ping' });
          assert.strictEqual(sRes.error, 'socket-path-invalid');
        } finally {
          fs.rmSync(symSockDir, { recursive: true, force: true });
        }
      } finally {
        fs.rmSync(symDir, { recursive: true, force: true });
      }
    });

    await test('ensureNativeHostWrapper returns compiled Rust binary directly', () => {
      const mockApp = { isPackaged: false, getPath: () => tmpDir };
      const chosen = extensionBridge.ensureNativeHostWrapper(mockApp);
      assert.strictEqual(chosen, OUT_PATH);
      assert.ok(!chosen.endsWith('.sh') && !chosen.endsWith('.bat'));
    });
  } finally {
    if (server) server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log(`\nSUMMARY: ${passed} PASSED, ${failed} FAILED`);
  if (failed > 0) process.exit(1);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
