#!/usr/bin/env node
'use strict';

/**
 * FUIN - SSH Key Engine & OpenSSH Agent Protocol + Real ssh-add / ssh-keygen Test Suite
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const { spawnSync, execFile } = require('child_process');

const sshKeyEngine = require('../../services/sshKeyEngine');
const sshAgent = require('../../main/sshAgent');
const kdbxService = require('../../services/importers/kdbxService');

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    console.log(`  ✓ [PASS] ${name}`);
    passed++;
  } catch (err) {
    console.error(`  ✗ [FAIL] ${name}`);
    console.error(`    -> ${err && err.stack ? err.stack : err}`);
    failed++;
  }
}

function sendAgentFrame(socketPath, type, payload = Buffer.alloc(0)) {
  return new Promise((resolve, reject) => {
    const client = net.createConnection(socketPath);
    let recv = Buffer.alloc(0);
    client.on('error', reject);
    client.on('connect', () => {
      client.write(sshAgent.frameSshAgentMessage(type, payload));
    });
    client.on('data', (chunk) => {
      recv = Buffer.concat([recv, chunk]);
      if (recv.length >= 4) {
        const len = recv.readUInt32BE(0);
        if (recv.length >= 4 + len) {
          const respType = recv.readUInt8(4);
          const respPayload = recv.subarray(5, 4 + len);
          client.end();
          resolve({ type: respType, payload: respPayload });
        }
      }
    });
  });
}

function execFileAsync(bin, args, env) {
  return new Promise((resolve) => {
    execFile(bin, args, { env, encoding: 'utf8' }, (err, stdout, stderr) => {
      resolve({ status: err ? (err.code || 1) : 0, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

async function run() {
  console.log('═══════════════════════════════════════════════════════════════════');
  console.log('FUIN TEST SUITE: SSH KEY ENGINE & OPENSSH AGENT');
  console.log('═══════════════════════════════════════════════════════════════════\n');

  await test('1. sshKeyEngine generates & signs Ed25519 and ECDSA P-256 keys accurately', async () => {
    const ed = sshKeyEngine.generateSshKeyPair('ed25519', 'fuin-ed');
    assert.strictEqual(ed.keyType, 'ssh-ed25519');
    assert.ok(ed.authorizedKey.startsWith('ssh-ed25519 '));
    assert.ok(ed.fingerprint.startsWith('SHA256:'));
    assert.ok(ed.privateKeyPem.includes('BEGIN PRIVATE KEY'));

    const ec = sshKeyEngine.generateSshKeyPair('ecdsa-p256', 'fuin-ec');
    assert.strictEqual(ec.keyType, 'ecdsa-sha2-nistp256');
    assert.ok(ec.authorizedKey.startsWith('ecdsa-sha2-nistp256 '));
    assert.ok(ec.fingerprint.startsWith('SHA256:'));

    const challenge = Buffer.from('ssh-challenge-payload', 'utf8');
    const edSigBlob = sshKeyEngine.signWithPrivateKeyBuffer(
      Buffer.from(ed.privateKeyPem, 'utf8'),
      ed.keyType,
      challenge
    );
    const r1 = sshKeyEngine.readSshString(edSigBlob, 0);
    assert.strictEqual(r1.data.toString('utf8'), 'ssh-ed25519');
    const r2 = sshKeyEngine.readSshString(edSigBlob, r1.nextOffset);
    assert.strictEqual(r2.data.length, 64);
    assert.strictEqual(crypto.verify(null, challenge, crypto.createPrivateKey(ed.privateKeyPem), r2.data), true);

    const ecSigBlob = sshKeyEngine.signWithPrivateKeyBuffer(
      Buffer.from(ec.privateKeyPem, 'utf8'),
      ec.keyType,
      challenge
    );
    const er1 = sshKeyEngine.readSshString(ecSigBlob, 0);
    assert.strictEqual(er1.data.toString('utf8'), 'ecdsa-sha2-nistp256');
    const er2 = sshKeyEngine.readSshString(ecSigBlob, er1.nextOffset);
    const mpR = sshKeyEngine.readSshString(er2.data, 0);
    const mpS = sshKeyEngine.readSshString(er2.data, mpR.nextOffset);
    const trim32 = (b) => {
      let s = b;
      while (s.length > 32 && s[0] === 0) s = s.subarray(1);
      const out = Buffer.alloc(32);
      s.copy(out, 32 - s.length);
      return out;
    };
    const p1363 = Buffer.concat([trim32(mpR.data), trim32(mpS.data)]);
    assert.strictEqual(
      crypto.verify('sha256', challenge, { key: crypto.createPrivateKey(ec.privateKeyPem), dsaEncoding: 'ieee-p1363' }, p1363),
      true
    );
  });

  await test('2. sshKeyEngine parses real OpenSSH private keys (ssh-keygen Ed25519 & ECDSA P-256)', async () => {
    const hasKeygen = spawnSync('which', ['ssh-keygen']).status === 0;
    if (!hasKeygen) {
      console.log('    [SKIP] ssh-keygen not available on PATH');
      return;
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fuin-ssh-parse-'));
    try {
      for (const [typeFlag, algExpected] of [['ed25519', 'ed25519'], ['ecdsa', 'ecdsa-p256']]) {
        const keyPath = path.join(tmpDir, `id_${typeFlag}`);
        const gen = spawnSync('ssh-keygen', ['-t', typeFlag, ...(typeFlag === 'ecdsa' ? ['-b', '256'] : []), '-N', '', '-C', 'fuin-test', '-f', keyPath], {
          encoding: 'utf8',
        });
        assert.strictEqual(gen.status, 0, gen.stderr);
        const privPem = fs.readFileSync(keyPath, 'utf8');
        const pubText = fs.readFileSync(`${keyPath}.pub`, 'utf8').trim();
        const parsed = sshKeyEngine.parsePrivateKey(privPem);
        assert.strictEqual(parsed.algorithm, algExpected);
        assert.strictEqual(parsed.authorizedKey.split(' ').slice(0, 2).join(' '), pubText.split(' ').slice(0, 2).join(' '));
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await test('3. SSH Agent socket permissions, lock gate, sign approval/denial & fail-closed commands', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fuin-ssh-agent-'));
    const sockDir = path.join(tmpDir, 'sockdir');
    const sockPath = process.platform === 'win32'
      ? `\\\\.\\pipe\\fuin-ssh-test-${crypto.randomBytes(6).toString('hex')}`
      : path.join(sockDir, 'agent.sock');

    let unlocked = true;
    let approveSign = true;

    const agent = sshAgent.createSshAgentServer({
      socketPath: sockPath,
      getIsUnlocked: () => unlocked,
      onSignApproval: async () => approveSign,
    });

    try {
      await agent.start();
      if (process.platform !== 'win32') {
        assert.strictEqual(fs.statSync(sockDir).mode & 0o777, 0o700, 'Socket dir must be 0700');
        assert.strictEqual(fs.statSync(sockPath).mode & 0o777, 0o600, 'Socket must be 0600');
      }

      const kp = sshKeyEngine.generateSshKeyPair('ed25519', 'prod-git');
      const loaded = agent.syncKeys([
        { id: 'k1', title: 'Prod Git', sshPrivateKey: kp.privateKeyPem },
      ]);
      assert.strictEqual(loaded, 1);

      // 3a. REQUEST_IDENTITIES unlocked
      const idResp = await sendAgentFrame(sockPath, sshAgent.SSH_AGENTC_REQUEST_IDENTITIES);
      assert.strictEqual(idResp.type, sshAgent.SSH_AGENT_IDENTITIES_ANSWER);
      assert.strictEqual(idResp.payload.readUInt32BE(0), 1);

      // 3b. SIGN_REQUEST approved
      const signPayload = Buffer.concat([
        sshKeyEngine.encodeSshString(kp.publicKeyBlob),
        sshKeyEngine.encodeSshString(Buffer.from('sign-this-commit', 'utf8')),
        Buffer.alloc(4),
      ]);
      const signOk = await sendAgentFrame(sockPath, sshAgent.SSH_AGENTC_SIGN_REQUEST, signPayload);
      assert.strictEqual(signOk.type, sshAgent.SSH_AGENT_SIGN_RESPONSE);

      // 3c. SIGN_REQUEST denied
      approveSign = false;
      const signDeny = await sendAgentFrame(sockPath, sshAgent.SSH_AGENTC_SIGN_REQUEST, signPayload);
      assert.strictEqual(signDeny.type, sshAgent.SSH_AGENT_FAILURE);

      // 3d. Vault locked -> 0 identities and sign failure
      approveSign = true;
      unlocked = false;
      const lockedIds = await sendAgentFrame(sockPath, sshAgent.SSH_AGENTC_REQUEST_IDENTITIES);
      assert.strictEqual(lockedIds.payload.readUInt32BE(0), 0);
      const lockedSign = await sendAgentFrame(sockPath, sshAgent.SSH_AGENTC_SIGN_REQUEST, signPayload);
      assert.strictEqual(lockedSign.type, sshAgent.SSH_AGENT_FAILURE);

      // 3e. ADD_IDENTITY (17) -> fail-closed
      unlocked = true;
      const addFail = await sendAgentFrame(sockPath, 17, Buffer.from('ignored'));
      assert.strictEqual(addFail.type, sshAgent.SSH_AGENT_FAILURE);

      agent.wipeKeys();
      assert.strictEqual(agent.getStatus().keyCount, 0);
    } finally {
      await agent.stop();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await test('4. Real OpenSSH CLI smoke test (ssh-add -L and ssh-keygen -Y sign/verify)', async () => {
    const hasAdd = spawnSync('which', ['ssh-add']).status === 0;
    const hasKeygen = spawnSync('which', ['ssh-keygen']).status === 0;
    if (!hasAdd || !hasKeygen || process.platform === 'win32') {
      console.log('    [SKIP] OpenSSH CLI smoke test requires Unix ssh-add and ssh-keygen');
      return;
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fuin-ssh-cli-'));
    const sockPath = path.join(tmpDir, 'agent.sock');
    const agent = sshAgent.createSshAgentServer({
      socketPath: sockPath,
      getIsUnlocked: () => true,
      onSignApproval: async () => true,
    });

    try {
      await agent.start();
      const kp = sshKeyEngine.generateSshKeyPair('ed25519', 'fuin-git-sign');
      agent.syncKeys([{ id: 'cli-1', title: 'Fuin Git Sign', sshPrivateKey: kp.privateKeyPem }]);

      const env = { ...process.env, SSH_AUTH_SOCK: sockPath };
      const listRes = await execFileAsync('ssh-add', ['-L'], env);
      assert.strictEqual(listRes.status, 0, `ssh-add -L failed: ${listRes.stderr}`);
      assert.ok(listRes.stdout.includes(kp.publicKeyBlob.toString('base64')), 'ssh-add -L must return Fuin public key');

      // Real Git-style SSH signature via ssh-keygen -Y sign & verify
      const pubFile = path.join(tmpDir, 'id_ed25519.pub');
      const msgFile = path.join(tmpDir, 'commit.txt');
      const allowedFile = path.join(tmpDir, 'allowed_signers');
      fs.writeFileSync(pubFile, kp.authorizedKey + '\n', 'utf8');
      fs.writeFileSync(msgFile, 'tree 000000\nFuin SSH Agent Test Commit\n', 'utf8');
      fs.writeFileSync(allowedFile, `kadir@fuin.local ${kp.authorizedKey}\n`, 'utf8');

      const signRes = await execFileAsync('ssh-keygen', ['-Y', 'sign', '-f', pubFile, '-n', 'git', msgFile], env);
      assert.strictEqual(signRes.status, 0, `ssh-keygen -Y sign failed: ${signRes.stderr}`);
      const sigFile = `${msgFile}.sig`;
      assert.ok(fs.existsSync(sigFile), 'Signature file must be created');

      const verifySync = spawnSync(
        'ssh-keygen',
        ['-Y', 'verify', '-f', allowedFile, '-I', 'kadir@fuin.local', '-n', 'git', '-s', sigFile],
        { input: fs.readFileSync(msgFile), encoding: 'utf8' }
      );
      assert.strictEqual(verifySync.status, 0, `ssh-keygen -Y verify failed: ${verifySync.stderr}`);
    } finally {
      await agent.stop();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await test('5. KDBX 4.0 round-trip preserves ssh_key entries accurately', async () => {
    const kp = sshKeyEngine.generateSshKeyPair('ed25519', 'kdbx-ssh');
    const buf = await kdbxService.exportKdbxBuffer(
      [
        {
          id: '66666666-6666-4666-8666-666666666666',
          type: 'ssh_key',
          title: 'Production Bastion SSH',
          sshAlgorithm: kp.algorithm,
          sshKeyType: kp.keyType,
          sshPublicKey: kp.authorizedKey,
          sshPrivateKey: kp.privateKeyPem,
          sshFingerprint: kp.fingerprint,
          category: 'Geliştirici / Araçlar',
        },
      ],
      'KdbxSsh!2026',
      { memoryBytes: 1024 * 1024, iterations: 2 }
    );
    const imported = await kdbxService.importKdbxBuffer(buf, 'KdbxSsh!2026');
    assert.strictEqual(imported.count, 1);
    const e = imported.entries[0];
    assert.strictEqual(e.type, 'ssh_key');
    assert.strictEqual(e.sshKeyType, 'ssh-ed25519');
    assert.strictEqual(e.sshPublicKey, kp.authorizedKey);
    assert.strictEqual(e.sshPrivateKey, kp.privateKeyPem);
    assert.strictEqual(e.sshFingerprint, kp.fingerprint);
  });

  await test('6. Single-flight sign approval & per-socket pipelined frame DoS cap', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fuin-ssh-dos-'));
    const sockPath = path.join(tmpDir, 'agent.sock');
    let releaseFirstApproval;
    const firstApprovalEntered = new Promise((res) => { releaseFirstApproval = res; });
    let finishFirstApproval;
    let calls = 0;

    const agent = sshAgent.createSshAgentServer({
      socketPath: sockPath,
      getIsUnlocked: () => true,
      onSignApproval: async () => {
        calls += 1;
        if (calls === 1) {
          releaseFirstApproval();
          return new Promise((resolve) => {
            finishFirstApproval = resolve;
          });
        }
        return true;
      },
    });

    try {
      await agent.start();
      const kp = sshKeyEngine.generateSshKeyPair('ed25519', 'single-flight');
      agent.syncKeys([{ id: 'sf-1', title: 'Single Flight', sshPrivateKey: kp.privateKeyPem }]);
      const signPayload = Buffer.concat([
        sshKeyEngine.encodeSshString(kp.publicKeyBlob),
        sshKeyEngine.encodeSshString(Buffer.from('concurrent-msg', 'utf8')),
        Buffer.alloc(4),
      ]);

      // Start first sign request and wait until approval modal is in-flight
      const p1 = sendAgentFrame(sockPath, sshAgent.SSH_AGENTC_SIGN_REQUEST, signPayload);
      await firstApprovalEntered;

      // Second concurrent sign request must fail closed immediately without stacking prompts
      const r2 = await sendAgentFrame(sockPath, sshAgent.SSH_AGENTC_SIGN_REQUEST, signPayload);
      assert.strictEqual(r2.type, sshAgent.SSH_AGENT_FAILURE);
      assert.strictEqual(calls, 1, 'Second concurrent sign must not invoke onSignApproval');

      finishFirstApproval(true);
      const r1 = await p1;
      assert.strictEqual(r1.type, sshAgent.SSH_AGENT_SIGN_RESPONSE);

      // Pipelining > MAX_PENDING_PER_SOCKET (8) identity requests in one write must close socket
      const closed = await new Promise((resolve) => {
        const client = net.createConnection(sockPath);
        let settled = false;
        const done = (val) => {
          if (!settled) {
            settled = true;
            resolve(val);
          }
        };
        client.on('connect', () => {
          const single = sshAgent.frameSshAgentMessage(sshAgent.SSH_AGENTC_REQUEST_IDENTITIES);
          const burst = Buffer.concat(Array.from({ length: 12 }, () => single));
          client.write(burst);
        });
        client.on('close', () => done(true));
        client.on('error', () => done(true));
        setTimeout(() => { client.destroy(); done(false); }, 3000);
      });
      assert.strictEqual(closed, true, 'Socket must be dropped when exceeding MAX_PENDING_PER_SOCKET');
    } finally {
      await agent.stop();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  console.log(`\nSUMMARY: ${passed} PASSED, ${failed} FAILED`);
  if (failed > 0) process.exit(1);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
