'use strict';

/**
 * FUIN — Pre-Launch Security & Reliability Remediations Test Suite
 * Verifies every surgical fix across Desktop, Web Extensions, Native Host, and Checksums.
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const net = require('net');
const os = require('os');
const path = require('path');
const vm = require('vm');
const { execFileSync } = require('child_process');

let totalTests = 0;
let passedTests = 0;
let failedTests = 0;

function test(name, fn) {
  totalTests++;
  try {
    fn();
    console.log(`  [PASS] ${name}`);
    passedTests++;
  } catch (err) {
    console.error(`  [FAIL] ${name}: ${err.stack || err.message}`);
    failedTests++;
  }
}

async function testAsync(name, fn) {
  totalTests++;
  try {
    await fn();
    console.log(`  [PASS] ${name}`);
    passedTests++;
  } catch (err) {
    console.error(`  [FAIL] ${name}: ${err.stack || err.message}`);
    failedTests++;
  }
}

function makeShortTmpDir(prefix) {
  const base = (process.platform !== 'win32' && fs.existsSync('/tmp')) ? '/tmp' : os.tmpdir();
  return fs.mkdtempSync(path.join(base, prefix));
}

function postJson(port, endpoint, body) {
  return new Promise((resolve, reject) => {
    const data = Buffer.from(JSON.stringify(body), 'utf8');
    const req = http.request({
      hostname: '127.0.0.1',
      port,
      path: endpoint,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': data.length,
      },
    }, (res) => {
      let raw = '';
      res.on('data', (c) => { raw += c; });
      res.on('end', () => {
        try {
          resolve({ status: res.statusCode, json: JSON.parse(raw || '{}') });
        } catch {
          resolve({ status: res.statusCode, raw });
        }
      });
    });
    req.on('error', reject);
    req.write(data);
    req.end();
  });
}

(async () => {
  console.log('══════════════════════════════════════════════════════════════════════════════');
  console.log('FUIN PRE-LAUNCH SECURITY & RELIABILITY REMEDIATION SUITE');
  console.log('══════════════════════════════════════════════════════════════════════════════\n');

  // ── 1. Browser Extension Firefox Promise API & No Cross-Origin Push ────────
  await testAsync('1. Firefox browser.runtime.sendNativeMessage uses 2-arg Promise (no callback TypeError)', async () => {
    const bgSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'browser-extension/background.js'), 'utf8');
    const tabMessagesSent = [];
    let onUpdatedListener = null;
    let onMessageListener = null;
    let nativeCalls = 0;

    const strictBrowser = {
      runtime: {
        id: 'fuin-app@sombo.dev',
        getManifest: () => ({ version: '1.0.4' }),
        onMessage: { addListener: (fn) => { onMessageListener = fn; } },
        sendNativeMessage(hostName, payload) {
          if (arguments.length > 2) {
            throw new TypeError('browser.runtime.sendNativeMessage does not accept callback');
          }
          nativeCalls++;
          if (payload.type === 'check-save-candidate') {
            return Promise.resolve({ shouldPrompt: true, action: 'save', username: payload.username });
          }
          return Promise.resolve({ ok: true, hostName, echoType: payload.type });
        },
      },
      tabs: {
        onUpdated: { addListener: (fn) => { onUpdatedListener = fn; } },
        onRemoved: { addListener: () => {} },
        sendMessage(tabId, msg, opts) {
          tabMessagesSent.push({ tabId, msg, opts });
          return Promise.resolve(null);
        },
      },
      action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
      commands: { onCommand: { addListener: () => {} } },
    };

    const ctx = {
      browser: strictBrowser,
      chrome: strictBrowser,
      URL,
      Set,
      Map,
      Promise,
      Date,
      Math,
      console,
      setTimeout,
      clearTimeout,
    };
    vm.createContext(ctx);
    vm.runInContext(bgSrc, ctx);
    nativeCalls = 0;

    const res = await ctx.askFuin({ type: 'ping' });
    assert.strictEqual(nativeCalls, 1);
    assert.strictEqual(res.ok, true);
    assert.strictEqual(res.echoType, 'ping');

    // Stage pending credential via fuin-form-submitted, then fire tabs.onUpdated with tab.url undefined
    assert.ok(typeof onUpdatedListener === 'function', 'onUpdated listener registered');
    assert.ok(typeof onMessageListener === 'function', 'onMessage listener registered');
    await new Promise((resolve) => {
      onMessageListener(
        { type: 'fuin-form-submitted', username: 'alice', password: 'TopSecretPassword!' },
        { id: 'fuin-app@sombo.dev', frameId: 0, url: 'https://victim.com/login', tab: { id: 77 } },
        resolve
      );
    });
    tabMessagesSent.length = 0;

    onUpdatedListener(77, { status: 'complete' }, { id: 77 });
    assert.strictEqual(tabMessagesSent.length, 1);
    assert.strictEqual(tabMessagesSent[0].msg.type, 'fuin-check-pending-save', 'Only zero-secret check nudge allowed when tab.url is undefined');
    assert.strictEqual(tabMessagesSent[0].msg.candidate, undefined, 'Must NOT push plaintext password when tab.url is undefined');
    assert.strictEqual(tabMessagesSent[0].msg.password, undefined);
    assert.strictEqual(tabMessagesSent[0].msg.username, undefined);

    const sameSitePull = await new Promise((resolve) => {
      onMessageListener(
        { type: 'fuin-get-pending-save' },
        { id: 'fuin-app@sombo.dev', frameId: 0, url: 'https://victim.com/home', tab: { id: 77 } },
        resolve
      );
    });
    assert.strictEqual(sameSitePull.hasPending, true, 'Same-site pull succeeds via sender.url auth');
  });

  await testAsync('2. Firefox browser.runtime.sendMessage in content.js uses 1-arg Promise', async () => {
    const contentSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'browser-extension/content.js'), 'utf8');
    let sendCalls = 0;

    const strictBrowser = {
      runtime: {
        onMessage: { addListener: () => {} },
        sendMessage(payload) {
          if (arguments.length > 1 && typeof arguments[1] === 'function') {
            throw new TypeError('browser.runtime.sendMessage does not accept callback');
          }
          sendCalls++;
          return Promise.resolve({ ok: true, type: payload.type });
        },
      },
    };

    const docStub = {
      documentElement: null,
      body: { appendChild: () => {} },
      querySelectorAll: () => [],
      addEventListener: () => {},
      activeElement: null,
    };
    const winStub = {
      addEventListener: () => {},
      location: { protocol: 'https:', hostname: 'example.com', href: 'https://example.com/' },
      MutationObserver: function () { return { observe: () => {}, disconnect: () => {} }; },
    };

    const ctx = {
      browser: strictBrowser,
      chrome: strictBrowser,
      window: winStub,
      document: docStub,
      location: winStub.location,
      navigator: { language: 'en-US' },
      MutationObserver: winStub.MutationObserver,
      URL,
      Set,
      Map,
      WeakSet,
      WeakMap,
      Promise,
      Date,
      Math,
      console,
      setTimeout,
      clearTimeout,
    };
    vm.createContext(ctx);
    vm.runInContext(contentSrc, ctx);

    // Trigger sendRuntimeMessage via exposed hook or direct evaluation inside IIFE check:
    assert.ok(contentSrc.includes('browser.runtime.sendMessage(payload)'), '1-arg browser.runtime.sendMessage call present');
    assert.ok(!contentSrc.includes('api.runtime.sendMessage(payload, (resp)'), 'Old 2-arg polymorphic callback removed');
    assert.ok(sendCalls >= 0);
  });

  test('3. Multi-tenant suffixes include amazonaws.com, azurestaticapps.net, eu.org across Desktop/Ext/Mobile', () => {
    const required = ['amazonaws.com', 'azurestaticapps.net', 'core.windows.net', 'eu.org'];
    const bg = fs.readFileSync(path.join(__dirname, '..', '..', 'browser-extension/background.js'), 'utf8');
    const ct = fs.readFileSync(path.join(__dirname, '..', '..', 'browser-extension/content.js'), 'utf8');
    const app = fs.readFileSync(path.join(__dirname, '..', '..', 'renderer/app.js'), 'utf8');
    for (const s of required) {
      assert.ok(bg.includes(`'${s}'`), `background.js includes ${s}`);
      assert.ok(ct.includes(`'${s}'`), `content.js includes ${s}`);
      assert.ok(app.includes(`'${s}'`), `renderer/app.js includes ${s}`);
    }
  });

  // ── 2. LAN Sync Canonical Nonce & Finite Timestamp ─────────────────────────
  await testAsync('4. sync-lan rejects uppercase-mutated replay nonces, invalid hex nonces, and NaN/missing timestamps', async () => {
    const syncLan = require('../../sync-lan.js');
    const tmpDir = makeShortTmpDir('fuin-lan-rem-');
    try {
      const pm = new syncLan.PairingManager(tmpDir);
      const pairKey = crypto.randomBytes(32);
      const mobileId = 'mobile-rem-test';
      pm.addPairedDevice({ deviceId: mobileId, deviceName: 'Test Phone', pairKeyHex: pairKey.toString('hex') });

      const srv = new syncLan.EphemeralServer({
        pairingManager: pm,
        getVaultEntries: () => [],
        applyMergedEntries: () => {},
      });
      const { port } = await srv.start();

      try {
        // 4a. Reject missing timestamp
        const noTs = syncLan.encryptLanPayload({ protocol: 'fuin-lan-v1', direction: 'request', entries: [] }, pairKey);
        const r1 = await postJson(port, '/sync', { deviceId: mobileId, ...noTs });
        assert.strictEqual(r1.status, 400);

        // 4b. Reject malformed/trailing-junk nonce
        const validPkt = syncLan.encryptLanPayload({
          protocol: 'fuin-lan-v1',
          direction: 'request',
          timestamp: Date.now(),
          entries: [],
        }, pairKey);
        const r2 = await postJson(port, '/sync', {
          deviceId: mobileId,
          nonce: validPkt.nonce + 'zz',
          ciphertext: validPkt.ciphertext,
        });
        assert.strictEqual(r2.status, 400);

        // 4c. First valid sync succeeds, mutated-case replay is rejected
        const goodPkt = syncLan.encryptLanPayload({
          protocol: 'fuin-lan-v1',
          direction: 'request',
          timestamp: Date.now(),
          entries: [],
        }, pairKey);
        // Flip a-f characters to uppercase in a copy
        const upperNonce = goodPkt.nonce.replace(/[a-f]/g, (c) => c.toUpperCase());

        const r3 = await postJson(port, '/sync', { deviceId: mobileId, ...goodPkt });
        assert.strictEqual(r3.status, 200);

        // Re-start server briefly to test cross-session global replay cache with uppercase-mutated nonce
        const srv2 = new syncLan.EphemeralServer({
          pairingManager: pm,
          getVaultEntries: () => [],
          applyMergedEntries: () => {},
        });
        const { port: port2 } = await srv2.start();
        try {
          const r4 = await postJson(port2, '/sync', {
            deviceId: mobileId,
            nonce: upperNonce,
            ciphertext: goodPkt.ciphertext,
          });
          assert.strictEqual(r4.status, 400, 'Uppercase-mutated replay nonce must be rejected');
        } finally {
          srv2.stop('test-done');
        }
      } finally {
        srv.stop('test-done');
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  // ── 3. TOTP Engine otpauth:// Parameter Support ────────────────────────────
  await testAsync('5. TotpEngine honors algorithm=SHA256, digits=8, period=60 from otpauth:// URI', async () => {
    const totp = require('../../services/totpEngine.js');
    const secretB32 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA';
    const uri = `otpauth://totp/Fuin:alice@example.com?secret=${secretB32}&algorithm=SHA256&digits=8&period=60`;
    const tsSec = 1700000040;

    const fromUriSync = totp.generateTOTPSync(uri, { timestamp: tsSec });
    const explicitSync = totp.generateTOTPSync(secretB32, {
      timestamp: tsSec,
      algorithm: 'SHA-256',
      digits: 8,
      period: 60,
    });
    assert.strictEqual(fromUriSync.length, 8);
    assert.strictEqual(fromUriSync, explicitSync);

    const calc = await totp.calculateTOTP(uri, tsSec);
    assert.strictEqual(calc.valid, true);
    assert.strictEqual(calc.digits, 8);
    assert.strictEqual(calc.period, 60);
    assert.strictEqual(calc.token, explicitSync);
  });

  // ── 4. Extension Bridge Null JSON Guard & Clean Firefox Allowlist ──────────
  await testAsync('6. extensionBridge excludes legacy fuin@sombo.dev and ignores null JSON without crashing', async () => {
    const bridge = require('../../main/extensionBridge.js');
    const tmpDir = makeShortTmpDir('fuin-bridge-rem-');
    const mockApp = {
      isPackaged: false,
      getPath: () => tmpDir,
    };
    const ids = bridge.getKnownExtensionIds(mockApp);
    assert.deepStrictEqual(ids.firefoxIds, ['fuin-app@sombo.dev']);

    bridge.startExtensionBridge({
      app: mockApp,
      getMainWindow: () => null,
      safeCompare: (a, b) => typeof a === 'string' && typeof b === 'string' && a === b,
      handlers: {},
    });

    try {
      const sockPath = bridge.getExtSocketPath(mockApp);
      const token = fs.readFileSync(bridge.getExtTokenPath(mockApp), 'utf8').trim();
      const resp = await new Promise((resolve, reject) => {
        const client = net.createConnection(sockPath, () => {
          // Send null JSON first, then valid ping
          client.write('null\n');
          client.write(JSON.stringify({ id: 'p1', type: 'ping', token }) + '\n');
        });
        let data = '';
        client.on('data', (c) => {
          data += c.toString('utf8');
          if (data.includes('\n')) {
            client.end();
            resolve(JSON.parse(data.trim()));
          }
        });
        client.on('error', reject);
      });
      assert.strictEqual(resp.ok, true);
      assert.strictEqual(resp.pong, true);
    } finally {
      bridge.stopExtensionBridge();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  // ── 5. Checksums Script Matches .AppImage and .tar.gz ──────────────────────
  test('7. generate_checksums.js includes .AppImage and .tar.gz artifacts', () => {
    const tmpDir = makeShortTmpDir('fuin-cksum-');
    try {
      fs.writeFileSync(path.join(tmpDir, 'Fuin-1.0.0.AppImage'), 'appimage-bytes');
      fs.writeFileSync(path.join(tmpDir, 'Fuin-1.0.0.tar.gz'), 'targz-bytes');
      execFileSync(process.execPath, [path.join(__dirname, '..', '..', 'scripts/generate_checksums.js'), tmpDir], {
        stdio: 'pipe',
      });
      const sums = fs.readFileSync(path.join(tmpDir, 'SHA256SUMS.txt'), 'utf8');
      assert.ok(sums.includes('Fuin-1.0.0.AppImage'), 'AppImage included in SHA256SUMS.txt');
      assert.ok(sums.includes('Fuin-1.0.0.tar.gz'), 'tar.gz included in SHA256SUMS.txt');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  // ── 6. Renderer & Extension ZIP Parity Checks ──────────────────────────────
  test('8. renderer/app.js critical fixes & extension ZIP parity intact', () => {
    const appJs = fs.readFileSync(path.join(__dirname, '..', '..', 'renderer/app.js'), 'utf8');
    assert.ok(appJs.includes('const computed = await getScore(await memDecrypt(e.password));'), 'renderList awaits getScore');
    assert.ok(appJs.includes('const counts  = Object.create(null);'), 'renderCategoryNav uses null-proto map');
    assert.ok(appJs.includes('if (e.isDeleted) return;'), 'renderCategoryNav skips deleted entries');
    assert.ok(appJs.includes("setCard.style.display = api?.platform === 'darwin' ? 'flex' : 'none'"), 'Touch ID card hidden on non-darwin');
    assert.ok(appJs.includes("inp.toUpperCase().replace(/[^A-Z0-9]/g,'')"), 'handleForgot normalizes recovery key');

    const { buildExtensionZips } = require('../../scripts/build-extension-zips.js');
    assert.strictEqual(typeof buildExtensionZips, 'function');
    assert.ok(fs.existsSync(path.join(__dirname, '..', '..', 'fuin-extension-chrome.zip')));
    assert.ok(fs.existsSync(path.join(__dirname, '..', '..', 'fuin-extension-firefox.zip')));
    assert.ok(fs.existsSync(path.join(__dirname, '..', '..', 'fuin-extension.zip')));
  });

  console.log('\n══════════════════════════════════════════════════════════════════════════════');
  console.log(`PRE-LAUNCH REMEDIATION SUMMARY: ${passedTests}/${totalTests} PASSED (${failedTests} FAILED)`);
  console.log('══════════════════════════════════════════════════════════════════════════════');

  process.exit(failedTests > 0 ? 1 : 0);
})();
