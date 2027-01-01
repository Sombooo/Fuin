'use strict';

/**
 * FUIN SECURITY TEST: Touch ID Code -8 (LAErrorBiometryLockout) Error Handling
 *
 * Verifies:
 *   1. `classifyTouchIdError` maps LAErrorDomain codes (-8, -7, -6, -5, -4, -2, -1, -9)
 *      and descriptive messages accurately.
 *   2. `sshPasskeyIpc` falls back to `dialog.showMessageBox` with a lockout note on Code -8
 *      for both SSH sign approval and Passkey approval, and does NOT show a dialog on
 *      explicit user cancel (Code -2) or authentication failed (Code -1).
 *   3. `main.js` `touchid-unlock` records `lastError: 'biometry-lockout'` on Code -8.
 *   4. `renderer/app.js` `initTouchId()` displays `toastTouchIdLockoutError` and focuses
 *      `#masterInp` when `lastError === 'biometry-lockout'`.
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.resolve(__dirname, '..', '..');
const { classifyTouchIdError, isBiometryLockoutError } = require('../../main/touchIdHelper');
const { createSshPasskeyIpc } = require('../../main/ipc/sshPasskeyIpc');
const passkeyEngine = require('../../services/passkeyEngine');

let passed = 0;
let failed = 0;

function test(label, fn) {
  try {
    fn();
    console.log(`  ✓ [PASS] ${label}`);
    passed++;
  } catch (err) {
    console.error(`  ✗ [FAIL] ${label}`);
    console.error(`         ${err.message}`);
    failed++;
  }
}

async function testAsync(label, fn) {
  try {
    await fn();
    console.log(`  ✓ [PASS] ${label}`);
    passed++;
  } catch (err) {
    console.error(`  ✗ [FAIL] ${label}`);
    console.error(`         ${err.message}`);
    failed++;
  }
}

(async () => {
  console.log('═'.repeat(70));
  console.log('FUIN TEST: TOUCH ID CODE -8 (LAErrorBiometryLockout) HANDLING');
  console.log('═'.repeat(70));

  // ── 1. Classifier Unit Tests ───────────────────────────────────────────
  test('1.1 Code -8 numeric err.code classifies as biometry-lockout with dialog fallback', () => {
    const err = Object.assign(new Error('Biometry failed'), { code: -8 });
    const res = classifyTouchIdError(err);
    assert.strictEqual(res.code, 'biometry-lockout');
    assert.strictEqual(res.osErrorCode, -8);
    assert.strictEqual(res.isLockout, true);
    assert.strictEqual(res.shouldFallbackToDialog, true);
    assert.strictEqual(isBiometryLockoutError(err), true);
  });

  test('1.2 LAErrorDomain message with Code=-8 classifies as biometry-lockout', () => {
    const err = new Error('Error Domain=com.apple.LocalAuthentication Code=-8 "Biometry is locked out."');
    const res = classifyTouchIdError(err);
    assert.strictEqual(res.code, 'biometry-lockout');
    assert.strictEqual(res.osErrorCode, -8);
    assert.strictEqual(res.isLockout, true);
    assert.strictEqual(res.shouldFallbackToDialog, true);
  });

  test('1.3 Unavailable codes (-5, -6, -7) classify as touchid-unavailable with dialog fallback', () => {
    for (const c of [-5, -6, -7]) {
      const res = classifyTouchIdError(Object.assign(new Error('unavailable'), { code: c }));
      assert.strictEqual(res.code, 'touchid-unavailable', `code ${c}`);
      assert.strictEqual(res.osErrorCode, c);
      assert.strictEqual(res.isLockout, false);
      assert.strictEqual(res.shouldFallbackToDialog, true);
    }
  });

  test('1.4 Cancel codes (-2, -4, -9) classify as biometric-canceled with NO dialog fallback', () => {
    for (const c of [-2, -4, -9]) {
      const res = classifyTouchIdError(Object.assign(new Error('Canceled by user'), { code: c }));
      assert.strictEqual(res.code, 'biometric-canceled', `code ${c}`);
      assert.strictEqual(res.shouldFallbackToDialog, false);
      assert.strictEqual(res.isLockout, false);
    }
  });

  test('1.5 Authentication failed (-1) classifies as biometric-failed with NO dialog fallback', () => {
    const res = classifyTouchIdError(Object.assign(new Error('Authentication failed'), { code: -1 }));
    assert.strictEqual(res.code, 'biometric-failed');
    assert.strictEqual(res.osErrorCode, -1);
    assert.strictEqual(res.shouldFallbackToDialog, false);
  });

  test('1.6 Null / unknown errors classify safely without throwing or dialog bypass', () => {
    const rNull = classifyTouchIdError(null);
    assert.strictEqual(rNull.code, 'biometric-error');
    assert.strictEqual(rNull.shouldFallbackToDialog, false);
    const rUnknown = classifyTouchIdError(new Error('unexpected failure'));
    assert.strictEqual(rUnknown.code, 'biometric-error');
    assert.strictEqual(rUnknown.shouldFallbackToDialog, false);
  });

  test('1.7 Numeric OS error code takes strict precedence over crafted message text', () => {
    const spoofedCancel = Object.assign(new Error('Key "Biometry is locked out" canceled'), { code: -2 });
    const r1 = classifyTouchIdError(spoofedCancel);
    assert.strictEqual(r1.code, 'biometric-canceled');
    assert.strictEqual(r1.shouldFallbackToDialog, false);

    const spoofedFail = Object.assign(new Error('RP not available'), { code: -1 });
    const r2 = classifyTouchIdError(spoofedFail);
    assert.strictEqual(r2.code, 'biometric-failed');
    assert.strictEqual(r2.shouldFallbackToDialog, false);
  });

  // ── 2. SSH & Passkey IPC Fallback Tests ────────────────────────────────
  function makeMockIpcEnv({ platform = 'darwin', lang = 'tr', touchIdError = null, dialogResponse = 1 }) {
    const handlers = {};
    const dialogCalls = [];
    let capturedSignApproval = null;
    const approvalStore = passkeyEngine.createPasskeyApprovalStore({ ttlMs: 15000, maxPending: 8 });
    const ipcMain = {
      handle(ch, fn) { handlers[ch] = fn; },
    };
    const app = { getPath: () => '/tmp/fuin-touchid-test' };
    const dialog = {
      async showMessageBox(_win, opts) {
        dialogCalls.push(opts);
        return { response: dialogResponse };
      },
    };
    const systemPreferences = {
      canPromptTouchID: () => platform === 'darwin',
      async promptTouchID() {
        if (touchIdError) throw touchIdError;
        return true;
      },
    };
    const createSshAgentServer = (opts) => {
      capturedSignApproval = opts.onSignApproval;
      return {
        start: async () => {},
        stop: async () => {},
        wipeKeys: () => {},
        syncKeys: () => 0,
        getStatus: () => ({ running: false }),
      };
    };
    const fakeWin = { isDestroyed: () => false };
    const origPlatform = Object.getOwnPropertyDescriptor(process, 'platform');
    Object.defineProperty(process, 'platform', { value: platform, configurable: true });
    const restore = () => {
      if (origPlatform) Object.defineProperty(process, 'platform', origPlatform);
    };
    const sshPasskey = createSshPasskeyIpc({
      ipcMain,
      app,
      dialog,
      systemPreferences,
      sshKeyEngine: { generateSshKeyPair: () => ({}), parsePrivateKey: () => ({}) },
      createSshAgentServer,
      passkeyEngine,
      passkeyApprovalStore: approvalStore,
      assertTrustedIpcSender: () => {},
      writeAtomicSync: () => {},
      getMainWindow: () => fakeWin,
      getIsUnlocked: () => true,
      getCurrentLang: () => lang,
      recordActivity: () => {},
    });
    sshPasskey.initSshAgent();
    return { handlers, dialogCalls, getSignApproval: () => capturedSignApproval, restore };
  }

  await testAsync('2.1 SSH sign approval falls back to dialog with Code -8 note on lockout', async () => {
    const env = makeMockIpcEnv({
      lang: 'en',
      touchIdError: new Error('Error Domain=com.apple.LocalAuthentication Code=-8 "Biometry is locked out."'),
      dialogResponse: 1,
    });
    try {
      const ok = await env.getSignApproval()({ title: 'Prod Key', fingerprint: 'SHA256:abc' });
      assert.strictEqual(ok, true);
      assert.strictEqual(env.dialogCalls.length, 1);
      assert.strictEqual(env.dialogCalls[0].defaultId, 0, 'fallback dialog must default to Reject');
      assert.match(env.dialogCalls[0].detail, /Code -8/);
    } finally {
      env.restore();
    }
  });

  await testAsync('2.2 SSH sign approval does NOT fall back to dialog on Code -2 user cancel', async () => {
    const env = makeMockIpcEnv({
      lang: 'tr',
      touchIdError: Object.assign(new Error('Canceled by user'), { code: -2 }),
      dialogResponse: 1,
    });
    try {
      const ok = await env.getSignApproval()({ title: 'Prod Key', fingerprint: 'SHA256:abc' });
      assert.strictEqual(ok, false);
      assert.strictEqual(env.dialogCalls.length, 0);
    } finally {
      env.restore();
    }
  });

  await testAsync('2.3 Passkey approval falls back to dialog with Code -8 note on lockout', async () => {
    const env = makeMockIpcEnv({
      lang: 'tr',
      touchIdError: new Error('Error Domain=com.apple.LocalAuthentication Code=-8 "Biometry is locked out."'),
      dialogResponse: 1,
    });
    try {
      const res = await env.handlers['passkey-approve-get'](null, {
        rpId: 'example.com',
        origin: 'https://example.com',
        candidates: [{ id: 'p1', credentialId: 'cred-1', userName: 'alice@example.com', rpName: 'Example' }],
      });
      assert.strictEqual(res.ok, true);
      assert.strictEqual(env.dialogCalls.length, 1);
      assert.strictEqual(env.dialogCalls[0].defaultId, 0, 'fallback dialog must default to Hand off to Browser');
      assert.match(env.dialogCalls[0].detail, /Code -8/);
    } finally {
      env.restore();
    }
  });

  await testAsync('2.4 Passkey approval does NOT fall back to dialog on Code -2 cancel or Code -1 fail', async () => {
    for (const code of [-2, -1]) {
      const env = makeMockIpcEnv({
        lang: 'en',
        touchIdError: Object.assign(new Error('stopped'), { code }),
        dialogResponse: 1,
      });
      try {
        const res = await env.handlers['passkey-approve-get'](null, {
          rpId: 'example.com',
          origin: 'https://example.com',
          candidates: [{ id: 'p1', credentialId: 'cred-1', userName: 'alice@example.com', rpName: 'Example' }],
        });
        assert.strictEqual(res.ok, false);
        assert.strictEqual(res.error, 'user-declined');
        assert.strictEqual(env.dialogCalls.length, 0, `dialog must not open for code ${code}`);
      } finally {
        env.restore();
      }
    }
  });

  // ── 3. main.js touchid-unlock Contract ─────────────────────────────────
  test('3.1 main.js uses classifyTouchIdError in touchid-unlock', () => {
    const mainSrc = fs.readFileSync(path.join(ROOT, 'main.js'), 'utf8');
    assert.ok(mainSrc.includes("require('./main/touchIdHelper')"));
    assert.ok(mainSrc.includes('lastTouchIdError = classifyTouchIdError(e).code;'));
  });

  // ── 4. Renderer initTouchId Lockout Toast & Focus ──────────────────────
  await testAsync('4.1 renderer/app.js shows toastTouchIdLockoutError and focuses masterInp on Code -8', async () => {
    const appSrc = fs.readFileSync(path.join(ROOT, 'renderer', 'app.js'), 'utf8');
    const start = appSrc.indexOf('function initTouchId()');
    assert.ok(start > -1, 'initTouchId must exist in renderer/app.js');
    const end = appSrc.indexOf('\n// ── FAZ 2', start);
    assert.ok(end > start);
    const fnCode = appSrc.slice(start, end);

    const toasts = [];
    let focused = false;
    let clickHandler = null;
    const tb = {
      style: {},
      onclick: null,
      parentNode: null,
    };
    const masterInp = {
      value: '',
      focus() { focused = true; },
    };
    const setCard = { style: {} };
    const ctx = {
      api: {
        platform: 'darwin',
        checkTouchId: async () => true,
        touchIdUnlock: async () => null,
        getTouchIdStatus: async () => ({ lastError: 'biometry-lockout' }),
      },
      localStorage: { getItem: (k) => (k === 'fuin-touchid-enabled' ? 'true' : null) },
      document: {
        getElementById: (id) => {
          if (id === 'touchIdSettingCard') return setCard;
          if (id === 'touchIdBtn') return tb;
          if (id === 'masterInp') return masterInp;
          return null;
        },
      },
      t: (k) => k,
      toast: (msg) => toasts.push(msg),
      unlock: () => {},
    };
    vm.runInNewContext(`${fnCode}\ninitTouchId();`, ctx);
    await new Promise((r) => setImmediate(r));
    clickHandler = tb.onclick;
    assert.strictEqual(typeof clickHandler, 'function', 'touchIdBtn click handler should be wired');
    await clickHandler();
    assert.deepStrictEqual(toasts, ['toastTouchIdLockoutError']);
    assert.strictEqual(focused, true, 'masterInp should receive focus after Code -8 lockout');
  });

  await testAsync('4.2 renderer/app.js focuses masterInp silently on biometric-canceled (Code -2)', async () => {
    const appSrc = fs.readFileSync(path.join(ROOT, 'renderer', 'app.js'), 'utf8');
    const start = appSrc.indexOf('function initTouchId()');
    assert.ok(start > -1, 'initTouchId must exist in renderer/app.js');
    const end = appSrc.indexOf('\n// ── FAZ 2', start);
    assert.ok(end > start);
    const fnCode = appSrc.slice(start, end);

    const toasts = [];
    let focused = false;
    const tb = { style: {}, onclick: null, parentNode: null };
    const masterInp = { value: '', focus() { focused = true; } };
    const setCard = { style: {} };
    const ctx = {
      api: {
        platform: 'darwin',
        checkTouchId: async () => true,
        touchIdUnlock: async () => null,
        getTouchIdStatus: async () => ({ lastError: 'biometric-canceled' }),
      },
      localStorage: { getItem: (k) => (k === 'fuin-touchid-enabled' ? 'true' : null) },
      document: {
        getElementById: (id) => {
          if (id === 'touchIdSettingCard') return setCard;
          if (id === 'touchIdBtn') return tb;
          if (id === 'masterInp') return masterInp;
          return null;
        },
      },
      t: (k) => k,
      toast: (msg) => toasts.push(msg),
      unlock: () => {},
    };
    vm.runInNewContext(`${fnCode}\ninitTouchId();`, ctx);
    await new Promise((r) => setImmediate(r));
    assert.strictEqual(typeof tb.onclick, 'function', 'touchIdBtn click handler should be wired');
    await tb.onclick();
    assert.deepStrictEqual(toasts, [], 'user cancel must not show an error toast');
    assert.strictEqual(focused, true, 'masterInp should receive focus after Touch ID cancel');
  });

  // ── 5. Static i18n check for new Touch ID keys ─────────────────────────
  test('5.1 renderer/i18n.js defines all Touch ID error keys in both TR and EN', () => {
    const i18nSrc = fs.readFileSync(path.join(ROOT, 'renderer', 'i18n.js'), 'utf8');
    for (const key of ['toastTouchIdLockoutError', 'toastTouchIdUnavailableError', 'toastTouchIdFailedError']) {
      const matches = i18nSrc.match(new RegExp(`\\b${key}\\s*:`, 'g')) || [];
      assert.strictEqual(matches.length, 2, `${key} must exist in both TR and EN`);
    }
  });

  console.log('═'.repeat(70));
  console.log(`SONUÇ: ${passed} BAŞARILI, ${failed} BAŞARISIZ`);
  console.log('═'.repeat(70));
  if (failed > 0) process.exit(1);
})();
