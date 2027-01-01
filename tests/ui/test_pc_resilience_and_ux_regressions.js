#!/usr/bin/env node
'use strict';

/**
 * FUIN DESKTOP — PC RESILIENCE & UX SECURITY REGRESSION SUITE
 *
 * Covers:
 * 1. Touch ID Keychain ACL failure diagnostics (`get-touchid-status`, boolean `save-touchid-key`, toggle revert + toast).
 * 2. Managed clipboard lock synchronization (`lock()` clears `clipToastT`, `safeCompare` hash check in `main.js`).
 * 3. Context-menu security policy (password fields never expose Cut/Copy; editable fields allow Paste; selections allow Copy).
 * 4. Master Password Reprompt async action await, empty-field copy guard, and global Escape cancellation.
 * 5. Passkey edit/double-click corruption guard (`openAddModal` refuses `type === 'passkey'`).
 * 6. Forgot-password focus management (`resetForgotModalUI`) & strict TR/EN i18n parity + accurate 256-bit recovery labels.
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const os = require('os');
const vm = require('vm');
const Module = require('module');
const crypto = require('crypto');

const ROOT = path.resolve(__dirname, '..', '..');
const mainSrc = fs.readFileSync(path.join(ROOT, 'main.js'), 'utf8');
const preloadSrc = fs.readFileSync(path.join(ROOT, 'preload.js'), 'utf8');
const appJsSrc = fs.readFileSync(path.join(ROOT, 'renderer', 'app.js'), 'utf8');
const i18nSrc = fs.readFileSync(path.join(ROOT, 'renderer', 'i18n.js'), 'utf8');
const recoveryCtrlSrc = fs.readFileSync(path.join(ROOT, 'renderer', 'modules', 'recoveryController.js'), 'utf8');
const indexHtmlSrc = fs.readFileSync(path.join(ROOT, 'renderer', 'index.html'), 'utf8');

let passes = 0;
let failures = 0;

async function runTest(name, fn) {
  try {
    await fn();
    console.log(`  ✓ ${name}`);
    passes++;
  } catch (err) {
    console.error(`  ✗ ${name}\n    -> ${err.stack || err.message}`);
    failures++;
  }
}

function loadMainWithElectronMock(opts = {}) {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fuin-resilience-'));
  const userDataDir = path.join(tempDir, 'userData');
  fs.mkdirSync(userDataDir, { recursive: true, mode: 0o700 });

  const handlers = {};
  let clipboardContent = '';
  const origReq = Module.prototype.require;

  Module.prototype.require = function (id) {
    if (id === 'electron') {
      return {
        app: {
          getPath: (name) => (name === 'temp' ? tempDir : userDataDir),
          getVersion: () => '1.0.0-test',
          isPackaged: false,
          quit: () => {},
          whenReady: () => new Promise(() => {}),
          on: () => {},
        },
        session: { defaultSession: { webRequest: { onHeadersReceived: () => {} } } },
        BrowserWindow: class {
          constructor() {
            return {
              webContents: { send: () => {}, on: () => {}, setWindowOpenHandler: () => {} },
              on: () => {},
              setContentProtection: () => {},
              loadFile: () => {},
              show: () => {},
              hide: () => {},
              isVisible: () => true,
            };
          }
        },
        ipcMain: {
          handle: (ch, fn) => {
            const trustedEv = { senderFrame: { url: require('url').pathToFileURL(path.join(__dirname, '..', '..', 'renderer', 'index.html')).href } };
            handlers[ch] = (ev, ...args) => fn(ev == null ? trustedEv : ev, ...args);
          },
          on: () => {},
        },
        dialog: {},
        clipboard: {
          writeText: (txt) => { clipboardContent = String(txt ?? ''); },
          readText: () => clipboardContent,
        },
        powerMonitor: { on: () => {}, getSystemIdleTime: () => 0 },
        shell: { openPath: async () => '', openExternal: () => {} },
        Tray: class { setToolTip() {} popUpContextMenu() {} setContextMenu() {} on() {} },
        Menu: { buildFromTemplate: (t) => ({ template: t, popup: () => {} }) },
        nativeImage: { createFromPath: () => ({ resize: () => ({}) }) },
        systemPreferences: {
          canPromptTouchID: () => opts.canPromptTouchID !== undefined ? opts.canPromptTouchID : true,
          promptTouchID: async () => {
            if (opts.promptFails) throw new Error('User canceled');
          },
        },
        safeStorage: {
          isEncryptionAvailable: () => opts.encryptionAvailable !== undefined ? opts.encryptionAvailable : true,
          encryptString: (s) => {
            if (opts.encryptThrows) throw new Error('Keychain ACL denied');
            return Buffer.from(String(s), 'utf8');
          },
          decryptString: (b) => {
            if (opts.decryptThrows) throw new Error('Keychain ACL denied');
            return Buffer.from(b).toString('utf8');
          },
        },
        Notification: class { static isSupported() { return false; } show() {} },
      };
    }
    return origReq.apply(this, arguments);
  };

  try {
    const resolved = require.resolve('../../main.js');
    delete require.cache[resolved];
    const mainMod = require('../../main.js');
    return {
      mainMod,
      handlers,
      userDataDir,
      tempDir,
      getClipboard: () => clipboardContent,
      setClipboard: (v) => { clipboardContent = String(v ?? ''); },
      cleanup: () => { try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch {} },
    };
  } finally {
    Module.prototype.require = origReq;
  }
}

function createRendererSandbox(opts = {}) {
  const storage = new Map();
  const localStorage = {
    getItem: (k) => (storage.has(k) ? storage.get(k) : null),
    setItem: (k, v) => { storage.set(k, String(v)); },
    removeItem: (k) => { storage.delete(k); },
    clear: () => { storage.clear(); },
  };
  if (opts.lang) localStorage.setItem('fuin-lang', opts.lang);
  if (opts.touchIdEnabled !== undefined) localStorage.setItem('fuin-touchid-enabled', String(opts.touchIdEnabled));

  const elements = new Map();
  function makeEl(id, tag = 'div') {
    const classes = new Set();
    const listeners = new Map();
    const attrs = new Map();
    const el = {
      id,
      tagName: tag.toUpperCase(),
      value: '',
      type: tag === 'input' ? 'password' : '',
      textContent: '',
      innerText: '',
      innerHTML: '',
      placeholder: '',
      title: '',
      disabled: false,
      checked: false,
      focused: false,
      style: {},
      dataset: {},
      children: [],
      classList: {
        add: (...c) => c.forEach(x => classes.add(x)),
        remove: (...c) => c.forEach(x => classes.delete(x)),
        contains: (c) => classes.has(c),
        toggle: (c, force) => {
          if (force === undefined) classes.has(c) ? classes.delete(c) : classes.add(c);
          else if (force) classes.add(c);
          else classes.delete(c);
        },
      },
      addEventListener(ev, fn) {
        if (!listeners.has(ev)) listeners.set(ev, []);
        listeners.get(ev).push(fn);
      },
      async dispatchEventAsync(ev, payload = {}) {
        const list = listeners.get(ev) || [];
        for (const fn of list) {
          await fn({ target: el, currentTarget: el, preventDefault: () => {}, ...payload });
        }
      },
      focus() { el.focused = true; },
      select() {},
      setAttribute(k, v) { attrs.set(k, String(v)); },
      getAttribute(k) { return attrs.get(k) || null; },
      removeAttribute(k) { attrs.delete(k); },
      appendChild() {},
      replaceChildren() {},
      querySelector: () => null,
      querySelectorAll: () => [],
      closest: () => null,
    };
    return el;
  }

  for (const m of indexHtmlSrc.matchAll(/<([a-zA-Z0-9-]+)[^>]*\bid=["']([^"']+)["']/g)) {
    const [, tag, id] = m;
    if (!elements.has(id)) elements.set(id, makeEl(id, tag.toLowerCase()));
  }

  const docListeners = new Map();
  const state = {
    toasts: [],
    copySecureCalls: [],
    cancelClipboardCalls: 0,
    clearedTimers: [],
    timerSeq: 10,
  };

  const apiMock = {
    platform: 'darwin',
    onClipboardCleared: () => {},
    onAutoLockWarning: () => {},
    onAutoLockWarningCancel: () => {},
    onForceLock: () => {},
    onExtLookupRequest: () => {},
    onExtListVaultItemsRequest: () => {},
    onExtRevealRequest: () => {},
    onExtCopySecureRequest: () => {},
    onExtExcludeDomainRequest: () => {},
    onExtCheckSaveCandidateRequest: () => {},
    onExtSaveCredentialRequest: () => {},
    onExtPasskeyCreateRequest: () => {},
    onExtPasskeyGetRequest: () => {},
    extRespond: () => {},
    onSyncChunksReady: () => {},
    onSyncError: () => {},
    onSyncKeyExpired: () => {},
    onLanSyncApplied: () => {},
    onLanSyncClosed: () => {},
    onLanDevicePaired: () => {},
    cryptoInfo: async () => ({ argon2: true }),
    dataExists: async () => true,
    loadData: async () => null,
    saveData: async () => true,
    loadRecovery: async () => null,
    loadMasterEnc: async () => null,
    saveTouchIdKey: async () => (opts.saveTouchIdResult !== undefined ? opts.saveTouchIdResult : true),
    clearTouchIdKey: async () => true,
    checkTouchId: async () => Boolean(opts.checkTouchIdResult),
    getTouchIdStatus: async () => (opts.touchIdStatus || { supported: true, canPrompt: true, encryptionAvailable: true, keySaved: false, lastError: null }),
    setUnlockState: () => {},
    cancelClipboardClear: () => { state.cancelClipboardCalls++; },
    setIdleLock: () => {},
    setLanguage: () => {},
    copySecure: async (text, durationMs) => {
      state.copySecureCalls.push({ text, durationMs });
      return true;
    },
    zxcvbn: () => ({ score: 3 }),
  };

  const document = {
    readyState: 'complete',
    documentElement: { lang: opts.lang || 'tr', dataset: {} },
    body: makeEl('body', 'body'),
    getElementById: (id) => elements.get(id) || null,
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener: (ev, fn) => {
      if (!docListeners.has(ev)) docListeners.set(ev, []);
      docListeners.get(ev).push(fn);
    },
    dispatchDocEvent: (ev, payload = {}) => {
      for (const fn of (docListeners.get(ev) || [])) {
        fn({ preventDefault: () => {}, target: { closest: () => null }, ...payload });
      }
    },
    createElement: (tag) => makeEl(`dyn-${Math.random()}`, tag),
    createElementNS: (_ns, tag) => makeEl(`svg-${Math.random()}`, tag),
  };

  const windowObj = {
    kekkai: apiMock,
    matchMedia: () => ({ matches: true }),
    addEventListener: () => {},
  };

  const context = {
    window: windowObj,
    globalThis: windowObj,
    document,
    localStorage,
    crypto: crypto.webcrypto,
    TextEncoder,
    TextDecoder,
    console: { log: () => {}, warn: () => {}, error: () => {} },
    setTimeout: (fn, delay) => {
      if (opts.runTimeoutsImmediately && typeof fn === 'function' && Number(delay || 0) <= 100) {
        fn();
      }
      state.timerSeq += 1;
      return state.timerSeq;
    },
    clearTimeout: (id) => {
      if (id) state.clearedTimers.push(id);
    },
    setInterval: () => 1,
    clearInterval: () => {},
    confirm: () => true,
    alert: () => {},
    URL,
    Blob,
  };
  windowObj.document = document;
  windowObj.localStorage = localStorage;
  windowObj.crypto = crypto.webcrypto;

  vm.createContext(context);
  vm.runInContext(i18nSrc, context, { filename: 'renderer/i18n.js' });
  vm.runInContext(recoveryCtrlSrc, context, { filename: 'renderer/modules/recoveryController.js' });
  vm.runInContext(appJsSrc, context, { filename: 'renderer/app.js' });

  const origToast = context.toast;
  context.toast = (msg) => {
    state.toasts.push(msg);
    if (typeof origToast === 'function') origToast(msg);
  };

  return { context, document, elements, localStorage, state };
}

(async () => {
  console.log('═══════════════════════════════════════════════════════════════════');
  console.log('PC RESILIENCE & UX SECURITY REGRESSION TESTS');
  console.log('═══════════════════════════════════════════════════════════════════\n');

  await runTest('1. Touch ID Keychain ACL failure sets get-touchid-status lastError & toggle rolls back cleanly', async () => {
    if (process.platform !== 'darwin') {
      // On non-macOS CI, still verify handler registration & unsupported-platform reason
      const env = loadMainWithElectronMock();
      try {
        assert.strictEqual(typeof env.handlers['get-touchid-status'], 'function');
        const st = await env.handlers['get-touchid-status'](null);
        assert.strictEqual(st.supported, false);
      } finally {
        env.cleanup();
      }
    } else {
      const env = loadMainWithElectronMock({ encryptThrows: true });
      try {
        await env.handlers['save-data'](null, 'encrypted-vault-blob');
        const saved = await env.handlers['save-touchid-key'](null, 'SuperSecretMaster123!');
        assert.strictEqual(saved, false, 'save-touchid-key must still return boolean false on Keychain denial');
        const status = await env.handlers['get-touchid-status'](null);
        assert.strictEqual(status.lastError, 'keychain-denied');
        assert.strictEqual(status.keySaved, false);
      } finally {
        env.cleanup();
      }
    }

    assert.ok(preloadSrc.includes("getTouchIdStatus"), 'preload.js must expose getTouchIdStatus');

    const sb = createRendererSandbox({ lang: 'tr', saveTouchIdResult: false, touchIdEnabled: false });
    await sb.context.initAppListeners();
    vm.runInContext(`master = 'MyMasterPassword123!';`, sb.context);

    const toggle = sb.elements.get('touchIdSettingToggle');
    toggle.checked = true;
    await toggle.dispatchEventAsync('change');

    assert.strictEqual(toggle.checked, false, 'Toggle must revert to false when saveTouchIdKey fails');
    assert.strictEqual(sb.localStorage.getItem('fuin-touchid-enabled'), 'false');
    assert.ok(sb.state.toasts.some(msg => msg.includes('Anahtar Zinciri')), 'User must receive Keychain permission toast');
  });

  await runTest('2. Lock clears copy countdown timer & main.js uses safeCompare on managed clipboard', async () => {
    const env = loadMainWithElectronMock();
    try {
      await env.handlers['copy-secure'](null, 'RECOVERY-KEY-1234', 30000);
      assert.strictEqual(env.getClipboard(), 'RECOVERY-KEY-1234');
      await env.handlers['cancel-clipboard-clear'](null);
      assert.strictEqual(env.getClipboard(), '', 'cancel-clipboard-clear must wipe matching managed secret');

      await env.handlers['copy-secure'](null, 'RECOVERY-KEY-1234', 30000);
      env.setClipboard('USER-COPIED-EXTERNAL-TEXT');
      await env.handlers['cancel-clipboard-clear'](null);
      assert.strictEqual(env.getClipboard(), 'USER-COPIED-EXTERNAL-TEXT', 'Must never wipe user-owned external clipboard');
    } finally {
      env.cleanup();
    }

    assert.ok(
      mainSrc.includes('safeCompare(currentHash, lastCopiedHash)'),
      'main.js must use safeCompare for managed clipboard hash checks'
    );

    const sb = createRendererSandbox({ lang: 'tr' });
    vm.runInContext(`
      master = 'MyMasterPassword123!';
      sessionKey = {};
    `, sb.context);
    await sb.context.copySecure('ABCD-1234', 'test', 30000);
    const timerBeforeLock = vm.runInContext(`clipToastT`, sb.context);
    assert.ok(timerBeforeLock !== null, 'clipToastT should be active after copySecure');

    sb.context.lock();
    const timerAfterLock = vm.runInContext(`clipToastT`, sb.context);
    assert.strictEqual(timerAfterLock, null, 'lock() must clear clipToastT so countdown toast never lingers');
    assert.ok(sb.state.clearedTimers.includes(timerBeforeLock));
    assert.ok(sb.state.cancelClipboardCalls >= 1);
  });

  await runTest('3. Context-menu policy blocks Cut/Copy on password fields and allows Paste on editable inputs', async () => {
    const env = loadMainWithElectronMock();
    try {
      const { buildContextMenuTemplate } = env.mainMod;
      assert.strictEqual(typeof buildContextMenuTemplate, 'function');

      const pwMenu = buildContextMenuTemplate({
        isEditable: true,
        inputFieldType: 'password',
        editFlags: { canCut: true, canCopy: true, canPaste: true, canSelectAll: true },
      }, 'tr');
      const pwRoles = pwMenu.map(item => item.role).filter(Boolean);
      assert.ok(!pwRoles.includes('cut') && !pwRoles.includes('copy'), 'Password fields must never expose Cut/Copy');
      assert.ok(pwRoles.includes('paste') && pwRoles.includes('selectAll'), 'Password fields must allow Paste & Select All');

      const textMenu = buildContextMenuTemplate({
        isEditable: true,
        inputFieldType: 'none',
        selectionText: 'ABCD',
        editFlags: { canCut: true, canCopy: true, canPaste: true, canSelectAll: true },
      }, 'en');
      assert.deepStrictEqual(textMenu.map(i => i.role).filter(Boolean), ['cut', 'copy', 'paste', 'selectAll']);

      const readonlySelMenu = buildContextMenuTemplate({
        isEditable: false,
        selectionText: 'Selectable text',
      }, 'tr');
      assert.deepStrictEqual(readonlySelMenu.map(i => i.role), ['copy']);
    } finally {
      env.cleanup();
    }
  });

  await runTest('4. Reprompt awaits async copy, skips empty secrets, and resolves false on global Escape', async () => {
    const sb = createRendererSandbox({ lang: 'tr' });
    vm.runInContext(`
      master = 'MasterPw#999';
      sessionKey = { mock: true };
      entries = [
        { id: 'e-empty', type: 'login', site: 'Empty', username: 'u', password: '', reprompt: false },
        { id: 'e-secret', type: 'login', site: 'Bank', username: 'u', password: 'SecretPassword!', reprompt: true }
      ];
    `, sb.context);

    await sb.context.copyPw('e-empty');
    assert.strictEqual(sb.state.copySecureCalls.length, 0, 'Empty password must not call copySecure');

    const repromptPromise = sb.context.requireReprompt('e-secret');
    assert.ok(sb.elements.get('repromptOverlay').classList.contains('open'));
    sb.document.dispatchDocEvent('keydown', { key: 'Escape' });
    const resolved = await repromptPromise;
    assert.strictEqual(resolved, false, 'Escape must cancel reprompt and resolve Promise to false');
    assert.strictEqual(sb.elements.get('repromptOverlay').classList.contains('open'), false);

    // Now test verified reprompt awaiting async copySecure
    sb.context.copyPw('e-secret');
    sb.elements.get('repromptPwInp').value = 'MasterPw#999';
    await sb.context.verifyReprompt();
    assert.strictEqual(sb.state.copySecureCalls.length, 1);
    assert.strictEqual(sb.state.copySecureCalls[0].text, 'SecretPassword!');
  });

  await runTest('5. Passkey edit / double-click guard prevents overwriting Passkey entries as Login', async () => {
    const sb = createRendererSandbox({ lang: 'en' });
    vm.runInContext(`
      master = 'MasterPw#999';
      entries = [
        {
          id: 'pk-1',
          type: 'passkey',
          site: 'github.com',
          passkeyRpId: 'github.com',
          passkeyCredentialId: 'cred-123',
          passkeyUserName: 'sombo',
          passkeyAlg: -7,
        }
      ];
    `, sb.context);

    await sb.context.openAddModal('pk-1');
    assert.strictEqual(
      sb.elements.get('addOverlay').classList.contains('open'),
      false,
      'openAddModal must refuse Passkey entries to prevent data corruption'
    );
  });

  await runTest('6. Forgot modal focuses recoveryInp, placeholder matches 64-char key, and TR/EN i18n parity is 100%', () => {
    const sb = createRendererSandbox({ lang: 'tr', runTimeoutsImmediately: true });
    sb.context.openForgot();
    assert.ok(sb.elements.get('forgotOverlay').classList.contains('open'));
    assert.strictEqual(sb.elements.get('recoveryInp').focused, true, 'Opening Forgot modal must focus recoveryInp');

    assert.ok(
      indexHtmlSrc.includes('placeholder="XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX"'),
      'recoveryInp placeholder must show all 8 groups (64 hex chars)'
    );

    const tr = vm.runInContext(`TRANSLATIONS.tr`, sb.context);
    const en = vm.runInContext(`TRANSLATIONS.en`, sb.context);
    const trKeys = Object.keys(tr);
    const enKeys = Object.keys(en);
    const missingInEn = trKeys.filter(k => !(k in en));
    const missingInTr = enKeys.filter(k => !(k in tr));
    assert.deepStrictEqual(missingInEn, [], `Missing EN keys: ${missingInEn.join(', ')}`);
    assert.deepStrictEqual(missingInTr, [], `Missing TR keys: ${missingInTr.join(', ')}`);

    assert.ok(!tr.recoveryStatusPortable.includes('Tüm Cihazlarla'), 'Portable label must not imply cross-OS mobile recovery key');
    assert.ok(!en.recoveryStatusPortable.includes('Any Device'), 'Portable label must not imply cross-OS mobile recovery key');
    assert.ok(tr.verifyRecoveryModalDesc.includes('64 karakterlik') && en.verifyRecoveryModalDesc.includes('64-character'));
    assert.ok(tr.kitStep3.includes('64 karakterlik') && en.kitStep3.includes('64-character'));
  });

  await runTest('7. Desktop UI uses Turkish locale-aware uppercase for İ/I instead of ASCII .toUpperCase()', () => {
    const sbTr = createRendererSandbox({ lang: 'tr' });
    assert.strictEqual(sbTr.context.toLocaleUpper('Geliştirici / Araçlar'), 'GELİŞTİRİCİ / ARAÇLAR');
    assert.strictEqual(sbTr.context.toLocaleUpper('instagram.com'), 'İNSTAGRAM.COM');

    const sbEn = createRendererSandbox({ lang: 'en' });
    assert.strictEqual(sbEn.context.toLocaleUpper('instagram.com'), 'INSTAGRAM.COM');

    const inspectorSrc = fs.readFileSync(path.join(ROOT, 'renderer', 'modules', 'atelierInspector.js'), 'utf8');
    assert.ok(inspectorSrc.includes('toLocaleUpperCase('), 'atelierInspector.js must use toLocaleUpperCase for initials');
  });

  await runTest('8. FuinHealthScanner.calculateVaultHealthScore matches Mobile proportional formula', () => {
    const scanner = require('../../renderer/modules/healthScanner.js');
    assert.strictEqual(scanner.calculateVaultHealthScore({ totalLogins: 0, weakCount: 0, reusedCount: 0, httpCount: 0 }), 100);
    // 117 logins with 6 weak (150) + 6 reused (90) = 240 / 4680 = 5.13% -> 95%
    assert.strictEqual(scanner.calculateVaultHealthScore({ totalLogins: 117, weakCount: 6, reusedCount: 6, httpCount: 0 }), 95);
    assert.strictEqual(scanner.calculateVaultHealthScore({ totalLogins: 10, weakCount: 10, reusedCount: 10, httpCount: 0 }), 0);
    // HTTP penalty: 10 logins, 1 http:// (10 / 400 = 2.5% -> 98%)
    assert.strictEqual(scanner.calculateVaultHealthScore({ totalLogins: 10, weakCount: 0, reusedCount: 0, httpCount: 1 }), 98);
  });

  console.log('\n═══════════════════════════════════════════════════════════════════');
  console.log(`TOTAL PASSES: ${passes} | TOTAL FAILURES: ${failures}`);
  console.log('═══════════════════════════════════════════════════════════════════');
  process.exit(failures > 0 ? 1 : 0);
})();
