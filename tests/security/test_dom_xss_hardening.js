'use strict';

/**
 * FUIN Security Test: sessionMemory.js Extraction & Renderer DOM XSS Hardening
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const sessionMemory = require('../../renderer/modules/sessionMemory');

const ROOT = path.resolve(__dirname, '..', '..');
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

function makeFakeElement(tag) {
  const attrs = new Map();
  const el = {
    tagName: String(tag || 'div').toUpperCase(),
    className: '',
    textContent: '',
    style: { cssText: '' },
    children: [],
    dataset: {},
    setAttribute(k, v) {
      attrs.set(String(k).toLowerCase(), String(v));
      if (String(k).startsWith('data-')) {
        el.dataset[String(k).slice(5)] = String(v);
      }
    },
    getAttribute(k) { return attrs.get(String(k).toLowerCase()) || null; },
    appendChild(child) { el.children.push(child); return child; },
    removeChild(child) {
      const i = el.children.indexOf(child);
      if (i >= 0) el.children.splice(i, 1);
      return child;
    },
    replaceChildren(...nodes) {
      el.children = nodes.filter(Boolean);
    },
    get firstChild() { return el.children[0] || null; },
    get allAttrs() { return Array.from(attrs.entries()); },
    set innerHTML(val) {
      throw new Error(`Unexpected innerHTML write on <${el.tagName}>: ${val}`);
    },
    get innerHTML() { return ''; },
  };
  return el;
}

function collectNodes(root, acc = []) {
  if (!root || typeof root !== 'object') return acc;
  acc.push(root);
  if (Array.isArray(root.children)) {
    for (const c of root.children) collectNodes(c, acc);
  }
  return acc;
}

async function run() {
  console.log('═══════════════════════════════════════════════════════════════════');
  console.log('SESSION MEMORY & RENDERER DOM XSS HARDENING TESTS');
  console.log('═══════════════════════════════════════════════════════════════════\n');

  await test('sessionMemory.js encrypt/decrypt/scrub/tags/customFields/attachments roundtrip', async () => {
    const webCrypto = crypto.webcrypto;
    const key = await webCrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);

    const enc = await sessionMemory.memEncrypt('s3cr3t-value', key);
    assert.ok(enc && Array.isArray(enc.iv) && Array.isArray(enc.data));
    const dec = await sessionMemory.memDecrypt(enc, key);
    assert.strictEqual(dec, 's3cr3t-value');

    // Recover already-encrypted object rather than returning [object Object]
    const reEnc = await sessionMemory.memEncrypt(enc, key);
    assert.strictEqual(await sessionMemory.memDecrypt(reEnc, key), 's3cr3t-value');
    assert.strictEqual(sessionMemory.scrubLegacySecret('totp', '[object Object]'), '');
    assert.strictEqual(sessionMemory.scrubLegacySecret('password', '[object Object]'), '[object Object]');

    // Tags dedupe + strip leading # + control chars
    const tags = sessionMemory.normalizeTags(['#Dev', 'dev', '2FA\x00', 'prod']);
    assert.deepStrictEqual(tags, ['Dev', '2FA', 'prod']);

    // Custom fields prototype pollution rejection + hidden secret transform
    const cfIn = [
      { label: '__proto__', value: 'polluted', hidden: false },
      { label: 'API Key', value: 'sk-1234', hidden: true },
      { label: 'Region', value: 'eu-central-1', hidden: false },
    ];
    const cfEnc = await sessionMemory.transformCustomFieldsSecrets(cfIn, (v) => sessionMemory.memEncrypt(v, key), key);
    assert.strictEqual(cfEnc.length, 2);
    assert.strictEqual(typeof cfEnc[0].value, 'object');
    assert.strictEqual(cfEnc[1].value, 'eu-central-1');
    const cfDec = await sessionMemory.transformCustomFieldsSecrets(cfEnc, (v) => sessionMemory.memDecrypt(v, key), key);
    assert.strictEqual(cfDec[0].value, 'sk-1234');
    assert.strictEqual(cfDec[1].value, 'eu-central-1');

    // Attachments secret transform
    const attEnc = await sessionMemory.transformAttachmentsSecrets(
      [{ id: 'a1', name: 'k.pem', mime: 'text/plain', size: 10, data: 'hello-pem' }],
      (v) => sessionMemory.memEncrypt(v, key)
    );
    assert.strictEqual(attEnc.length, 1);
    assert.strictEqual(await sessionMemory.memDecrypt(attEnc[0].data, key), 'hello-pem');
  });

  await test('renderer/app.js has ZERO non-empty innerHTML or insertAdjacentHTML calls', () => {
    const appSrc = fs.readFileSync(path.join(ROOT, 'renderer', 'app.js'), 'utf8');
    const lines = appSrc.split('\n');
    const bad = [];
    lines.forEach((line, i) => {
      const trimmed = line.trim();
      if (trimmed.startsWith('//') || trimmed.startsWith('*')) return;
      if (/\.innerHTML\s*=/.test(line) && !/\.innerHTML\s*=\s*['"]['"]\s*;?/.test(line)) {
        bad.push(`L${i + 1}: ${trimmed}`);
      }
      if (/insertAdjacentHTML\s*\(/.test(line)) {
        bad.push(`L${i + 1}: ${trimmed}`);
      }
    });
    assert.strictEqual(bad.length, 0, `Found unsafe DOM writes:\n${bad.join('\n')}`);
  });

  await test('renderer/index.html loads modules/sessionMemory.js before app.js', () => {
    const html = fs.readFileSync(path.join(ROOT, 'renderer', 'index.html'), 'utf8');
    const smIdx = html.indexOf('src="modules/sessionMemory.js"');
    const appIdx = html.indexOf('src="./app.js"');
    assert.ok(smIdx !== -1, 'index.html must load modules/sessionMemory.js');
    assert.ok(appIdx !== -1 && smIdx < appIdx, 'sessionMemory.js must load before app.js');
  });

  await test('Hostile XSS payloads stay strictly inside textContent (no script/onerror nodes created)', () => {
    const appSrc = fs.readFileSync(path.join(ROOT, 'renderer', 'app.js'), 'utf8');
    const sandbox = {
      document: {
        createElement: makeFakeElement,
        createElementNS: (_ns, tag) => makeFakeElement(tag),
        createTextNode: (text) => ({ nodeType: 3, textContent: String(text) }),
      },
      window: {},
    };
    const helperStart = appSrc.indexOf('function _domEl(');
    const helperEnd = appSrc.indexOf('const ATT_MAX_PER_ENTRY');
    assert.ok(helperStart !== -1 && helperEnd > helperStart, 'Missing _domEl helper in app.js');
    vm.runInNewContext(appSrc.slice(helperStart, helperEnd), sandbox);

    const payloads = [
      '<img src=x onerror=alert(1)>',
      '"><script>evil()</script>',
      'javascript:alert(1)',
    ];
    for (const payload of payloads) {
      const card = sandbox._domEl('div', { className: 'pw-card', dataset: { id: payload } }, [
        sandbox._domEl('span', { className: 'pw-site-name', textContent: payload }),
        sandbox._domEl('span', { className: 'pw-user', textContent: payload }),
      ]);
      const all = collectNodes(card);
      for (const n of all) {
        if (n.tagName) {
          assert.notStrictEqual(n.tagName, 'SCRIPT');
          assert.notStrictEqual(n.tagName, 'IMG');
          for (const [ak] of n.allAttrs || []) {
            assert.ok(!ak.startsWith('on'), `Unexpected inline event handler attr: ${ak}`);
          }
        }
      }
      assert.strictEqual(card.children[0].textContent, payload);
      assert.strictEqual(card.children[1].textContent, payload);
    }
  });

  console.log(`\nSUMMARY: ${passed} PASSED, ${failed} FAILED`);
  if (failed > 0) process.exit(1);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
