#!/usr/bin/env node
'use strict';

/**
 * FUIN - Native Guarded Memory, DOM Scrubbing, Custom Fields & Tags Test Suite
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');

const secureMemory = require('../../services/secureMemory');
const syncLan = require('../../sync-lan');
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

async function run() {
  console.log('═══════════════════════════════════════════════════════════════════');
  console.log('FUIN TEST SUITE: GUARDED MEMORY, TAGS & CUSTOM FIELDS');
  console.log('═══════════════════════════════════════════════════════════════════\n');

  await test('1. GuardedSecret (sodium_malloc + mprotect + zeroSource + destroy)', async () => {
    const src = Buffer.from('super-secret-key-material-32bytes', 'utf8');
    const sec = new secureMemory.GuardedSecret(src, { zeroSource: true });
    assert.ok(src.every((b) => b === 0), 'Source buffer must be zeroized when zeroSource=true');
    assert.strictEqual(sec.isDestroyed, false);
    assert.strictEqual(sec.byteLength, 33);

    const syncVal = sec.withReadOnly((buf) => buf.toString('utf8'));
    assert.strictEqual(syncVal, 'super-secret-key-material-32bytes');

    const asyncVal = await sec.withReadOnly(async (buf) => {
      await new Promise((r) => setTimeout(r, 10));
      return buf.subarray(0, 5).toString('utf8');
    });
    assert.strictEqual(asyncVal, 'super');

    sec.destroy();
    sec.destroy(); // idempotent
    assert.strictEqual(sec.isDestroyed, true);
    assert.throws(() => sec.withReadOnly(() => {}), /destroyed/);
  });

  await test('2. GuardedKeyStore (set, withSecret, delete, wipeAll)', async () => {
    const store = new secureMemory.GuardedKeyStore();
    store.set('k1', 'alpha-secret');
    store.set('k2', Buffer.from('beta-secret', 'utf8'), { zeroSource: true });
    assert.strictEqual(store.size(), 2);
    assert.strictEqual(store.has('k1'), true);

    const res = store.withSecret('k1', (b) => b.toString('utf8'));
    assert.strictEqual(res, 'alpha-secret');

    // Overwrite destroys old secret
    store.set('k1', 'gamma-secret');
    assert.strictEqual(store.withSecret('k1', (b) => b.toString('utf8')), 'gamma-secret');

    assert.strictEqual(store.delete('k2'), true);
    assert.strictEqual(store.has('k2'), false);
    assert.throws(() => store.withSecret('k2', () => {}), /not found/i);

    store.wipeAll();
    assert.strictEqual(store.size(), 0);
    assert.strictEqual(store.has('k1'), false);
  });

  await test('3. sync-lan.js preserves and merges tags & customFields accurately', async () => {
    const now = Date.now();
    const localEntries = [
      {
        id: 'entry-1',
        type: 'login',
        site: 'GitHub',
        username: 'sombo',
        password: 'pw1',
        tags: ['dev', '2fa', 'dev'],
        customFields: [
          { label: 'Recovery Pin', value: '1234', hidden: true },
          { label: 'Region', value: 'eu-central', hidden: false },
          { label: '__proto__', value: 'bad', hidden: false },
        ],
        updatedAt: now - 5000,
      },
    ];
    const remoteEntries = [
      {
        id: 'entry-1',
        type: 'login',
        site: 'GitHub',
        username: 'sombo',
        password: 'pw1',
        tags: ['dev', '2fa', 'prod'],
        customFields: [
          { label: 'Recovery Pin', value: '9999', hidden: true },
          { label: 'Region', value: 'eu-central', hidden: false },
        ],
        updatedAt: now - 1000,
      },
    ];

    const merged = syncLan.mergeVaultEntries(localEntries, remoteEntries);
    assert.strictEqual(merged.mergedEntries.length, 1);
    const winner = merged.mergedEntries[0];
    assert.deepStrictEqual(winner.tags, ['dev', '2fa', 'prod']);
    assert.strictEqual(winner.customFields.length, 2);
    assert.strictEqual(winner.customFields[0].value, '9999');
    assert.strictEqual(winner.customFields[0].hidden, true);
    assert.strictEqual(winner.history.length, 1, 'Custom field/tag change must archive older revision in history');
    assert.strictEqual(winner.history[0].customFields.some((f) => f.label === '__proto__'), false);
  });

  await test('4. KDBX 4.0 round-trip preserves tags and plain/protected customFields', async () => {
    const input = [
      {
        id: '55555555-5555-4555-8555-555555555555',
        type: 'login',
        title: 'Cloud Server',
        username: 'root',
        password: 'main-password',
        tags: ['prod', 'ssh', 'kritik'],
        customFields: [
          { label: 'API Secret', value: 'sk_live_abc123', hidden: true },
          { label: 'Datacenter', value: 'Frankfurt', hidden: false },
        ],
      },
    ];

    const buf = await kdbxService.exportKdbxBuffer(input, 'KdbxCustom!2026', {
      memoryBytes: 1024 * 1024,
      iterations: 2,
    });
    const imported = await kdbxService.importKdbxBuffer(buf, 'KdbxCustom!2026');
    assert.strictEqual(imported.count, 1);
    const e = imported.entries[0];
    assert.deepStrictEqual(e.tags, ['prod', 'ssh', 'kritik']);
    assert.strictEqual(e.customFields.length, 2);
    const apiSecret = e.customFields.find((f) => f.label === 'API Secret');
    const dc = e.customFields.find((f) => f.label === 'Datacenter');
    assert.ok(apiSecret && apiSecret.value === 'sk_live_abc123' && apiSecret.hidden === true);
    assert.ok(dc && dc.value === 'Frankfurt' && dc.hidden === false);
  });

  await test('5. Renderer customFields RAM encryption & modal DOM cleanup checks', async () => {
    const appSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'renderer', 'app.js'), 'utf8');
    assert.ok(appSrc.includes('function transformCustomFieldsSecrets('), 'Missing transformCustomFieldsSecrets');
    assert.ok(appSrc.includes('transformCustomFieldsSecrets(e.customFields, memDecrypt)'), 'serializeEntryPlain must decrypt hidden customFields');
    assert.ok(appSrc.includes('transformCustomFieldsSecrets(e.customFields, memEncrypt)'), 'hydrateEntryMemory must encrypt hidden customFields');
    assert.ok(appSrc.includes("if (id === 'addOverlay')"), 'closeModal must scrub addOverlay DOM inputs');
    assert.ok(appSrc.includes("cfList.querySelectorAll('input').forEach"), 'closeModal must clear customFieldsList inputs');
  });

  console.log(`\nSUMMARY: ${passed} PASSED, ${failed} FAILED`);
  if (failed > 0) process.exit(1);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
