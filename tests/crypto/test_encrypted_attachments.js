'use strict';

/**
 * FUIN TEST SUITE: ENCRYPTED FILE ATTACHMENTS (512 KB / 5 per entry / 8 MB vault)
 *
 * Verifies:
 *   1. attachmentService limits, sanitization (path traversal, control chars, proto pollution), SHA-256
 *   2. sync-lan.js normalizeEntry + areCoreFieldsEqual + mergeVaultEntries with attachments & 18 MB body cap
 *   3. KDBX 4.0 <Binary> bidirectional round-trip (with password + .keyx) & dedupe & cap enforcement
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const attachmentService = require('../../services/attachmentService');
const kdbxService = require('../../services/importers/kdbxService');
const keyfileService = require('../../services/importers/keyfileService');
const { mergeVaultEntries, normalizeEntry } = require('../../sync-lan');

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    console.log(`  ✓ [PASS] ${name}`);
    passed++;
  } catch (err) {
    console.error(`  ✗ [FAIL] ${name}`);
    console.error(`    ${err && err.stack ? err.stack.split('\n')[0] : err}`);
    failed++;
  }
}

async function run() {
  console.log('═══════════════════════════════════════════════════════════════════');
  console.log('FUIN TEST SUITE: ENCRYPTED FILE ATTACHMENTS (512 KB / 5 / 8 MB)');
  console.log('═══════════════════════════════════════════════════════════════════\n');

  await test('1. attachmentService enforces 512 KB / empty / 5-per-entry / 8 MB vault quota', async () => {
    const exact512 = crypto.randomBytes(attachmentService.MAX_ATTACHMENT_BYTES);
    const att = attachmentService.buildAttachmentFromBuffer('backup.bin', exact512);
    assert.strictEqual(att.size, 524288);
    assert.strictEqual(att.name, 'backup.bin');
    assert.strictEqual(att.sha256.length, 64);
    assert.strictEqual(attachmentService.verifySha256Hex(exact512, att.sha256), true);
    assert.strictEqual(attachmentService.verifySha256Hex(Buffer.from('tamper'), att.sha256), false);
    assert.strictEqual(attachmentService.verifySha256Hex(exact512, 'not-a-valid-hex'), false);
    assert.strictEqual(attachmentService.verifySha256Hex(exact512, ''), true);

    // > 512 KB rejected
    const over512 = crypto.randomBytes(attachmentService.MAX_ATTACHMENT_BYTES + 1);
    assert.throws(() => attachmentService.buildAttachmentFromBuffer('big.bin', over512), /too-large/);

    // empty rejected
    assert.throws(() => attachmentService.buildAttachmentFromBuffer('empty.txt', Buffer.alloc(0)), /empty/);

    // 5-per-entry cap
    const seven = [];
    for (let i = 0; i < 7; i++) {
      seven.push(attachmentService.buildAttachmentFromBuffer(`f${i}.txt`, Buffer.from(`data-${i}`)));
    }
    const capped = attachmentService.normalizeAttachments(seven);
    assert.strictEqual(capped.length, 5);

    // 8 MB vault quota calculation
    const entries = [
      { id: 'e1', isDeleted: false, attachments: [{ size: 524288 }, { size: 524288 }] },
      { id: 'e2', isDeleted: true, attachments: [{ size: 524288 }] }, // deleted ignored
      { id: 'e3', isDeleted: false, attachments: [{ size: 1024 }] },
    ];
    assert.strictEqual(attachmentService.computeVaultAttachmentBytes(entries), 1049600);
    assert.strictEqual(attachmentService.computeVaultAttachmentBytes(entries, 'e1'), 1024);
  });

  await test('2. attachmentService sanitizes path traversal, control chars, MIME, and prototype pollution', async () => {
    assert.strictEqual(attachmentService.sanitizeAttachmentName('../../etc/passwd'), 'passwd');
    assert.strictEqual(attachmentService.sanitizeAttachmentName('..\\..\\evil\x00.sh'), 'evil.sh');
    assert.strictEqual(attachmentService.sanitizeAttachmentName('...'), 'attachment.bin');
    assert.strictEqual(attachmentService.sanitizeAttachmentName('ev\u202Etxt.exe'), 'evtxt.exe');
    assert.strictEqual(attachmentService.sanitizeAttachmentName('CON.txt'), '_CON.txt');
    assert.strictEqual(attachmentService.sanitizeAttachmentName('nul'), '_nul');
    assert.strictEqual(attachmentService.guessMimeFromFilename('cert.pem'), 'application/x-pem-file');
    assert.strictEqual(attachmentService.sanitizeAttachmentMime('text/html\r\nEvil: 1', 'x.txt'), 'text/plain');

    const polluted = JSON.parse('{"id":"a1","name":"../../key.pem","size":4,"data":"' + Buffer.from('test').toString('base64') + '","__proto__":{"polluted":true}}');
    const norm = attachmentService.normalizeAttachment(polluted);
    assert.ok(norm);
    assert.strictEqual(norm.name, 'key.pem');
    assert.strictEqual(({}).polluted, undefined);
    // SHA-256 mismatch rejected
    assert.strictEqual(attachmentService.normalizeAttachment({ ...norm, sha256: '0'.repeat(64) }), null);
  });

  await test('3. sync-lan.js normalizes & merges attachments deterministically + 18 MB body guard', async () => {
    const syncSrc = fs.readFileSync(path.resolve(__dirname, '../../sync-lan.js'), 'utf8');
    assert.ok(syncSrc.includes('18 * 1024 * 1024'), 'sync-lan.js must allow 18 MB encrypted body');

    const attA = attachmentService.buildAttachmentFromBuffer('ssh-note.txt', Buffer.from('hello-alpha'));
    const attB = attachmentService.buildAttachmentFromBuffer('recovery.pdf', Buffer.from('%PDF-1.4-beta'));
    const badAtt = { id: 'bad', name: 'bomb.bin', size: 999999, data: Buffer.alloc(attachmentService.MAX_ATTACHMENT_BYTES + 10).toString('base64') };

    const norm = normalizeEntry({ id: 'x1', site: 'S', attachments: [attA, badAtt] });
    assert.strictEqual(norm.attachments.length, 1);
    assert.strictEqual(norm.attachments[0].name, 'ssh-note.txt');

    const local = [{ id: 'e1', type: 'login', site: 'GitHub', username: 'u', password: 'p', updatedAt: 1000, attachments: [attA] }];
    const remoteNewer = [{ id: 'e1', type: 'login', site: 'GitHub', username: 'u', password: 'p', updatedAt: 2000, attachments: [attA, attB] }];
    const merged = mergeVaultEntries(local, remoteNewer);
    assert.strictEqual(merged.stats.conflictsResolved, 1, 'Attachment change must be detected as a diff, not identical');
    const win = merged.mergedEntries.find((e) => e.id === 'e1');
    assert.strictEqual(win.attachments.length, 2);
    // Conflict history snapshot must NOT duplicate attachment blobs
    assert.ok(Array.isArray(win.history) && win.history.length === 1);
    assert.strictEqual(win.history[0].attachments, undefined);

    const same = mergeVaultEntries(remoteNewer, remoteNewer);
    assert.strictEqual(same.stats.identicalMatches, 1);
  });

  await test('4. KDBX 4.0 <Binary> bidirectional round-trip with .keyx & deduplication', async () => {
    const kf = keyfileService.generateKeyxXml();
    const payload1 = crypto.randomBytes(4096);
    const payload2 = Buffer.from('recovery-codes-1234-5678-9012');
    const att1 = attachmentService.buildAttachmentFromBuffer('secret.bin', payload1);
    const att1Dup = attachmentService.buildAttachmentFromBuffer('secret-copy.bin', payload1);
    const att2 = attachmentService.buildAttachmentFromBuffer('codes.txt', payload2);

    const entries = [
      {
        id: 'b1',
        type: 'login',
        site: 'VaultWithFiles',
        username: 'admin',
        password: 'pw!',
        attachments: [att1, att2],
      },
      {
        id: 'b2',
        type: 'note',
        site: 'DuplicateBin',
        secureNote: 'note text',
        attachments: [att1Dup],
      },
    ];

    const kdbxBuf = await kdbxService.exportKdbxBuffer(entries, 'master-pw', {
      keyFileBytes: kf.keyBytes,
      memoryBytes: 1024 * 1024,
      iterations: 2,
    });
    const imported = await kdbxService.importKdbxBuffer(kdbxBuf, 'master-pw', {
      keyFileBytes: kf.keyBytes,
    });
    assert.strictEqual(imported.entries.length, 2);
    const imp1 = imported.entries.find((e) => e.site === 'VaultWithFiles');
    const imp2 = imported.entries.find((e) => e.site === 'DuplicateBin');
    assert.strictEqual(imp1.attachments.length, 2);
    assert.strictEqual(imp1.attachments[0].name, 'secret.bin');
    assert.strictEqual(imp1.attachments[0].sha256, att1.sha256);
    assert.ok(Buffer.from(imp1.attachments[0].data, 'base64').equals(payload1));
    assert.strictEqual(imp1.attachments[1].name, 'codes.txt');
    assert.ok(Buffer.from(imp1.attachments[1].data, 'base64').equals(payload2));
    assert.strictEqual(imp2.attachments.length, 1);
    assert.strictEqual(imp2.attachments[0].sha256, att1.sha256);

    // KDBX Ref amplification defense: 20 entries pointing to one 512 KB binary must stay <= 8 MB
    const shared512 = crypto.randomBytes(attachmentService.MAX_ATTACHMENT_BYTES);
    const att512 = attachmentService.buildAttachmentFromBuffer('big.bin', shared512);
    const ampEntries = [];
    for (let i = 0; i < 20; i++) {
      ampEntries.push({ id: `amp-${i}`, type: 'login', site: `Site${i}`, username: 'u', password: 'p', attachments: [att512] });
    }
    const ampKdbx = await kdbxService.exportKdbxBuffer(ampEntries, 'amp-pw', { memoryBytes: 1024 * 1024, iterations: 2 });
    const ampImp = await kdbxService.importKdbxBuffer(ampKdbx, 'amp-pw');
    const totalAmpBytes = attachmentService.computeVaultAttachmentBytes(ampImp.entries);
    assert.ok(totalAmpBytes <= attachmentService.MAX_VAULT_ATTACHMENT_BYTES, `Expected <= 8 MB, got ${totalAmpBytes}`);
    keyfileService.zeroBuffer(kf.keyBytes);
  });

  console.log(`\nATTACHMENTS SUMMARY: ${passed} PASSED, ${failed} FAILED`);
  if (failed > 0) process.exit(1);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
