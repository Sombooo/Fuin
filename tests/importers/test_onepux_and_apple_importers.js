'use strict';

/**
 * FUIN TEST SUITE: test_onepux_and_apple_importers.js
 *
 * Verifies:
 *   1. 1Password `.1pux` Central Directory ZIP extraction:
 *      - STORE (method 0), DEFLATE (method 8), and GP flag bit-3 data descriptor archives
 *      - Rejects encrypted ZIPs, path traversal, corrupt CRCs, and oversized export.data bombs
 *   2. 1Password `.1pux` `export.data` parsing:
 *      - Logins (001) & Passwords (005) with verbatim whitespace, TOTP, password history (cap 5),
 *        custom fields (cap 20, concealed->hidden), tags, favorites
 *      - Credit Cards (002) with `monthYear` (202812 -> 12/28) and `mc` -> `Mastercard`
 *      - Secure Notes (003), SSH Keys (110), structured fallback categories (Identity/API)
 *      - Attachments (<= 512 KB attached with SHA-256; > 512 KB gracefully skipped)
 *      - Trashed/deleted items skipped, prototype pollution ignored, deduplication enforced
 *   3. Apple Passwords / Safari / iCloud Keychain CSV:
 *      - English 6-col & 5-col headers, localized Turkish headers
 *      - Label-less `otpauth://totp?secret=...` verified end-to-end with TotpEngine
 *      - Empty-password passkey placeholders skipped, multi-URLs extracted
 */

const assert = require('assert');
const zlib = require('zlib');

const FuinImporters = require('../../services/importers');
const onePux = require('../../services/importers/onePuxImporter');
const TotpEngine = require('../../services/totpEngine');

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

/**
 * Test helper: builds a ZIP buffer supporting STORE (0), DEFLATE (8),
 * optional GP flag bit-3 data descriptor (zeroed LFH sizes/CRC), encryption flag (bit 0),
 * and intentionally corrupted CRC.
 */
function buildTestZip(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, 'utf8');
    const rawBuf = Buffer.isBuffer(e.data) ? e.data : Buffer.from(e.data, 'utf8');
    const method = e.method !== undefined ? e.method : 8;
    const payload = method === 8 ? zlib.deflateRawSync(rawBuf) : rawBuf;
    const realCrc = onePux.crc32(rawBuf);
    const cdCrc = e.corruptCrc ? ((realCrc ^ 0xffffffff) >>> 0) : realCrc;
    let flags = 0x0800; // UTF-8
    if (e.encrypted) flags |= 0x01;
    if (e.dataDescriptor) flags |= 0x08;

    const lfhCrc = e.dataDescriptor ? 0 : cdCrc;
    const lfhCompSize = e.dataDescriptor ? 0 : payload.length;
    const lfhUncompSize = e.dataDescriptor ? 0 : rawBuf.length;

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(flags, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt32LE(lfhCrc, 14);
    lfh.writeUInt32LE(lfhCompSize, 18);
    lfh.writeUInt32LE(lfhUncompSize, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);

    localParts.push(lfh, nameBuf, payload);
    let localLen = lfh.length + nameBuf.length + payload.length;

    if (e.dataDescriptor) {
      const dd = Buffer.alloc(16);
      dd.writeUInt32LE(0x08074b50, 0);
      dd.writeUInt32LE(cdCrc, 4);
      dd.writeUInt32LE(payload.length, 8);
      dd.writeUInt32LE(rawBuf.length, 12);
      localParts.push(dd);
      localLen += dd.length;
    }

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(flags, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt32LE(cdCrc, 16);
    cdh.writeUInt32LE(payload.length, 20);
    cdh.writeUInt32LE(rawBuf.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt32LE(offset, 42);

    centralParts.push(cdh, nameBuf);
    offset += localLen;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localParts, centralDir, eocd]);
}

function sampleExportData() {
  return {
    accounts: [
      {
        attrs: { uuid: 'acc-1', name: 'Personal', email: 'alice@example.com' },
        vaults: [
          {
            attrs: { uuid: 'v-1', name: 'Work' },
            items: [
              {
                uuid: 'i-login',
                categoryUuid: '001',
                state: 'active',
                favIndex: 1,
                createdAt: 1700000000,
                updatedAt: 1700001000,
                overview: {
                  title: 'GitHub',
                  url: 'https://github.com/login',
                  urls: [{ url: 'https://github.com/login' }],
                  tags: ['dev', 'Dev', 'critical'],
                },
                details: {
                  notesPlain: 'Work GitHub account',
                  loginFields: [
                    { designation: 'username', name: 'login', value: 'alice-dev', fieldType: 'T' },
                    { designation: 'password', name: 'password', value: '  Spaced!Pw99  ', fieldType: 'P' },
                  ],
                  passwordHistory: [
                    { value: 'old1', time: 1690000001 },
                    { value: 'old2', time: 1690000002 },
                    { value: 'old3', time: 1690000003 },
                    { value: 'old4', time: 1690000004 },
                    { value: 'old5', time: 1690000005 },
                    { value: 'old6', time: 1690000006 },
                  ],
                  sections: [
                    {
                      title: '2FA & Extra',
                      fields: [
                        { id: 'otp1', title: 'OTP', value: { totp: 'otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP' } },
                        { id: 'pin1', title: 'Support PIN', value: { concealed: '9876' } },
                        { id: 'doc1', title: 'Recovery PDF', value: { file: { documentId: 'docSmall', fileName: 'recovery.txt' } } },
                        { id: 'doc2', title: 'Too Big', value: { file: { documentId: 'docBig', fileName: 'huge.bin' } } },
                      ],
                    },
                    {
                      title: 'Many Custom Fields',
                      fields: Array.from({ length: 25 }, (_, i) => ({
                        id: `cf-${i}`,
                        title: `Field ${i}`,
                        value: { string: `val-${i}` },
                      })),
                    },
                  ],
                },
              },
              {
                uuid: 'i-card',
                categoryUuid: '002',
                state: 'active',
                createdAt: 1700000000,
                updatedAt: 1700000500,
                overview: { title: 'Corporate Card' },
                details: {
                  sections: [
                    {
                      title: 'Card',
                      fields: [
                        { id: 'cardholder', title: 'cardholder name', value: { string: 'Alice Dev' } },
                        { id: 'ccnum', title: 'number', value: { creditCardNumber: '5412 3456 7890 1234' } },
                        { id: 'expiry', title: 'expiry date', value: { monthYear: 202812 } },
                        { id: 'cvv', title: 'verification number', value: { concealed: '456' } },
                        { id: 'type', title: 'type', value: { creditCardType: 'mc' } },
                      ],
                    },
                  ],
                },
              },
              {
                uuid: 'i-note',
                categoryUuid: '003',
                state: 'active',
                overview: { title: 'Wi-Fi Info' },
                details: { notesPlain: 'SSID: FuinOffice\nPass: WarmDark2026' },
              },
              {
                uuid: 'i-ssh',
                categoryUuid: '110',
                state: 'active',
                overview: { title: 'Deploy Key' },
                details: {
                  sections: [
                    {
                      title: 'Key',
                      fields: [
                        {
                          id: 'ssh',
                          title: 'private key',
                          value: {
                            sshKey: {
                              privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----\nTEST\n-----END OPENSSH PRIVATE KEY-----',
                              metadata: {
                                publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice@fuin',
                                fingerprint: 'SHA256:testfp',
                                keyType: 'ssh-ed25519',
                              },
                            },
                          },
                        },
                      ],
                    },
                  ],
                },
              },
              {
                uuid: 'i-api',
                categoryUuid: '112',
                state: 'active',
                overview: { title: 'CI Token' },
                details: {
                  notesPlain: 'Automation token',
                  sections: [
                    {
                      title: 'Credentials',
                      fields: [{ id: 'tok', title: 'credential', value: { concealed: 'tok_live_123' } }],
                    },
                  ],
                },
              },
              {
                uuid: 'i-pw-only',
                categoryUuid: '005',
                state: 'active',
                overview: { title: 'Disk Encryption' },
                details: { password: '  LuksPass!  ' },
              },
              {
                uuid: 'i-trashed',
                categoryUuid: '001',
                state: 'trashed',
                overview: { title: 'Old Deleted' },
                details: { loginFields: [{ designation: 'password', value: 'gone123' }] },
              },
            ],
          },
        ],
      },
    ],
  };
}

console.log('═'.repeat(75));
console.log('FUIN TEST: 1PASSWORD .1PUX & APPLE PASSWORDS CSV IMPORTERS');
console.log('═'.repeat(75));

test('1.1 .1pux STORE + DEFLATE + data-descriptor (bit 3) archive parses all entry types accurately', () => {
  const smallAtt = Buffer.from('recovery-code-12345', 'utf8');
  const hugeAtt = Buffer.alloc(600 * 1024, 0x41); // > 512 KB cap -> must skip gracefully
  const zip = buildTestZip([
    { name: 'export.attributes', data: '{"version":3}', method: 0 },
    { name: 'export.data', data: JSON.stringify(sampleExportData()), method: 8, dataDescriptor: true },
    { name: 'files/docSmall___recovery.txt', data: smallAtt, method: 8, dataDescriptor: true },
    { name: 'files/docBig___huge.bin', data: hugeAtt, method: 0 },
  ]);

  const res = onePux.importOnePuxBuffer(zip);
  assert.strictEqual(res.format, '1password-1pux');
  assert.strictEqual(res.count, 6, 'Should import login, card, note, ssh_key, api->note, password-only (skip trashed)');
  assert.deepStrictEqual(res.categories, ['Work']);

  const login = res.entries.find((e) => e.title === 'GitHub');
  assert.ok(login);
  assert.strictEqual(login.type, 'login');
  assert.strictEqual(login.username, 'alice-dev');
  assert.strictEqual(login.password, '  Spaced!Pw99  ', 'Whitespace must be preserved verbatim');
  assert.strictEqual(login.fav, true);
  assert.strictEqual(login.category, 'Work');
  assert.strictEqual(login.totp, 'otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP');
  assert.deepStrictEqual(login.tags, ['dev', 'critical']);
  assert.strictEqual(login.history.length, 5, 'Password history must be capped at 5');
  assert.strictEqual(login.history[0].password, 'old6', 'Newest history item first');
  assert.strictEqual(login.history[0].date, 1690000006000);
  assert.strictEqual(login.customFields.length, 20, 'Custom fields must be capped at 20');
  assert.strictEqual(login.customFields[0].label, 'Support PIN');
  assert.strictEqual(login.customFields[0].hidden, true);
  assert.strictEqual(login.attachments.length, 1, 'Small attachment included, oversized skipped');
  assert.strictEqual(login.attachments[0].name, 'recovery.txt');
  assert.strictEqual(login.attachments[0].size, smallAtt.length);
  assert.strictEqual(login.attachments[0].sha256.length, 64);

  const card = res.entries.find((e) => e.title === 'Corporate Card');
  assert.ok(card && card.type === 'card');
  assert.strictEqual(card.cardExpiry, '12/28');
  assert.strictEqual(card.cardBrand, 'Mastercard');
  assert.strictEqual(card.cardLastFour, '1234');
  assert.strictEqual(card.cardCvv, '456');

  const note = res.entries.find((e) => e.title === 'Wi-Fi Info');
  assert.ok(note && note.type === 'note' && note.secureNote.includes('WarmDark2026'));

  const ssh = res.entries.find((e) => e.title === 'Deploy Key');
  assert.ok(ssh && ssh.type === 'ssh_key' && ssh.sshFingerprint === 'SHA256:testfp');

  const api = res.entries.find((e) => e.title === 'CI Token');
  assert.ok(api && api.type === 'note' && api.secureNote.includes('tok_live_123'));

  const pwOnly = res.entries.find((e) => e.title === 'Disk Encryption');
  assert.ok(pwOnly && pwOnly.type === 'login' && pwOnly.password === '  LuksPass!  ');
});

test('1.2 .1pux deduplicates against existingEntries', () => {
  const zip = buildTestZip([
    { name: 'export.data', data: JSON.stringify(sampleExportData()), method: 0 },
  ]);
  const first = onePux.importOnePuxBuffer(zip);
  const second = onePux.importOnePuxBuffer(zip, { existingEntries: first.entries });
  assert.strictEqual(second.count, 0);
  assert.ok(second.skippedCount >= first.count);
});

test('1.3 .1pux raw export.data JSON works via detector + importJSON', () => {
  const raw = JSON.stringify(sampleExportData());
  assert.strictEqual(FuinImporters.detectFormat(raw), '1password-1pux');
  const res = FuinImporters.importJSON(raw);
  assert.strictEqual(res.format, '1password-1pux');
  assert.strictEqual(res.count, 6);
});

test('1.4 Adversarial .1pux: rejects encrypted ZIP, path traversal, corrupt CRC, and oversized export.data', () => {
  const encZip = buildTestZip([{ name: 'export.data', data: '{}', encrypted: true }]);
  assert.throws(() => onePux.importOnePuxBuffer(encZip), /Encrypted/i);

  const travZip = buildTestZip([{ name: '../export.data', data: '{}' }]);
  assert.throws(() => onePux.importOnePuxBuffer(travZip), /traversal/i);

  const badCrcZip = buildTestZip([{ name: 'export.data', data: '{"accounts":[]}', corruptCrc: true }]);
  assert.throws(() => onePux.importOnePuxBuffer(badCrcZip), /CRC-32 mismatch/i);

  const bigData = Buffer.alloc(1024, 0x20);
  const bombZip = buildTestZip([{ name: 'export.data', data: bigData, method: 8 }]);
  assert.throws(() => onePux.importOnePuxBuffer(bombZip, { maxExportDataBytes: 128 }), /maximum allowed size/i);

  const dupZip = buildTestZip([
    { name: 'export.data', data: '{"accounts":[]}' },
    { name: 'export.data', data: '{"accounts":[]}' },
  ]);
  assert.throws(() => onePux.importOnePuxBuffer(dupZip), /Duplicate ZIP entry/i);
});

test('1.5 Adversarial .1pux: prototype pollution keys are stripped cleanly', () => {
  const evil = '{"accounts":[{"__proto__":{"polluted":true},"vaults":[{"attrs":{"name":"Safe"},"items":[{"categoryUuid":"001","overview":{"title":"Ok"},"details":{"loginFields":[{"designation":"username","value":"u"},{"designation":"password","value":"p"}]}}]}]}]}';
  const res = onePux.parseOnePuxExportData(evil);
  assert.strictEqual(({}).polluted, undefined);
  assert.strictEqual(res.count, 1);
});

test('2.1 Apple Passwords CSV (EN 6-col): label-less otpauth:// URI verified with TotpEngine', () => {
  const csv = [
    'Title,URL,Username,Password,Notes,OTPAuth',
    'GitHub,https://github.com,alice,  MacPass!99  ,Work account,otpauth://totp?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30',
    'Passkey Only,https://passkey.example,alice,,Stored passkey only,',
    'Multi URL,"https://a.example, https://b.example",bob,BobPw!1,note,',
  ].join('\r\n');

  assert.strictEqual(FuinImporters.detectFormat(csv), 'apple');
  const res = FuinImporters.importFromText(csv);
  assert.strictEqual(res.format, 'apple');
  assert.strictEqual(res.count, 2);
  assert.strictEqual(res.skippedCount, 1, 'Empty-password passkey row must be skipped');

  const gh = res.entries[0];
  assert.strictEqual(gh.title, 'GitHub');
  assert.strictEqual(gh.password, '  MacPass!99  ');
  const parsedOtp = TotpEngine.parseOtpAuthUri(gh.totp);
  assert.strictEqual(parsedOtp.valid, true, 'Apple label-less otpauth:// URI must parse cleanly');
  assert.strictEqual(parsedOtp.secret, 'JBSWY3DPEHPK3PXP');
  assert.strictEqual(parsedOtp.digits, 6);
  assert.strictEqual(parsedOtp.period, 30);

  assert.strictEqual(res.entries[1].url, 'https://a.example');
});

test('2.2 Apple Passwords CSV (EN 5-col without OTPAuth & TR localized headers)', () => {
  const en5 = 'Title,URL,Username,Password,Notes\nExample,https://example.com,u,p1,n1';
  assert.strictEqual(FuinImporters.detectFormat(en5), 'apple');
  const r1 = FuinImporters.importFromText(en5);
  assert.strictEqual(r1.count, 1);
  assert.strictEqual(r1.entries[0].title, 'Example');

  const tr6 = 'Başlık,URL,Kullanıcı Adı,Parola,Notlar,OTPAuth\nBanka,https://bank.example,ali,TrPw!9,Özel not,otpauth://totp?secret=JBSWY3DPEHPK3PXP';
  assert.strictEqual(FuinImporters.detectFormat(tr6), 'apple');
  const r2 = FuinImporters.importFromText(tr6);
  assert.strictEqual(r2.count, 1);
  assert.strictEqual(r2.entries[0].username, 'ali');
  assert.strictEqual(r2.entries[0].password, 'TrPw!9');
  assert.strictEqual(r2.entries[0].notes, 'Özel not');
  assert.strictEqual(TotpEngine.parseOtpAuthUri(r2.entries[0].totp).valid, true);
});

console.log('═'.repeat(75));
console.log(`SONUÇ: ${passed} BAŞARILI, ${failed} BAŞARISIZ`);
console.log('═'.repeat(75));
if (failed > 0) process.exit(1);
