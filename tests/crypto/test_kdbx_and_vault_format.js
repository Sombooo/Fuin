#!/usr/bin/env node
'use strict';

/**
 * FUIN - Open Vault Format, Standalone Decryptor & Bidirectional KDBX 4.0 Test Suite
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const { spawnSync } = require('child_process');
const argon2 = require('argon2');
const sodium = require('sodium-native');

const kdbxService = require('../../services/importers/kdbxService');
const fuinDecrypt = require('../../scripts/fuin-decrypt');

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

async function encryptFuinPacket(obj, password, profile) {
  const isMobile = profile === 'argon2id-64m-3t-1p';
  const salt = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const key = await argon2.hash(Buffer.from(password, 'utf8'), {
    type: argon2.argon2id,
    salt,
    memoryCost: isMobile ? 65536 : 131072,
    timeCost: isMobile ? 3 : 4,
    parallelism: 1,
    hashLength: 32,
    raw: true,
  });
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc1 = cipher.update(Buffer.from(JSON.stringify(obj), 'utf8'));
  const enc2 = cipher.final();
  const tag = cipher.getAuthTag();
  key.fill(0);
  return Buffer.concat([salt, iv, tag, enc1, enc2]).toString('base64');
}

function writeVarDict(entries) {
  const parts = [Buffer.from([0x00, 0x01])];
  for (const [name, type, val] of entries) {
    const nb = Buffer.from(name, 'utf8');
    let vb;
    if (type === 0x04) {
      vb = Buffer.allocUnsafe(4);
      vb.writeUInt32LE(val, 0);
    } else if (type === 0x05) {
      vb = Buffer.allocUnsafe(8);
      vb.writeBigUInt64LE(BigInt(val), 0);
    } else {
      vb = Buffer.from(val);
    }
    const hdr = Buffer.allocUnsafe(5);
    hdr.writeUInt8(type, 0);
    hdr.writeUInt32LE(nb.length, 1);
    const vl = Buffer.allocUnsafe(4);
    vl.writeUInt32LE(vb.length, 0);
    parts.push(hdr, nb, vl, vb);
  }
  parts.push(Buffer.from([0x00]));
  return Buffer.concat(parts);
}

function tlv(id, data) {
  const h = Buffer.allocUnsafe(5);
  h.writeUInt8(id, 0);
  h.writeUInt32LE(data.length, 1);
  return Buffer.concat([h, data]);
}

async function buildExternalAesArgon2dSalsaKdbx(password, opts = {}) {
  const salt = crypto.randomBytes(32);
  const masterSeed = crypto.randomBytes(32);
  const iv = crypto.randomBytes(16);
  const innerKey = crypto.randomBytes(32);

  const memBytes = BigInt(opts.memoryBytes || 1024 * 1024); // 1 MiB for fast test
  const iterations = BigInt(opts.iterations || 2);
  const kdfDict = writeVarDict([
    ['$UUID', 0x42, kdbxService.KDF_UUID.ARGON2D],
    ['S', 0x42, salt],
    ['P', 0x04, 1],
    ['M', 0x05, memBytes],
    ['I', 0x05, iterations],
    ['V', 0x04, 19],
  ]);

  const preamble = Buffer.allocUnsafe(12);
  preamble.writeUInt32LE(0x9aa2d903, 0);
  preamble.writeUInt32LE(0xb54bfb67, 4);
  preamble.writeUInt16LE(0, 8);
  preamble.writeUInt16LE(4, 10);

  const compFlags = Buffer.allocUnsafe(4);
  compFlags.writeUInt32LE(1, 0);

  const outerHeader = Buffer.concat([
    preamble,
    tlv(2, kdbxService.CIPHER_UUID.AES256_CBC),
    tlv(3, compFlags),
    tlv(4, masterSeed),
    tlv(7, iv),
    tlv(11, kdfDict),
    tlv(0, Buffer.from([0x0d, 0x0a, 0x0d, 0x0a])),
  ]);

  const pwHash = crypto.createHash('sha256').update(Buffer.from(password, 'utf8')).digest();
  const composite = crypto.createHash('sha256').update(pwHash).digest();
  const transformed = await argon2.hash(composite, {
    type: argon2.argon2d,
    salt,
    memoryCost: Number(memBytes / 1024n),
    timeCost: Number(iterations),
    parallelism: 1,
    hashLength: 32,
    raw: true,
  });

  const masterKey = crypto.createHash('sha256').update(Buffer.concat([masterSeed, transformed])).digest();
  const hmacBase = crypto.createHash('sha512').update(Buffer.concat([masterSeed, transformed, Buffer.from([0x01])])).digest();
  const headerHmacKey = crypto.createHash('sha512').update(Buffer.concat([Buffer.alloc(8, 0xff), hmacBase])).digest();

  const headerSha = crypto.createHash('sha256').update(outerHeader).digest();
  const headerHmac = crypto.createHmac('sha256', headerHmacKey).update(outerHeader).digest();

  const salsaStream = new kdbxService.InnerRandomStream(kdbxService.INNER_STREAM_ID.SALSA20, innerKey);
  const encSecret = salsaStream.xorBytes(Buffer.from('KeePassXC-Secret!', 'utf8')).toString('base64');
  const encOtpSecret = salsaStream.xorBytes(Buffer.from('JBSWY3DPEHPK3PXP', 'utf8')).toString('base64');
  salsaStream.destroy();

  const recycleUuid = crypto.randomBytes(16);
  const xml = `<?xml version="1.0" encoding="utf-8"?>
<KeePassFile>
  <Meta>
    <RecycleBinUUID>${recycleUuid.toString('base64')}</RecycleBinUUID>
  </Meta>
  <Root>
    <Group>
      <UUID>${crypto.randomBytes(16).toString('base64')}</UUID>
      <Name>Database</Name>
      <Group>
        <UUID>${crypto.randomBytes(16).toString('base64')}</UUID>
        <Name>DevOps</Name>
        <Entry>
          <UUID>${crypto.randomBytes(16).toString('base64')}</UUID>
          <String><Key>Title</Key><Value>Prod Bastion</Value></String>
          <String><Key>UserName</Key><Value>admin</Value></String>
          <String><Key>Password</Key><Value Protected="True">${encSecret}</Value></String>
          <String><Key>TimeOtp-Secret-Base32</Key><Value Protected="True">${encOtpSecret}</Value></String>
          <String><Key>__proto__</Key><Value>evil</Value></String>
        </Entry>
      </Group>
      <Group>
        <UUID>${recycleUuid.toString('base64')}</UUID>
        <Name>Recycle Bin</Name>
        <Entry>
          <UUID>${crypto.randomBytes(16).toString('base64')}</UUID>
          <String><Key>Title</Key><Value>Deleted Entry</Value></String>
          <String><Key>Password</Key><Value>should-be-skipped</Value></String>
        </Entry>
      </Group>
    </Group>
  </Root>
</KeePassFile>`;

  const sid = Buffer.allocUnsafe(4);
  sid.writeUInt32LE(2, 0); // Salsa20
  const innerHeader = Buffer.concat([
    tlv(1, sid),
    tlv(2, innerKey),
    tlv(0, Buffer.alloc(0)),
  ]);

  const gzipped = zlib.gzipSync(Buffer.concat([innerHeader, Buffer.from(xml, 'utf8')]));
  const cipher = crypto.createCipheriv('aes-256-cbc', masterKey, iv);
  const encPayload = Buffer.concat([cipher.update(gzipped), cipher.final()]);

  const idx0 = Buffer.alloc(8);
  const bKey0 = crypto.createHash('sha512').update(Buffer.concat([idx0, hmacBase])).digest();
  const len0 = Buffer.allocUnsafe(4);
  len0.writeUInt32LE(encPayload.length, 0);
  const bHmac0 = crypto.createHmac('sha256', bKey0).update(Buffer.concat([idx0, len0, encPayload])).digest();

  const idx1 = Buffer.alloc(8);
  idx1.writeBigUInt64LE(1n, 0);
  const bKey1 = crypto.createHash('sha512').update(Buffer.concat([idx1, hmacBase])).digest();
  const len1 = Buffer.alloc(4);
  const bHmac1 = crypto.createHmac('sha256', bKey1).update(Buffer.concat([idx1, len1])).digest();

  return Buffer.concat([outerHeader, headerSha, headerHmac, bHmac0, len0, encPayload, bHmac1, len1]);
}

async function run() {
  console.log('═══════════════════════════════════════════════════════════════════');
  console.log('FUIN TEST SUITE: OPEN VAULT FORMAT, DECRYPTOR & KDBX 4.0');
  console.log('═══════════════════════════════════════════════════════════════════\n');

  await test('1. ChaCha20 InnerRandomStream continuity across 64-byte block boundaries', async () => {
    const rawKey = crypto.randomBytes(64);
    const chunks = [
      Buffer.from('12345', 'utf8'), // 5B
      Buffer.from('seventeen-bytes!!', 'utf8'), // 17B
      crypto.randomBytes(64), // exact 64B boundary
      crypto.randomBytes(70), // crosses multiple blocks
      crypto.randomBytes(130), // crosses 2+ blocks
    ];

    const encStream = new kdbxService.InnerRandomStream(kdbxService.INNER_STREAM_ID.CHACHA20, rawKey);
    const encChunks = chunks.map((c) => encStream.xorBytes(c));
    encStream.destroy();

    // Verify concatenated ciphertext matches one continuous ChaCha20 IETF stream
    const h = crypto.createHash('sha512').update(rawKey).digest();
    const expectedKey = h.subarray(0, 32);
    const expectedNonce = h.subarray(32, 44);
    const combinedPlain = Buffer.concat(chunks);
    const combinedEncDirect = Buffer.alloc(combinedPlain.length);
    sodium.crypto_stream_chacha20_ietf_xor_ic(combinedEncDirect, combinedPlain, expectedNonce, 0, expectedKey);
    assert.ok(Buffer.concat(encChunks).equals(combinedEncDirect), 'Stream must align across partial blocks');

    const decStream = new kdbxService.InnerRandomStream(kdbxService.INNER_STREAM_ID.CHACHA20, rawKey);
    const decChunks = encChunks.map((c) => decStream.xorBytes(c));
    decStream.destroy();
    for (let i = 0; i < chunks.length; i++) {
      assert.ok(decChunks[i].equals(chunks[i]), `Chunk ${i} mismatch`);
    }
  });

  await test('2. Bidirectional KDBX 4.0 round-trip (Login, History, TOTP, Card, Note, UTF-8, Categories)', async () => {
    const sampleEntries = [
      {
        id: '11111111-1111-4111-8111-111111111111',
        type: 'login',
        title: 'Türk Bankası & Finans',
        site: 'Türk Bankası & Finans',
        username: 'sombo@örnek.com',
        password: '  LeadingAndTrailingSpace!ğüşiöç  ',
        url: 'https://banka.example.com/login?a=1&b=2',
        notes: 'Satır 1\nSatır 2 <özel>',
        note: 'Satır 1\nSatır 2 <özel>',
        totp: 'otpauth://totp/Banka?secret=JBSWY3DPEHPK3PXP&digits=6&period=30',
        category: 'İş / Banka',
        history: [
          { password: 'OldPassword1!', date: 1700000000000 },
          { password: 'OldPassword2!', date: 1710000000000 },
        ],
        created: 1700000000000,
        updated: 1720000000000,
      },
      {
        id: '22222222-2222-4222-8222-222222222222',
        type: 'card',
        title: 'Şirket Kartım',
        site: 'Şirket Kartım',
        cardholderName: 'KADİR TEST',
        cardNumber: '4532 1234 5678 9010',
        cardExpiry: '08/29',
        cardCvv: '742',
        cardPin: '9081',
        cardBrand: 'Visa',
        notes: 'Kurumsal harcama kartı',
        category: 'Finans',
        created: 1705000000000,
        updated: 1725000000000,
      },
      {
        id: '33333333-3333-4333-8333-333333333333',
        type: 'note',
        title: 'Sunucu Kurtarma Notu',
        site: 'Sunucu Kurtarma Notu',
        secureNote: 'SSH key & seed:\nalpha-bravo-charlie <ok>',
        notes: 'SSH key & seed:\nalpha-bravo-charlie <ok>',
        category: 'Altyapı',
        created: 1708000000000,
        updated: 1728000000000,
      },
      {
        id: '44444444-4444-4444-8444-444444444444',
        type: 'login',
        title: 'Deleted Item',
        username: 'gone',
        password: 'gone',
        isDeleted: true,
      },
    ];

    const kdbxBuf = await kdbxService.exportKdbxBuffer(sampleEntries, 'KdbxMaster!2026', {
      memoryBytes: 1024 * 1024, // fast test override (1 MiB)
      iterations: 2,
    });

    assert.strictEqual(kdbxBuf.readUInt32LE(0), 0x9aa2d903);
    assert.strictEqual(kdbxBuf.readUInt32LE(4), 0xb54bfb67);
    assert.strictEqual(kdbxBuf.readUInt16LE(8), 0);
    assert.strictEqual(kdbxBuf.readUInt16LE(10), 4);

    const res = await kdbxService.importKdbxBuffer(kdbxBuf, 'KdbxMaster!2026');
    assert.strictEqual(res.format, 'kdbx');
    assert.strictEqual(res.version, '4.0');
    assert.strictEqual(res.count, 3, 'Deleted entry must not be exported');

    const login = res.entries.find((e) => e.type === 'login');
    assert.ok(login);
    assert.strictEqual(login.title, 'Türk Bankası & Finans');
    assert.strictEqual(login.username, 'sombo@örnek.com');
    assert.strictEqual(login.password, '  LeadingAndTrailingSpace!ğüşiöç  ');
    assert.strictEqual(login.url, 'https://banka.example.com/login?a=1&b=2');
    assert.strictEqual(login.notes, 'Satır 1\nSatır 2 <özel>');
    assert.strictEqual(login.totp, 'otpauth://totp/Banka?secret=JBSWY3DPEHPK3PXP&digits=6&period=30');
    assert.strictEqual(login.category, 'İş / Banka');
    assert.strictEqual(login.history.length, 2);
    assert.strictEqual(login.history[0].password, 'OldPassword1!');
    assert.strictEqual(login.history[1].password, 'OldPassword2!');

    const card = res.entries.find((e) => e.type === 'card');
    assert.ok(card);
    assert.strictEqual(card.cardholderName, 'KADİR TEST');
    assert.strictEqual(card.cardNumber, '4532 1234 5678 9010');
    assert.strictEqual(card.cardExpiry, '08/29');
    assert.strictEqual(card.cardCvv, '742');
    assert.strictEqual(card.cardPin, '9081');
    assert.strictEqual(card.cardBrand, 'Visa');
    assert.strictEqual(card.category, 'Finans');

    const note = res.entries.find((e) => e.type === 'note');
    assert.ok(note);
    assert.strictEqual(note.secureNote, 'SSH key & seed:\nalpha-bravo-charlie <ok>');
    assert.strictEqual(note.category, 'Altyapı');
  });

  await test('3. External KDBX 4.0 compatibility (AES-256-CBC + Argon2d + Salsa20 + RecycleBin skip)', async () => {
    const extBuf = await buildExternalAesArgon2dSalsaKdbx('KeePassXC!Pass');
    const res = await kdbxService.importKdbxBuffer(extBuf, 'KeePassXC!Pass');
    assert.strictEqual(res.count, 1, 'RecycleBin entry must be skipped');
    assert.strictEqual(res.skippedCount, 1);
    const e = res.entries[0];
    assert.strictEqual(e.title, 'Prod Bastion');
    assert.strictEqual(e.username, 'admin');
    assert.strictEqual(e.password, 'KeePassXC-Secret!');
    assert.strictEqual(e.category, 'DevOps');
    assert.ok(e.totp.includes('secret=JBSWY3DPEHPK3PXP'));
    assert.strictEqual(Object.prototype.hasOwnProperty.call(e, '__proto__'), false);
    assert.strictEqual(({}).evil, undefined);
  });

  await test('4. Adversarial KDBX defenses (wrong pw, header/block tamper, XXE, DoS bounds, KDBX 3)', async () => {
    const kdbxBuf = await kdbxService.exportKdbxBuffer(
      [{ title: 'Test', username: 'u', password: 'p' }],
      'CorrectPassword!',
      { memoryBytes: 1024 * 1024, iterations: 2 }
    );

    // 4a. Wrong password
    await assert.rejects(
      () => kdbxService.importKdbxBuffer(kdbxBuf, 'WrongPassword!'),
      /Invalid password or corrupted KDBX header/
    );

    // 4b. Header 1-bit tamper (inside CIPHER_ID data byte at offset 18)
    const badHeader = Buffer.from(kdbxBuf);
    badHeader[18] ^= 0x01;
    await assert.rejects(
      () => kdbxService.importKdbxBuffer(badHeader, 'CorrectPassword!'),
      /SHA-256 mismatch|corrupted/
    );

    // 4c. Payload block 1-bit tamper (near end before terminating 36B empty block)
    const badBlock = Buffer.from(kdbxBuf);
    const payloadByteOffset = badBlock.length - 45;
    badBlock[payloadByteOffset] ^= 0x80;
    await assert.rejects(
      () => kdbxService.importKdbxBuffer(badBlock, 'CorrectPassword!'),
      /HMAC verification failed/
    );

    // 4d. XXE XML rejection
    assert.throws(
      () => kdbxService.parseXmlSafe('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><KeePassFile/>'),
      /DOCTYPE|ENTITY/
    );

    // 4e. Unsupported KDBX 3.1 header
    const kdbx3 = Buffer.from(kdbxBuf);
    kdbx3.writeUInt16LE(1, 8);
    kdbx3.writeUInt16LE(3, 10);
    await assert.rejects(
      () => kdbxService.importKdbxBuffer(kdbx3, 'CorrectPassword!'),
      /Unsupported KDBX version 3\.1/
    );

    // 4f. Excessive Argon2 memory (> 1 GiB DoS protection)
    await assert.rejects(
      async () => {
        const salt = crypto.randomBytes(32);
        const kdfDict = writeVarDict([
          ['$UUID', 0x42, kdbxService.KDF_UUID.ARGON2ID],
          ['S', 0x42, salt],
          ['P', 0x04, 1],
          ['M', 0x05, 2n * 1024n * 1024n * 1024n],
          ['I', 0x05, 3n],
          ['V', 0x04, 19],
        ]);
        const preamble = Buffer.allocUnsafe(12);
        preamble.writeUInt32LE(0x9aa2d903, 0);
        preamble.writeUInt32LE(0xb54bfb67, 4);
        preamble.writeUInt16LE(0, 8);
        preamble.writeUInt16LE(4, 10);
        const hdr = Buffer.concat([
          preamble,
          tlv(2, kdbxService.CIPHER_UUID.CHACHA20),
          tlv(4, crypto.randomBytes(32)),
          tlv(7, crypto.randomBytes(12)),
          tlv(11, kdfDict),
          tlv(0, Buffer.from([0x0d, 0x0a, 0x0d, 0x0a])),
        ]);
        const sha = crypto.createHash('sha256').update(hdr).digest();
        const fakeHmac = Buffer.alloc(32);
        return kdbxService.importKdbxBuffer(Buffer.concat([hdr, sha, fakeHmac]), 'pw');
      },
      /Argon2 memory parameter out of safe bounds/
    );
  });

  await test('5. Standalone scripts/fuin-decrypt.js (Desktop fuin.enc + Mobile .fuin + CLI)', async () => {
    const vaultObj = {
      type: 'fuin/vault',
      categories: [],
      entries: [
        { id: 'a1', type: 'login', title: 'GitHub', username: 'sombo', password: 'gh-secret-value' },
      ],
    };

    const desktopB64 = await encryptFuinPacket(vaultObj, 'DesktopMaster!99', 'argon2id-128m-4t-1p');
    const decDesktop = await fuinDecrypt.decryptFuinPayload(desktopB64, 'DesktopMaster!99');
    assert.strictEqual(decDesktop.type, 'fuin/vault');
    assert.strictEqual(decDesktop.entries[0].password, 'gh-secret-value');

    await assert.rejects(
      () => fuinDecrypt.decryptFuinPayload(desktopB64, 'WrongMaster!'),
      /Unsupported state or unable to authenticate data|bad decrypt/i
    );

    const mobileB64 = await encryptFuinPacket(vaultObj, 'MobileMaster!77', 'argon2id-64m-3t-1p');
    const mobileEnvelope = JSON.stringify({
      format: 'fuin-encrypted-backup',
      version: 1,
      kdf: 'argon2id-64m-3t-1p',
      ciphertext: mobileB64,
    });

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fuin-decrypt-test-'));
    try {
      const inFile = path.join(tmpDir, 'mobile.fuin');
      const outFile = path.join(tmpDir, 'out.json');
      fs.writeFileSync(inFile, mobileEnvelope, 'utf8');

      const cli = spawnSync(
        process.execPath,
        [path.join(__dirname, '..', '..', 'scripts', 'fuin-decrypt.js'), inFile, '--out', outFile, '--password-stdin'],
        { input: 'MobileMaster!77\n', encoding: 'utf8' }
      );
      assert.strictEqual(cli.status, 0, `CLI exited with ${cli.status}: ${cli.stderr}`);
      const parsedOut = JSON.parse(fs.readFileSync(outFile, 'utf8'));
      assert.strictEqual(parsedOut.entries[0].username, 'sombo');
      assert.strictEqual(parsedOut.entries[0].password, 'gh-secret-value');
      if (process.platform !== 'win32') {
        const mode = fs.statSync(outFile).mode & 0o777;
        assert.strictEqual(mode, 0o600, 'Output JSON file must have 0600 permissions');
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await test('6. KDBX XML entity & node-count DoS hardening', async () => {
    const parsedSafe = kdbxService.parseXmlSafe(
      '<KeePassFile><Meta/><Root><Group><Name>A&#x110000;&#99999999;&#xD800;B</Name></Group></Root></KeePassFile>'
    );
    const rootNode = parsedSafe.children.find((c) => c.tag === 'Root');
    const grpNode = rootNode.children.find((c) => c.tag === 'Group');
    const nameNode = grpNode.children.find((c) => c.tag === 'Name');
    assert.strictEqual(nameNode.text, 'AB', 'Out-of-range numeric XML entities must be stripped safely');

    const hugeXml = `<KeePassFile>${'<a/>'.repeat(250005)}</KeePassFile>`;
    assert.throws(
      () => kdbxService.parseXmlSafe(hugeXml),
      /maximum node count/i
    );
  });

  console.log(`\nSUMMARY: ${passed} PASSED, ${failed} FAILED`);
  if (failed > 0) process.exit(1);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
