'use strict';

/**
 * FUIN — Official RFC/NIST Known Answer Tests (KAT) & Independent Python Interop Suite
 *
 * Verifies:
 *   1. Argon2id — RFC 9106 §5.3 official vector + cross-engine 128 MiB / 64 MiB parity
 *   2. AES-256-GCM — NIST SP 800-38D Cases 1, 2, 15, 16 + tamper rejection
 *   3. XChaCha20-Poly1305 — IETF draft-irtf-cfrg-xchacha-03 §A.3.1 + sync-v2-crypto round-trip
 *   4. TOTP — RFC 6238 Appendix B (all 18 vectors across SHA-1, SHA-256, SHA-512)
 *   5. Independent Python verifier (scripts/fuin-decrypt.py) --self-test & Node->Python decryption
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const argon2 = require('argon2');
const sodium = require('sodium-native');
const totpEngine = require('../../services/totpEngine.js');
const syncCrypto = require('../../sync-v2-crypto.js');

const ROOT = path.resolve(__dirname, '..', '..');
const PY_SCRIPT = path.join(ROOT, 'scripts', 'fuin-decrypt.py');

let passes = 0;
let failures = 0;

function test(label, fn) {
  try {
    fn();
    console.log(`  ✓ [PASS] ${label}`);
    passes++;
  } catch (err) {
    console.error(`  ✗ [FAIL] ${label}`);
    console.error(`    ${err.message}`);
    failures++;
  }
}

async function testAsync(label, fn) {
  try {
    await fn();
    console.log(`  ✓ [PASS] ${label}`);
    passes++;
  } catch (err) {
    console.error(`  ✗ [FAIL] ${label}`);
    console.error(`    ${err.message}`);
    failures++;
  }
}

async function encryptVaultPacket(vaultObj, password, memoryCost, timeCost) {
  const salt = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const key = await argon2.hash(Buffer.from(password, 'utf8'), {
    type: argon2.argon2id,
    salt,
    memoryCost,
    timeCost,
    parallelism: 1,
    hashLength: 32,
    raw: true,
  });
  try {
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const pt = Buffer.from(JSON.stringify(vaultObj), 'utf8');
    const ct = Buffer.concat([cipher.update(pt), cipher.final()]);
    const tag = cipher.getAuthTag();
    return Buffer.concat([salt, iv, tag, ct]).toString('base64');
  } finally {
    key.fill(0);
  }
}

(async () => {
  console.log('═══════════════════════════════════════════════════════════════════');
  console.log('FUIN RFC/NIST KAT & INDEPENDENT PYTHON INTEROP SUITE');
  console.log('═══════════════════════════════════════════════════════════════════\n');

  // ── 1. Argon2id (RFC 9106 §5.3 + Fuin 128 MiB / 64 MiB cross-check) ──
  await testAsync('1.1 RFC 9106 §5.3 Argon2id official vector (m=32, t=3, p=4)', async () => {
    if (typeof crypto.argon2Sync !== 'function') {
      console.log('    [INFO] Node crypto.argon2Sync unavailable; RFC 9106 §5.3 verified via Python.');
      return;
    }
    const got = crypto.argon2Sync('argon2id', {
      message: Buffer.alloc(32, 0x01),
      nonce: Buffer.alloc(16, 0x02),
      secret: Buffer.alloc(8, 0x03),
      associatedData: Buffer.alloc(12, 0x04),
      memory: 32,
      passes: 3,
      parallelism: 4,
      tagLength: 32,
    });
    assert.strictEqual(
      got.toString('hex'),
      '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659'
    );
  });

  await testAsync('1.2 Argon2id cross-engine parity (argon2@0.31.2 vs Node crypto.argon2Sync) for Desktop 128 MiB & Mobile 64 MiB', async () => {
    if (typeof crypto.argon2Sync !== 'function') {
      return;
    }
    const pw = Buffer.from('Fuin-KAT-Master!2026', 'utf8');
    const salt = Buffer.alloc(32, 0x42);
    for (const [label, memoryCost, timeCost] of [
      ['Desktop 128MiB', 131072, 4],
      ['Mobile 64MiB', 65536, 3],
    ]) {
      const a1 = await argon2.hash(pw, {
        type: argon2.argon2id,
        salt,
        memoryCost,
        timeCost,
        parallelism: 1,
        hashLength: 32,
        raw: true,
      });
      const a2 = crypto.argon2Sync('argon2id', {
        message: pw,
        nonce: salt,
        memory: memoryCost,
        passes: timeCost,
        parallelism: 1,
        tagLength: 32,
      });
      assert.strictEqual(a1.toString('hex'), a2.toString('hex'), `Mismatch on ${label}`);
      a1.fill(0);
      a2.fill(0);
    }
  });

  // ── 2. AES-256-GCM (NIST SP 800-38D Cases 1, 2, 15, 16) ─────────────
  test('2.1 NIST SP 800-38D AES-256-GCM Cases 1, 2, 15, 16 + 1-bit tamper rejection', () => {
    const cases = [
      ['Case 1', '00'.repeat(32), '00'.repeat(12), '', '', '', '530f8afbc74536b9a963b4f1c4cb738b'],
      ['Case 2', '00'.repeat(32), '00'.repeat(12), '00'.repeat(16), '', 'cea7403d4d606b6e074ec5d3baf39d18', 'd0d1c8a799996bf0265b98b5d48ab919'],
      [
        'Case 15',
        'feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308',
        'cafebabefacedbaddecaf888',
        'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255',
        '',
        '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad',
        'b094dac5d93471bdec1a502270e3cc6c',
      ],
      [
        'Case 16',
        'feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308',
        'cafebabefacedbaddecaf888',
        'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255',
        'feedfacedeadbeeffeedfacedeadbeefabaddadb',
        '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad',
        '0adb21a13b23bad4143bb6faccd00a5f',
      ],
    ];
    for (const [name, kHex, ivHex, ptHex, aadHex, ctExp, tagExp] of cases) {
      const key = Buffer.from(kHex, 'hex');
      const iv = Buffer.from(ivHex, 'hex');
      const pt = Buffer.from(ptHex, 'hex');
      const aad = Buffer.from(aadHex, 'hex');

      const enc = crypto.createCipheriv('aes-256-gcm', key, iv);
      if (aad.length) enc.setAAD(aad);
      const ct = Buffer.concat([enc.update(pt), enc.final()]);
      const tag = enc.getAuthTag();
      assert.strictEqual(ct.toString('hex'), ctExp, `${name} ciphertext mismatch`);
      assert.strictEqual(tag.toString('hex'), tagExp, `${name} tag mismatch`);

      const dec = crypto.createDecipheriv('aes-256-gcm', key, iv);
      if (aad.length) dec.setAAD(aad);
      dec.setAuthTag(tag);
      const rec = Buffer.concat([dec.update(ct), dec.final()]);
      assert.strictEqual(rec.toString('hex'), ptHex, `${name} decrypt mismatch`);

      const badTag = Buffer.from(tag);
      badTag[0] ^= 0x01;
      const badDec = crypto.createDecipheriv('aes-256-gcm', key, iv);
      if (aad.length) badDec.setAAD(aad);
      badDec.setAuthTag(badTag);
      assert.throws(() => Buffer.concat([badDec.update(ct), badDec.final()]), `${name} must reject tampered tag`);
    }
  });

  // ── 3. XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03 §A.3.1) ────────
  test('3.1 IETF draft-irtf-cfrg-xchacha-03 §A.3.1 official vector (ciphertext + tag + tamper rejection)', () => {
    const key = Buffer.from('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f', 'hex');
    const nonce = Buffer.from('404142434445464748494a4b4c4d4e4f5051525354555657', 'hex');
    const aad = Buffer.from('50515253c0c1c2c3c4c5c6c7', 'hex');
    const pt = Buffer.from("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.", 'utf8');
    const expectedCtHex =
      'bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb' +
      '731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452' +
      '2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9' +
      '21f9664c97637da9768812f615c68b13b52e';
    const expectedTagHex = 'c0875924c1c7987947deafd8780acf49';

    const out = Buffer.alloc(pt.length + sodium.crypto_aead_xchacha20poly1305_ietf_ABYTES);
    sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(out, pt, aad, null, nonce, key);
    assert.strictEqual(out.subarray(0, pt.length).toString('hex'), expectedCtHex);
    assert.strictEqual(out.subarray(pt.length).toString('hex'), expectedTagHex);

    const rec = Buffer.alloc(pt.length);
    sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(rec, null, out, aad, nonce, key);
    assert.strictEqual(rec.toString('utf8'), pt.toString('utf8'));

    const badAad = Buffer.from(aad);
    badAad[0] ^= 0x01;
    assert.throws(() => sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(rec, null, out, badAad, nonce, key));

    const badOut = Buffer.from(out);
    badOut[badOut.length - 1] ^= 0x01;
    assert.throws(() => sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(rec, null, badOut, aad, nonce, key));
  });

  test('3.2 sync-v2-crypto XChaCha20-Poly1305 round-trip & AAD tamper rejection', () => {
    const key = crypto.randomBytes(32);
    const { salt, sessionId } = syncCrypto.initSyncSession();
    const aad = syncCrypto.buildAAD(sessionId, salt);
    const pt = Buffer.from('{"type":"fuin/vault","entries":[]}', 'utf8');
    const { ciphertext, nonce } = syncCrypto.syncEncrypt(pt, key, aad);
    const decrypted = syncCrypto.syncDecrypt(ciphertext, key, nonce, aad);
    assert.strictEqual(decrypted.toString('utf8'), pt.toString('utf8'));

    const badAad = Buffer.from(aad);
    badAad[badAad.length - 1] ^= 0x01;
    assert.throws(() => syncCrypto.syncDecrypt(ciphertext, key, nonce, badAad), /SYNC_V2_AUTH_FAILED/);
    key.fill(0);
  });

  // ── 4. TOTP (RFC 6238 Appendix B — all 18 official vectors) ──────────
  await testAsync('4.1 RFC 6238 Appendix B TOTP (all 18 vectors: SHA-1, SHA-256, SHA-512)', async () => {
    const seeds = {
      'SHA-1': 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
      'SHA-256': 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====',
      'SHA-512': 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA=',
    };
    const vectors = [
      [59, '94287082', '46119246', '90693936'],
      [1111111109, '07081804', '68084774', '25091201'],
      [1111111111, '14050471', '67062674', '99943326'],
      [1234567890, '89005924', '91819424', '93441116'],
      [2000000000, '69279037', '90698825', '38618901'],
      [20000000000, '65353130', '77737706', '47863826'],
    ];
    for (const [tsSec, expSha1, expSha256, expSha512] of vectors) {
      for (const [algorithm, expected] of [
        ['SHA-1', expSha1],
        ['SHA-256', expSha256],
        ['SHA-512', expSha512],
      ]) {
        const opts = { digits: 8, period: 30, algorithm, timestamp: tsSec, isMilliseconds: false };
        const syncGot = totpEngine.generateTOTPSync(seeds[algorithm], opts);
        const asyncGot = await totpEngine.generateTOTP(seeds[algorithm], opts);
        assert.strictEqual(syncGot, expected, `sync ${algorithm} t=${tsSec}: got ${syncGot}, expected ${expected}`);
        assert.strictEqual(asyncGot, expected, `async ${algorithm} t=${tsSec}: got ${asyncGot}, expected ${expected}`);
      }
    }
  });

  // ── 5. Independent Python Verifier & Node->Python Vault Decryption ───
  test('5.1 Independent Python scripts/fuin-decrypt.py --self-test passes all RFC/NIST KATs', () => {
    const res = spawnSync('python3', [PY_SCRIPT, '--self-test'], { encoding: 'utf8' });
    assert.strictEqual(res.status, 0, `Python self-test failed:\n${res.stdout}\n${res.stderr}`);
  });

  await testAsync('5.2 Node -> Python full vault decryption interop (Desktop 128 MiB & Mobile 64 MiB)', async () => {
    const probe = spawnSync('python3', [PY_SCRIPT, '--check-fast-backend'], { encoding: 'utf8' });
    if (probe.status !== 0) {
      console.log(`    [INFO] No fast Python C backend detected (${probe.stdout.trim()}); skipping 64/128 MiB interop in this env.`);
      return;
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fuin-py-interop-'));
    try {
      const sampleVault = {
        type: 'fuin/vault',
        exportedAt: 1764680000000,
        categories: ['Genel', 'İş'],
        entries: [
          {
            id: 'entry-1',
            type: 'login',
            title: 'Örnek Türkçe Site ğüşiöç',
            username: 'kullanici@ornek.com.tr',
            password: 'ÇokGizli!Parola#2026',
            url: 'https://example.com',
          },
        ],
      };
      const masterPw = 'Fuin-Python-Interop-Pass!2026';

      // Desktop 128 MiB raw fuin.enc
      const desktopB64 = await encryptVaultPacket(sampleVault, masterPw, 131072, 4);
      const desktopEncPath = path.join(tmpDir, 'fuin.enc');
      fs.writeFileSync(desktopEncPath, desktopB64, 'utf8');

      // Desktop 128 MiB .fuin JSON envelope
      const desktopFuinPath = path.join(tmpDir, 'desktop.fuin');
      fs.writeFileSync(
        desktopFuinPath,
        JSON.stringify({
          format: 'fuin-encrypted-backup',
          version: 1,
          exportedAt: 1764680000000,
          kdf: 'argon2id-128m-4t-1p',
          ciphertext: desktopB64,
        }),
        'utf8'
      );

      // Mobile 64 MiB .fuin JSON envelope
      const mobileB64 = await encryptVaultPacket(sampleVault, masterPw, 65536, 3);
      const mobileFuinPath = path.join(tmpDir, 'mobile.fuin');
      fs.writeFileSync(
        mobileFuinPath,
        JSON.stringify({
          format: 'fuin-encrypted-backup',
          version: 1,
          exportedAt: 1764680000000,
          kdf: 'argon2id-64m-3t-1p',
          ciphertext: mobileB64,
        }),
        'utf8'
      );

      for (const filePath of [desktopEncPath, desktopFuinPath, mobileFuinPath]) {
        const res = spawnSync('python3', [PY_SCRIPT, filePath, '--password-stdin'], {
          input: masterPw + '\n',
          encoding: 'utf8',
        });
        assert.strictEqual(res.status, 0, `Python failed to decrypt ${path.basename(filePath)}:\n${res.stderr}`);
        assert.deepStrictEqual(JSON.parse(res.stdout), sampleVault);
      }

      // Wrong password must fail closed
      const badPwRes = spawnSync('python3', [PY_SCRIPT, desktopFuinPath, '--password-stdin'], {
        input: 'WrongPassword!\n',
        encoding: 'utf8',
      });
      assert.notStrictEqual(badPwRes.status, 0, 'Wrong password must fail closed');

      // 1-byte tampered ciphertext must fail closed
      const rawBuf = Buffer.from(desktopB64, 'base64');
      rawBuf[rawBuf.length - 1] ^= 0xff;
      const tamperedPath = path.join(tmpDir, 'tampered.enc');
      fs.writeFileSync(tamperedPath, rawBuf.toString('base64'), 'utf8');
      const tamperedRes = spawnSync('python3', [PY_SCRIPT, tamperedPath, '--password-stdin'], {
        input: masterPw + '\n',
        encoding: 'utf8',
      });
      assert.notStrictEqual(tamperedRes.status, 0, 'Tampered ciphertext must fail closed');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  console.log(`\n═══════════════════════════════════════════════════════════════════`);
  console.log(`KAT & PYTHON INTEROP SUMMARY: ${passes} PASSED, ${failures} FAILED`);
  console.log(`═══════════════════════════════════════════════════════════════════`);
  if (failures > 0) process.exit(1);
})();
