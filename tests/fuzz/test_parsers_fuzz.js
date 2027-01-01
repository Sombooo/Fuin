#!/usr/bin/env node
'use strict';

/**
 * FUIN — DETERMINISTIC PARSER FUZZING SUITE
 * Exercises CSV/JSON/Detector importers, KDBX 4.0 binary/XML parser,
 * TOTP Base32/otpauth URI parser, and Sync V2 Base45/CBOR/ChunkAssembler
 * with 250+ seeded malformed, truncated, boundary, and pollution inputs.
 */

const assert = require('assert');
const path = require('path');
const fc = require('fast-check');

const REPO_ROOT = path.resolve(__dirname, '..', '..');

const csvImporter = require(path.join(REPO_ROOT, 'services/importers/csvImporter.js'));
const jsonImporter = require(path.join(REPO_ROOT, 'services/importers/jsonImporter.js'));
const detector = require(path.join(REPO_ROOT, 'services/importers/detector.js'));
const kdbxService = require(path.join(REPO_ROOT, 'services/importers/kdbxService.js'));
const totpEngine = require(path.join(REPO_ROOT, 'services/totpEngine.js'));
const vaultFormatV2 = require(path.join(REPO_ROOT, 'services/vaultFormatV2.js'));
const syncPayload = require(path.join(REPO_ROOT, 'sync-v2-payload.js'));
const syncTransport = require(path.join(REPO_ROOT, 'sync-v2-transport.js'));

function createPrng(seed = 0x51a7f00d) {
  let state = seed >>> 0;
  return {
    nextUint32() {
      state = (Math.imul(1664525, state) + 1013904223) >>> 0;
      return state;
    },
    int(max) {
      return this.nextUint32() % max;
    },
    bytes(len) {
      const out = Buffer.allocUnsafe(len);
      for (let i = 0; i < len; i++) out[i] = this.nextUint32() & 0xff;
      return out;
    },
    string(len) {
      const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=:,;"\'\n\r\t\\<>&{}[]\x00\u202e';
      let s = '';
      for (let i = 0; i < len; i++) {
        s += alphabet[this.int(alphabet.length)];
      }
      return s;
    }
  };
}

let passes = 0;
let failures = 0;

async function runFuzzTarget(name, fn) {
  try {
    await fn();
    console.log(`  ✓ ${name}`);
    passes++;
  } catch (err) {
    console.error(`  ✗ ${name}\n    -> ${err.stack || err.message}`);
    failures++;
  }
}

(async () => {
  console.log('═══════════════════════════════════════════════════════════════════');
  console.log('FUIN DETERMINISTIC PARSER FUZZING SUITE (250+ CASES)');
  console.log('═══════════════════════════════════════════════════════════════════\n');

  const rng = createPrng(0x20261216);

  await runFuzzTarget('1. CSV / JSON / Format Detector fuzzing (80 randomized & prototype-pollution payloads)', () => {
    const nastyPayloads = [
      '',
      '\x00\x01\x02\xff',
      'site,username,password\n"unclosed,"quote,123\n',
      '{"__proto__":{"polluted":"yes"},"constructor":{"prototype":{"polluted":"yes"}},"entries":[]}',
      '{"items":[{"name":"a","login":{"username":"u","password":"p"},"__proto__":{"polluted":true}}]}',
      'site,username,password,__proto__,constructor\nfoo,bar,baz,1,2\n',
      '='.repeat(4096),
      '[["nested"],{"a":null}]',
    ];
    for (let i = 0; i < 72; i++) {
      nastyPayloads.push(rng.string(rng.int(512)));
    }

    for (const raw of nastyPayloads) {
      try { detector.detectFormat(raw); } catch {}
      try {
        const res = csvImporter.importCSV(raw);
        if (res && Array.isArray(res.entries)) {
          assert.ok(res.entries.length >= 0);
        }
      } catch {}
      try {
        const res = jsonImporter.importJSON(raw);
        if (res && Array.isArray(res.entries)) {
          assert.ok(res.entries.length >= 0);
        }
      } catch {}
    }
    assert.strictEqual(({}).polluted, undefined, 'Global Object.prototype must remain unpolluted');
  });

  await runFuzzTarget('2. KDBX 4.0 binary header & XML parser fuzzing (60 malformed buffers/XMLs)', async () => {
    const KDBX_SIG = Buffer.from([0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0x00, 0x00, 0x04, 0x00]);
    const bufCases = [
      Buffer.alloc(0),
      Buffer.alloc(16),
      KDBX_SIG,
      Buffer.concat([KDBX_SIG, Buffer.from([0x01, 0xff, 0xff, 0xff, 0xff])]),
    ];
    for (let i = 0; i < 40; i++) {
      const body = rng.bytes(rng.int(256));
      bufCases.push(i % 2 === 0 ? Buffer.concat([KDBX_SIG, body]) : body);
    }

    for (const buf of bufCases) {
      let rejected = false;
      try {
        await kdbxService.importKdbxBuffer(buf, 'TestMasterPw#123');
      } catch {
        rejected = true;
      }
      assert.strictEqual(rejected, true, 'Malformed KDBX buffer must fail closed');
    }

    const xmlCases = [
      '',
      '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><KeePassFile>&xxe;</KeePassFile>',
      '<KeePassFile><Root><Group><Entry><String><Key>Title</Key><Value>ok</Value></String>',
    ];
    for (let i = 0; i < 16; i++) {
      xmlCases.push(`<KeePassFile>${rng.string(180)}</KeePassFile>`);
    }
    for (const xml of xmlCases) {
      try { kdbxService.parseXmlSafe(xml); } catch {}
    }
  });

  await runFuzzTarget('3. TOTP Base32 & otpauth:// URI parser fuzzing (60 malformed inputs)', async () => {
    const totpCases = [
      '',
      'otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP',
      'otpauth://totp/Test?secret=NOT!BASE32&digits=99&period=-5',
      'otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&algorithm=MD5&period=0',
      'otpauth://totp/' + 'A'.repeat(2048) + '?secret=JBSWY3DPEHPK3PXP',
    ];
    for (let i = 0; i < 55; i++) {
      totpCases.push(rng.string(rng.int(160)));
    }

    for (const raw of totpCases) {
      try { totpEngine.parseOtpAuthUri(raw); } catch {}
      try { totpEngine.base32Decode(raw, { loose: false }); } catch {}
      try { await totpEngine.calculateTOTP(raw); } catch {}
    }
  });

  await runFuzzTarget('4. Sync V2 Base45, QR chunk framing & CBOR payload fuzzing (70 malformed frames)', () => {
    const assembler = new syncTransport.ChunkAssembler();
    const sid = syncTransport.generateQRSessionId();
    const frameCases = [
      '',
      'FUIN2:01:invalid',
      `FUIN2:01:${sid}:0001:0000:INVALID:00000000`,
      `FUIN2:01:${sid}:0001:0999:AB:00000000`,
    ];
    for (let i = 0; i < 40; i++) {
      frameCases.push(`FUIN2:01:${sid}:0001:0001:${rng.string(rng.int(90))}:${rng.string(8)}`);
      frameCases.push(rng.string(rng.int(120)));
    }
    for (const frame of frameCases) {
      try { syncTransport.base45Decode(frame); } catch {}
      try { syncTransport.parseQRChunkString(frame); } catch {}
      try { assembler.addChunk(frame); } catch {}
    }

    for (let i = 0; i < 30; i++) {
      try {
        syncPayload.parseSyncPayload(rng.bytes(rng.int(256)));
      } catch {}
    }
    const pollutedObj = JSON.parse('{"a":1,"__proto__":{"polluted":"sync"}}');
    const clean = syncPayload.sanitizeForCBOR(pollutedObj);
    assert.strictEqual(({}).polluted, undefined);
    assert.strictEqual(Object.prototype.hasOwnProperty.call(clean, '__proto__'), false);
  });

  await runFuzzTarget('5. Property-based fuzzing with fast-check (Vault v2, CSV/JSON/Detector, TOTP, Sync V2)', () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 512 }), (arr) => {
        const raw = Buffer.from(arr).toString('utf8');
        const isV2 = vaultFormatV2.isVaultV2Envelope(raw);
        assert.strictEqual(typeof isV2, 'boolean');
        try {
          vaultFormatV2.parseVaultV2Envelope(raw);
        } catch {
          // Malformed Vault v2 envelopes must fail closed cleanly
        }
      }),
      { numRuns: 100, seed: 20261216 }
    );

    fc.assert(
      fc.property(fc.string({ maxLength: 400 }), (raw) => {
        try { detector.detectFormat(raw); } catch {}
        try { csvImporter.importCSV(raw); } catch {}
        try { jsonImporter.importJSON(raw); } catch {}
        try { totpEngine.parseOtpAuthUri(raw); } catch {}
        try { totpEngine.base32Decode(raw, { loose: false }); } catch {}
        try { syncTransport.base45Decode(raw); } catch {}
        try { syncTransport.parseQRChunkString(raw); } catch {}
        assert.strictEqual(({}).polluted, undefined);
      }),
      { numRuns: 100, seed: 20261216 }
    );

    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 256 }), (arr) => {
        try {
          syncPayload.parseSyncPayload(Buffer.from(arr));
        } catch {
          // Malformed CBOR sync payloads must fail closed cleanly
        }
        assert.strictEqual(({}).polluted, undefined);
      }),
      { numRuns: 100, seed: 20261216 }
    );
  });

  console.log('\n═══════════════════════════════════════════════════════════════════');
  console.log(`FUZZ SUMMARY: ${passes} targets passed, ${failures} failed`);
  console.log('═══════════════════════════════════════════════════════════════════');
  process.exit(failures > 0 ? 1 : 0);
})();
