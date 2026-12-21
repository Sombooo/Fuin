#!/usr/bin/env node
'use strict';

/**
 * FUIN - WebAuthn / FIDO2 Passkey Engine, CBOR, Phishing & Extension Security Suite
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const cbor = require('cbor');

const passkeyEngine = require('../../services/passkeyEngine');
const kdbxService = require('../../services/importers/kdbxService');
const { EXTENSION_ASSETS } = require('../../scripts/build-extension-zips');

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
  console.log('FUIN TEST SUITE: WEBAUTHN PASSKEYS, CTAP2 CBOR & EXTENSION BRIDGE');
  console.log('═══════════════════════════════════════════════════════════════════\n');

  await test('1. CTAP2 Canonical CBOR encoding decodes cleanly via cbor.decodeFirstSync', async () => {
    const sample = new Map([
      [1, 2],
      [3, -7],
      [-1, 1],
      [-2, Buffer.alloc(32, 0xaa)],
      [-3, Buffer.alloc(32, 0xbb)],
    ]);
    const enc = passkeyEngine.encodeCanonicalCbor(sample);
    const dec = cbor.decodeFirstSync(enc);
    assert.ok(dec instanceof Map, 'Decoded COSE key must be a CBOR Map');
    assert.strictEqual(dec.get(1), 2);
    assert.strictEqual(dec.get(3), -7);
    assert.strictEqual(dec.get(-1), 1);
    assert.ok(Buffer.from(dec.get(-2)).equals(Buffer.alloc(32, 0xaa)));
    assert.ok(Buffer.from(dec.get(-3)).equals(Buffer.alloc(32, 0xbb)));
  });

  await test('2. ES256 (-7) Passkey registration & assertion signature verification + signCount', async () => {
    const challenge1 = crypto.randomBytes(32).toString('base64url');
    const reg = passkeyEngine.createPasskeyCredential({
      origin: 'https://login.example.com',
      rpId: 'example.com',
      rpName: 'Example Corp',
      userIdB64u: crypto.randomBytes(16).toString('base64url'),
      userName: 'sombo@example.com',
      userDisplayName: 'Sombo',
      challengeB64u: challenge1,
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
    });

    assert.strictEqual(reg.credentialRecord.rpId, 'example.com');
    assert.strictEqual(reg.credentialRecord.alg, -7);
    assert.strictEqual(reg.credentialRecord.signCount, 0);

    const attBuf = Buffer.from(reg.webauthnResponse.response.attestationObjectB64u, 'base64url');
    const att = cbor.decodeFirstSync(attBuf);
    assert.strictEqual(att.fmt, 'none');
    assert.ok(Buffer.isBuffer(att.authData) && att.authData.length > 55);
    assert.strictEqual(att.authData[32], 0x5d, 'Flags must set UP|UV|BE|BS|AT');
    const credIdLen = att.authData.readUInt16BE(53);
    assert.strictEqual(credIdLen, 32);
    const coseBytes = att.authData.subarray(55 + credIdLen);
    const coseMap = cbor.decodeFirstSync(coseBytes);
    assert.strictEqual(coseMap.get(3), -7);

    // Assertion #1
    const challenge2 = crypto.randomBytes(32).toString('base64url');
    const recordForVault = {
      passkeyRpId: reg.credentialRecord.rpId,
      passkeyCredentialId: reg.credentialRecord.credentialId,
      passkeyUserHandle: reg.credentialRecord.userHandle,
      passkeyUserName: reg.credentialRecord.userName,
      passkeyAlg: reg.credentialRecord.alg,
      passkeySignCount: 0,
      passkeyPrivateKey: reg.credentialRecord.privateKeyPem,
    };

    const assert1 = passkeyEngine.signPasskeyAssertion(recordForVault, {
      origin: 'https://app.example.com',
      rpId: 'example.com',
      challengeB64u: challenge2,
    });
    assert.strictEqual(assert1.nextSignCount, 1);

    const authData1 = Buffer.from(assert1.webauthnResponse.response.authenticatorDataB64u, 'base64url');
    assert.strictEqual(authData1.readUInt32BE(33), 1);
    const clientJson1 = Buffer.from(assert1.webauthnResponse.response.clientDataJSONB64u, 'base64url');
    const parsedClient1 = JSON.parse(clientJson1.toString('utf8'));
    assert.strictEqual(parsedClient1.type, 'webauthn.get');
    assert.strictEqual(parsedClient1.challenge, challenge2);
    assert.strictEqual(parsedClient1.origin, 'https://app.example.com');

    const signed1 = Buffer.concat([authData1, crypto.createHash('sha256').update(clientJson1).digest()]);
    const sig1 = Buffer.from(assert1.webauthnResponse.response.signatureB64u, 'base64url');
    const spkiKey = crypto.createPublicKey({
      key: Buffer.from(reg.credentialRecord.publicKeySpkiB64u, 'base64url'),
      format: 'der',
      type: 'spki',
    });
    assert.strictEqual(crypto.verify('sha256', signed1, spkiKey, sig1), true);

    // Assertion #2 increments signCount to 2
    recordForVault.passkeySignCount = assert1.nextSignCount;
    const assert2 = passkeyEngine.signPasskeyAssertion(recordForVault, {
      origin: 'https://example.com',
      rpId: 'example.com',
      challengeB64u: crypto.randomBytes(32).toString('base64url'),
    });
    assert.strictEqual(assert2.nextSignCount, 2);
  });

  await test('3. EdDSA (-8) Passkey registration & assertion verification', async () => {
    const reg = passkeyEngine.createPasskeyCredential({
      origin: 'https://auth.example.org',
      rpId: 'example.org',
      challengeB64u: crypto.randomBytes(32).toString('base64url'),
      pubKeyCredParams: [{ type: 'public-key', alg: -8 }],
    });
    assert.strictEqual(reg.credentialRecord.alg, -8);

    const assertion = passkeyEngine.signPasskeyAssertion(
      {
        passkeyRpId: reg.credentialRecord.rpId,
        passkeyCredentialId: reg.credentialRecord.credentialId,
        passkeyUserHandle: reg.credentialRecord.userHandle,
        passkeyAlg: -8,
        passkeySignCount: 0,
        passkeyPrivateKey: reg.credentialRecord.privateKeyPem,
      },
      {
        origin: 'https://auth.example.org',
        rpId: 'example.org',
        challengeB64u: crypto.randomBytes(32).toString('base64url'),
      }
    );

    const authData = Buffer.from(assertion.webauthnResponse.response.authenticatorDataB64u, 'base64url');
    const clientJson = Buffer.from(assertion.webauthnResponse.response.clientDataJSONB64u, 'base64url');
    const signed = Buffer.concat([authData, crypto.createHash('sha256').update(clientJson).digest()]);
    const sig = Buffer.from(assertion.webauthnResponse.response.signatureB64u, 'base64url');
    const spkiKey = crypto.createPublicKey({
      key: Buffer.from(reg.credentialRecord.publicKeySpkiB64u, 'base64url'),
      format: 'der',
      type: 'spki',
    });
    assert.strictEqual(crypto.verify(null, signed, spkiKey, sig), true);
  });

  await test('4. Phishing & rpId boundary defenses (cross-domain, multi-tenant, http, IP, mismatch)', async () => {
    assert.throws(
      () => passkeyEngine.resolveAndValidateRpId('github.com', 'https://evil.com'),
      /not authorized/
    );
    assert.throws(
      () => passkeyEngine.resolveAndValidateRpId('github.io', 'https://alice.github.io'),
      /Disallowed multi-tenant/
    );
    assert.throws(
      () => passkeyEngine.resolveAndValidateRpId('com.tr', 'https://banka.com.tr'),
      /Disallowed multi-tenant/
    );
    assert.throws(
      () => passkeyEngine.resolveAndValidateRpId('example.com', 'http://example.com'),
      /https/
    );
    assert.throws(
      () => passkeyEngine.resolveAndValidateRpId('127.0.0.1', 'https://127.0.0.1'),
      /IP address/
    );

    const reg = passkeyEngine.createPasskeyCredential({
      origin: 'https://account.example.com',
      rpId: 'example.com',
      challengeB64u: crypto.randomBytes(32).toString('base64url'),
    });
    assert.throws(
      () =>
        passkeyEngine.signPasskeyAssertion(
          {
            passkeyRpId: reg.credentialRecord.rpId,
            passkeyCredentialId: reg.credentialRecord.credentialId,
            passkeyAlg: -7,
            passkeySignCount: 0,
            passkeyPrivateKey: reg.credentialRecord.privateKeyPem,
          },
          {
            origin: 'https://phishing.attacker.com',
            rpId: 'attacker.com',
            challengeB64u: crypto.randomBytes(32).toString('base64url'),
          }
        ),
      /rpId mismatch/
    );
  });

  await test('5. Browser extension passkey-bridge.js, native host allowlist & KDBX 4.0 round-trip', async () => {
    const bridgeCode = fs.readFileSync(path.join(__dirname, '..', '..', 'browser-extension', 'passkey-bridge.js'), 'utf8');
    assert.ok(!bridgeCode.includes('innerHTML'), 'passkey-bridge.js must not use innerHTML');
    assert.ok(!bridgeCode.includes('fetch('), 'passkey-bridge.js must not call fetch');
    assert.ok(!bridgeCode.includes('eval('), 'passkey-bridge.js must not use eval');
    assert.ok(bridgeCode.includes('origCreate(options)') && bridgeCode.includes('origGet(options)'), 'Graceful fallback required');

    const hostCode = fs.readFileSync(path.join(__dirname, '..', '..', 'native-host', 'host.js'), 'utf8');
    assert.ok(hostCode.includes("'passkey-create'") && hostCode.includes("'passkey-get'"));
    assert.ok(EXTENSION_ASSETS.includes('passkey-bridge.js'), 'passkey-bridge.js must be packaged in EXTENSION_ASSETS');

    const reg = passkeyEngine.createPasskeyCredential({
      origin: 'https://github.com',
      rpId: 'github.com',
      userName: 'sombo',
      challengeB64u: crypto.randomBytes(32).toString('base64url'),
    });
    const kdbxBuf = await kdbxService.exportKdbxBuffer(
      [
        {
          id: '77777777-7777-4777-8777-777777777777',
          type: 'passkey',
          title: 'GitHub',
          url: 'https://github.com',
          passkeyRpId: reg.credentialRecord.rpId,
          passkeyRpName: 'GitHub',
          passkeyCredentialId: reg.credentialRecord.credentialId,
          passkeyUserHandle: reg.credentialRecord.userHandle,
          passkeyUserName: 'sombo',
          passkeyAlg: reg.credentialRecord.alg,
          passkeySignCount: 3,
          passkeyPublicKeySpki: reg.credentialRecord.publicKeySpkiB64u,
          passkeyPrivateKey: reg.credentialRecord.privateKeyPem,
        },
      ],
      'KdbxPasskey!2026',
      { memoryBytes: 1024 * 1024, iterations: 2 }
    );
    const imported = await kdbxService.importKdbxBuffer(kdbxBuf, 'KdbxPasskey!2026');
    assert.strictEqual(imported.count, 1);
    const e = imported.entries[0];
    assert.strictEqual(e.type, 'passkey');
    assert.strictEqual(e.passkeyRpId, 'github.com');
    assert.strictEqual(e.passkeyCredentialId, reg.credentialRecord.credentialId);
    assert.strictEqual(e.passkeySignCount, 3);
    assert.strictEqual(e.passkeyPrivateKey, reg.credentialRecord.privateKeyPem);
  });

  await test('6. Challenge Base64URL, allowCredentials & non-default HTTPS port origin hardening', async () => {
    const portRes = passkeyEngine.resolveAndValidateRpId('internal.example', 'https://internal.example:8443');
    assert.strictEqual(portRes.rpId, 'internal.example');
    assert.strictEqual(portRes.origin, 'https://internal.example:8443');

    assert.throws(
      () =>
        passkeyEngine.createPasskeyCredential({
          origin: 'https://example.com',
          rpId: 'example.com',
          challengeB64u: 'bad!challenge',
        }),
      /Invalid or missing WebAuthn challenge/
    );

    const reg = passkeyEngine.createPasskeyCredential({
      origin: 'https://internal.example:8443',
      rpId: 'internal.example',
      challengeB64u: crypto.randomBytes(32).toString('base64url'),
    });
    const rec = {
      passkeyRpId: reg.credentialRecord.rpId,
      passkeyCredentialId: reg.credentialRecord.credentialId,
      passkeyAlg: reg.credentialRecord.alg,
      passkeySignCount: 0,
      passkeyPrivateKey: reg.credentialRecord.privateKeyPem,
    };

    assert.throws(
      () =>
        passkeyEngine.signPasskeyAssertion(rec, {
          origin: 'https://internal.example:8443',
          rpId: 'internal.example',
          challengeB64u: crypto.randomBytes(32).toString('base64url'),
          allowCredentials: ['differentCredentialId_12345'],
        }),
      /not in allowCredentials/
    );

    const ok = passkeyEngine.signPasskeyAssertion(rec, {
      origin: 'https://internal.example:8443',
      rpId: 'internal.example',
      challengeB64u: crypto.randomBytes(32).toString('base64url'),
      allowCredentials: [rec.passkeyCredentialId],
    });
    const clientData = JSON.parse(Buffer.from(ok.webauthnResponse.response.clientDataJSONB64u, 'base64url').toString('utf8'));
    assert.strictEqual(clientData.origin, 'https://internal.example:8443');
  });

  await test('7. RFC 9964 Post-Quantum ML-DSA-44 (-48), ML-DSA-65 (-49) & ML-DSA-87 (-50) registration, COSE AKP & assertion', async () => {
    const cases = [
      { alg: -48, name: 'ML-DSA-44', pubBytes: 1312, sigBytes: 2420 },
      { alg: -49, name: 'ML-DSA-65', pubBytes: 1952, sigBytes: 3309 },
      { alg: -50, name: 'ML-DSA-87', pubBytes: 2592, sigBytes: 4627 },
    ];

    for (const c of cases) {
      assert.strictEqual(passkeyEngine.isMlDsaAlgSupported(c.alg), true, `${c.name} must be supported natively`);
      assert.strictEqual(passkeyEngine.getPasskeyAlgorithmName(c.alg), c.name);

      const reg = passkeyEngine.createPasskeyCredential({
        origin: 'https://pqc.example.com',
        rpId: 'example.com',
        rpName: 'PQC RP',
        userName: `alice+${c.name.toLowerCase()}@example.com`,
        challengeB64u: crypto.randomBytes(32).toString('base64url'),
        pubKeyCredParams: [{ type: 'public-key', alg: c.alg }],
      });

      assert.strictEqual(reg.credentialRecord.alg, c.alg);
      assert.strictEqual(reg.webauthnResponse.response.publicKeyAlgorithm, c.alg);

      const attBuf = Buffer.from(reg.webauthnResponse.response.attestationObjectB64u, 'base64url');
      const att = cbor.decodeFirstSync(attBuf);
      assert.strictEqual(att.fmt, 'none');
      const credIdLen = att.authData.readUInt16BE(53);
      const coseBytes = att.authData.subarray(55 + credIdLen);
      const coseMap = cbor.decodeFirstSync(coseBytes);

      assert.strictEqual(coseMap.get(1), 7, `${c.name} COSE kty must be 7 (AKP)`);
      assert.strictEqual(coseMap.get(3), c.alg, `${c.name} COSE alg must be ${c.alg}`);
      const pubBuf = Buffer.from(coseMap.get(-1));
      assert.strictEqual(pubBuf.length, c.pubBytes, `${c.name} COSE -1 pub byte length mismatch`);

      const record = {
        passkeyRpId: reg.credentialRecord.rpId,
        passkeyCredentialId: reg.credentialRecord.credentialId,
        passkeyUserHandle: reg.credentialRecord.userHandle,
        passkeyUserName: reg.credentialRecord.userName,
        passkeyAlg: c.alg,
        passkeySignCount: 0,
        passkeyPrivateKey: reg.credentialRecord.privateKeyPem,
      };

      const assert1 = passkeyEngine.signPasskeyAssertion(record, {
        origin: 'https://login.example.com',
        rpId: 'example.com',
        challengeB64u: crypto.randomBytes(32).toString('base64url'),
      });
      assert.strictEqual(assert1.nextSignCount, 1);

      const authData = Buffer.from(assert1.webauthnResponse.response.authenticatorDataB64u, 'base64url');
      assert.strictEqual(authData.readUInt32BE(33), 1);
      const clientJson = Buffer.from(assert1.webauthnResponse.response.clientDataJSONB64u, 'base64url');
      const signed = Buffer.concat([authData, crypto.createHash('sha256').update(clientJson).digest()]);
      const sig = Buffer.from(assert1.webauthnResponse.response.signatureB64u, 'base64url');
      assert.strictEqual(sig.length, c.sigBytes, `${c.name} signature byte length mismatch`);

      const spkiKey = crypto.createPublicKey({
        key: Buffer.from(reg.credentialRecord.publicKeySpkiB64u, 'base64url'),
        format: 'der',
        type: 'spki',
      });
      assert.strictEqual(crypto.verify(null, signed, spkiKey, sig), true, `${c.name} pure ML-DSA verify failed`);

      // SignCount increments monotonically on second assertion
      record.passkeySignCount = assert1.nextSignCount;
      const assert2 = passkeyEngine.signPasskeyAssertion(record, {
        origin: 'https://login.example.com',
        rpId: 'example.com',
        challengeB64u: crypto.randomBytes(32).toString('base64url'),
      });
      assert.strictEqual(assert2.nextSignCount, 2);
    }
  });

  await test('8. Algorithm negotiation order, alg/key mismatch fail-closed & tampered ML-DSA signature rejection', async () => {
    assert.strictEqual(
      passkeyEngine.selectSupportedAlg([{ type: 'public-key', alg: -49 }, { type: 'public-key', alg: -7 }]),
      -49
    );
    assert.strictEqual(
      passkeyEngine.selectSupportedAlg([{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -49 }]),
      -7
    );
    assert.strictEqual(
      passkeyEngine.selectSupportedAlg([{ type: 'public-key', alg: -257 }, { type: 'public-key', alg: -48 }]),
      -48
    );
    assert.strictEqual(passkeyEngine.selectSupportedAlg([]), -7);
    assert.throws(
      () => passkeyEngine.selectSupportedAlg([{ type: 'public-key', alg: -257 }]),
      /No supported WebAuthn algorithm/
    );

    // Mismatch: ES256 private key paired with stored passkeyAlg: -49 must fail closed
    const esReg = passkeyEngine.createPasskeyCredential({
      origin: 'https://example.com',
      rpId: 'example.com',
      challengeB64u: crypto.randomBytes(32).toString('base64url'),
      pubKeyCredParams: [-7],
    });
    assert.throws(
      () =>
        passkeyEngine.signPasskeyAssertion(
          {
            passkeyRpId: esReg.credentialRecord.rpId,
            passkeyCredentialId: esReg.credentialRecord.credentialId,
            passkeyAlg: -49,
            passkeySignCount: 0,
            passkeyPrivateKey: esReg.credentialRecord.privateKeyPem,
          },
          {
            origin: 'https://example.com',
            rpId: 'example.com',
            challengeB64u: crypto.randomBytes(32).toString('base64url'),
          }
        ),
      /algorithm\/key mismatch/
    );

    // Tampered ML-DSA signature must fail verification
    const pqReg = passkeyEngine.createPasskeyCredential({
      origin: 'https://example.com',
      rpId: 'example.com',
      challengeB64u: crypto.randomBytes(32).toString('base64url'),
      pubKeyCredParams: [-49],
    });
    const assertion = passkeyEngine.signPasskeyAssertion(
      {
        passkeyRpId: pqReg.credentialRecord.rpId,
        passkeyCredentialId: pqReg.credentialRecord.credentialId,
        passkeyAlg: -49,
        passkeySignCount: 0,
        passkeyPrivateKey: pqReg.credentialRecord.privateKeyPem,
      },
      {
        origin: 'https://example.com',
        rpId: 'example.com',
        challengeB64u: crypto.randomBytes(32).toString('base64url'),
      }
    );
    const authData = Buffer.from(assertion.webauthnResponse.response.authenticatorDataB64u, 'base64url');
    const clientJson = Buffer.from(assertion.webauthnResponse.response.clientDataJSONB64u, 'base64url');
    const signed = Buffer.concat([authData, crypto.createHash('sha256').update(clientJson).digest()]);
    const tamperedSig = Buffer.from(assertion.webauthnResponse.response.signatureB64u, 'base64url');
    tamperedSig[0] ^= 0xff;
    const spkiKey = crypto.createPublicKey({
      key: Buffer.from(pqReg.credentialRecord.publicKeySpkiB64u, 'base64url'),
      format: 'der',
      type: 'spki',
    });
    assert.strictEqual(crypto.verify(null, signed, spkiKey, tamperedSig), false);
  });

  await test('9. KDBX 4.0 export/import round-trip & post-import assertion for ML-DSA-65 (-49) Passkey', async () => {
    const reg = passkeyEngine.createPasskeyCredential({
      origin: 'https://pqc-vault.example.org',
      rpId: 'example.org',
      rpName: 'Example Org',
      userName: 'sombo-pqc',
      challengeB64u: crypto.randomBytes(32).toString('base64url'),
      pubKeyCredParams: [-49],
    });

    const kdbxBuf = await kdbxService.exportKdbxBuffer(
      [
        {
          id: '88888888-8888-4888-8888-888888888888',
          type: 'passkey',
          title: 'Example Org PQC',
          url: 'https://pqc-vault.example.org',
          passkeyRpId: reg.credentialRecord.rpId,
          passkeyRpName: 'Example Org',
          passkeyCredentialId: reg.credentialRecord.credentialId,
          passkeyUserHandle: reg.credentialRecord.userHandle,
          passkeyUserName: 'sombo-pqc',
          passkeyAlg: -49,
          passkeySignCount: 5,
          passkeyPublicKeySpki: reg.credentialRecord.publicKeySpkiB64u,
          passkeyPrivateKey: reg.credentialRecord.privateKeyPem,
        },
      ],
      'KdbxPqcPasskey!2026',
      { memoryBytes: 1024 * 1024, iterations: 2 }
    );

    const imported = await kdbxService.importKdbxBuffer(kdbxBuf, 'KdbxPqcPasskey!2026');
    assert.strictEqual(imported.count, 1);
    const e = imported.entries[0];
    assert.strictEqual(e.type, 'passkey');
    assert.strictEqual(e.passkeyAlg, -49);
    assert.strictEqual(e.passkeyPublicKeySpki, reg.credentialRecord.publicKeySpkiB64u);
    assert.strictEqual(e.passkeyPrivateKey, reg.credentialRecord.privateKeyPem);
    assert.strictEqual(e.passkeySignCount, 5);

    const signedRes = passkeyEngine.signPasskeyAssertion(e, {
      origin: 'https://pqc-vault.example.org',
      rpId: 'example.org',
      challengeB64u: crypto.randomBytes(32).toString('base64url'),
    });
    assert.strictEqual(signedRes.nextSignCount, 6);

    const authData = Buffer.from(signedRes.webauthnResponse.response.authenticatorDataB64u, 'base64url');
    const clientJson = Buffer.from(signedRes.webauthnResponse.response.clientDataJSONB64u, 'base64url');
    const signed = Buffer.concat([authData, crypto.createHash('sha256').update(clientJson).digest()]);
    const sig = Buffer.from(signedRes.webauthnResponse.response.signatureB64u, 'base64url');
    const spkiKey = crypto.createPublicKey({
      key: Buffer.from(e.passkeyPublicKeySpki, 'base64url'),
      format: 'der',
      type: 'spki',
    });
    assert.strictEqual(crypto.verify(null, signed, spkiKey, sig), true);
  });

  await test('10. Multi-account Passkey approval store & post-approval decryption wiring invariants', async () => {
    const fs = require('fs');
    const path = require('path');

    // Unit tests for single-use bound approval tokens
    const store = passkeyEngine.createPasskeyApprovalStore({ ttlMs: 5000, maxPending: 4 });
    const tok1 = store.issue({
      rpId: 'github.com',
      origin: 'https://github.com',
      candidateId: 'entry-1',
      credentialId: 'cred-1',
    });
    assert.match(tok1, /^[0-9a-f]{64}$/, 'Approval token must be 32-byte hex');
    assert.strictEqual(store.size(), 1);

    // Valid consume succeeds exactly once
    assert.strictEqual(
      store.consume(tok1, { rpId: 'GITHUB.COM', origin: 'https://github.com', credentialId: 'cred-1' }),
      true
    );
    // Replay must fail
    assert.strictEqual(
      store.consume(tok1, { rpId: 'github.com', origin: 'https://github.com', credentialId: 'cred-1' }),
      false
    );

    // Tampered credentialId fails AND burns the token so retry with real credentialId also fails
    const tok2 = store.issue({
      rpId: 'github.com',
      origin: 'https://github.com',
      candidateId: 'entry-2',
      credentialId: 'cred-2',
    });
    assert.strictEqual(
      store.consume(tok2, { rpId: 'github.com', origin: 'https://github.com', credentialId: 'cred-evil' }),
      false
    );
    assert.strictEqual(
      store.consume(tok2, { rpId: 'github.com', origin: 'https://github.com', credentialId: 'cred-2' }),
      false
    );

    // Vault lock clear() invalidates all pending tokens
    const tok3 = store.issue({
      rpId: 'example.com',
      origin: 'https://example.com',
      candidateId: 'entry-3',
      credentialId: 'cred-3',
    });
    store.clear();
    assert.strictEqual(store.size(), 0);
    assert.strictEqual(
      store.consume(tok3, { rpId: 'example.com', origin: 'https://example.com', credentialId: 'cred-3' }),
      false
    );

    // Expired token is rejected
    const shortStore = passkeyEngine.createPasskeyApprovalStore({ ttlMs: -1, maxPending: 4 });
    const expiredTok = shortStore.issue({
      rpId: 'example.com',
      origin: 'https://example.com',
      candidateId: 'entry-exp',
      credentialId: 'cred-exp',
    });
    assert.strictEqual(
      shortStore.consume(expiredTok, { rpId: 'example.com', origin: 'https://example.com', credentialId: 'cred-exp' }),
      false
    );

    // Static invariants across main.js, main/ipc/sshPasskeyIpc.js, preload.js, renderer/app.js
    const mainSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'main.js'), 'utf8');
    const sshPasskeySrc = fs.readFileSync(path.join(__dirname, '..', '..', 'main', 'ipc', 'sshPasskeyIpc.js'), 'utf8');
    const preloadSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'preload.js'), 'utf8');
    const appSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'renderer', 'app.js'), 'utf8');

    assert.ok(preloadSrc.includes("ipcRenderer.invoke('passkey-approve-get'"), 'preload must expose passkey-approve-get');
    assert.ok(sshPasskeySrc.includes("ipcMain.handle('passkey-approve-get'"), 'main/ipc/sshPasskeyIpc.js must handle passkey-approve-get');
    assert.ok(sshPasskeySrc.includes('promptPasskeyAccountChoice'), 'main/ipc/sshPasskeyIpc.js must offer multi-account Passkey chooser');
    assert.ok(mainSrc.includes('passkeyApprovalStore.clear()'), 'main.js must clear pending Passkey approvals on lock');
    assert.ok(sshPasskeySrc.includes('passkeyApprovalStore.consume('), 'main/ipc/sshPasskeyIpc.js must consume bound approval token in passkey-sign-crypto');

    const getReqIdx = appSrc.indexOf('api.onExtPasskeyGetRequest(');
    assert.ok(getReqIdx > 0, 'renderer/app.js must register onExtPasskeyGetRequest');
    const getReqSlice = appSrc.slice(getReqIdx, getReqIdx + 3000);
    const approveIdx = getReqSlice.indexOf('api.passkeyApproveGet(');
    const decryptIdx = getReqSlice.indexOf('memDecrypt(match.passkeyPrivateKey)');
    assert.ok(approveIdx > 0 && decryptIdx > 0, 'renderer must call passkeyApproveGet and memDecrypt');
    assert.ok(
      approveIdx < decryptIdx,
      'renderer must obtain OS approval BEFORE decrypting match.passkeyPrivateKey in RAM'
    );
  });

  console.log(`\nSUMMARY: ${passed} PASSED, ${failed} FAILED`);
  if (failed > 0) process.exit(1);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
