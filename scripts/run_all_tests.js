#!/usr/bin/env node
'use strict';

/**
 * FUIN - Domain-Organized Unified Test Runner
 * Supports:
 *   node scripts/run_all_tests.js              (all 40 domain suites)
 *   node scripts/run_all_tests.js --fast       (fast PR/dev smoke gate across all domains)
 *   node scripts/run_all_tests.js --fuzz       (deterministic parser fuzzing suite)
 *   node scripts/run_all_tests.js --domain=ui  (run a single domain folder)
 */

const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');

const DOMAIN_SUITES = [
  // crypto
  { domain: 'crypto', file: 'tests/crypto/test_cryptographic_standards_and_kat.js', fast: true },
  { domain: 'crypto', file: 'tests/crypto/test_password_generator.js', fast: true },
  { domain: 'crypto', file: 'tests/crypto/test_totp_engine.js', fast: true },
  { domain: 'crypto', file: 'tests/crypto/test_memory_and_custom_fields.js', fast: true },
  { domain: 'crypto', file: 'tests/crypto/test_kdbx_and_vault_format.js', fast: false },
  { domain: 'crypto', file: 'tests/crypto/test_keyfile_and_kdbx_keyx.js', fast: true },
  { domain: 'crypto', file: 'tests/crypto/test_encrypted_attachments.js', fast: true },
  { domain: 'crypto', file: 'tests/crypto/test_rfc_nist_kat_and_python_interop.js', fast: false },

  // storage
  { domain: 'storage', file: 'tests/storage/test_vault_wal_durability.js', fast: true },
  { domain: 'storage', file: 'tests/storage/test_recovery_atomicity.js', fast: false },
  { domain: 'storage', file: 'tests/storage/test_atomic_storage_and_kdf_portability.js', fast: false },
  { domain: 'storage', file: 'tests/storage/test_change_master_password.js', fast: false },

  // sync
  { domain: 'sync', file: 'tests/sync/test_sync_lan_pairing.js', fast: false },
  { domain: 'sync', file: 'tests/sync/test_sync_lan_merge.js', fast: true },
  { domain: 'sync', file: 'tests/sync/test_sync_roundtrip.js', fast: false },
  { domain: 'sync', file: 'tests/sync/test_sync_v2_phase1.js', fast: true },
  { domain: 'sync', file: 'tests/sync/test_sync_v2_phase2.js', fast: false },
  { domain: 'sync', file: 'tests/sync/test_sync_v2_phase3.js', fast: true },
  { domain: 'sync', file: 'tests/sync/test_sync_v2_phase4.js', fast: true },

  // importers
  { domain: 'importers', file: 'tests/importers/test_importers.js', fast: true },
  { domain: 'importers', file: 'tests/importers/test_importers_adversarial.js', fast: true },
  { domain: 'importers', file: 'tests/importers/test_onepux_and_apple_importers.js', fast: true },

  // extensions & host integrations
  { domain: 'extensions', file: 'tests/extensions/test_autofill_heuristics_and_shortcuts.js', fast: true },
  { domain: 'extensions', file: 'tests/extensions/test_browser_extension_security_deep.js', fast: true },
  { domain: 'extensions', file: 'tests/extensions/test_browser_extension_remediations.js', fast: true },
  { domain: 'extensions', file: 'tests/extensions/test_native_host_and_storage.js', fast: true },
  { domain: 'extensions', file: 'tests/extensions/test_native_host_rust_binary.js', fast: true },
  { domain: 'extensions', file: 'tests/extensions/test_ssh_agent.js', fast: false },
  { domain: 'extensions', file: 'tests/extensions/test_passkey_webauthn.js', fast: true },

  // security & audit suites
  { domain: 'security', file: 'tests/security/test_ipc_lockout_and_lan_adversarial.js', fast: true },
  { domain: 'security', file: 'tests/security/test_electron_process_and_crypto_invariants.js', fast: true },
  { domain: 'security', file: 'tests/security/test_sync_merge_and_unicode_hardening.js', fast: true },
  { domain: 'security', file: 'tests/security/test_local_isolation_hardening.js', fast: true },
  { domain: 'security', file: 'tests/security/test_security_audit_desktop_core.js', fast: false },
  { domain: 'security', file: 'tests/security/test_prelaunch_audit_remediations.js', fast: true },
  { domain: 'security', file: 'tests/security/test_threat_model_hardenings.js', fast: false },
  { domain: 'security', file: 'tests/security/test_phase3_1_remediation.js', fast: false },
  { domain: 'security', file: 'tests/security/test_remediation_suite.js', fast: true },
  { domain: 'security', file: 'tests/security/test_snapshot_native_host_and_reveal.js', fast: true },
  { domain: 'security', file: 'tests/security/test_domain_isolation_and_extension_remediations.js', fast: true },
  { domain: 'security', file: 'tests/security/test_electron_fuses_and_modular_main.js', fast: true },
  { domain: 'security', file: 'tests/security/test_touchid_error_handling.js', fast: true },
  { domain: 'security', file: 'tests/security/test_vault_v2_and_zero_renderer_master.js', fast: true },
  { domain: 'security', file: 'tests/security/test_dom_xss_hardening.js', fast: true },

  // ui & resilience
  { domain: 'ui', file: 'tests/ui/test_reprompt_history_and_emergency_kit.js', fast: true },
  { domain: 'ui', file: 'tests/ui/test_sync_modal_ui_and_tokens.js', fast: true },
  { domain: 'ui', file: 'tests/ui/test_whats_new_changelog.js', fast: true },
  { domain: 'ui', file: 'tests/ui/test_updater_sha256.js', fast: true },
  { domain: 'ui', file: 'tests/ui/test_pc_resilience_and_ux_regressions.js', fast: true },
];

const FUZZ_SUITES = [
  { domain: 'fuzz', file: 'tests/fuzz/test_parsers_fuzz.js', fast: false },
];

const args = process.argv.slice(2);
const isFast = args.includes('--fast');
const isFuzz = args.includes('--fuzz');
const domainArg = args.find(a => a.startsWith('--domain='));
const targetDomain = domainArg ? domainArg.slice('--domain='.length).trim() : null;

let selected = isFuzz ? FUZZ_SUITES : DOMAIN_SUITES;
if (isFast && !isFuzz) {
  selected = selected.filter(s => s.fast);
}
if (targetDomain) {
  selected = [...DOMAIN_SUITES, ...FUZZ_SUITES].filter(s => s.domain === targetDomain);
}

if (selected.length === 0) {
  console.error(`No suites matched filters (fast=${isFast}, fuzz=${isFuzz}, domain=${targetDomain}).`);
  process.exit(1);
}

const modeLabel = isFuzz ? 'FUZZING GATE' : (isFast ? 'FAST PR SMOKE GATE' : (targetDomain ? `DOMAIN: ${targetDomain.toUpperCase()}` : 'EXHAUSTIVE SUITE VERIFICATION'));
let totalPassedSuites = 0;
const failedSuites = [];

console.log('═══════════════════════════════════════════════════════════════════');
console.log(`FUIN TEST RUNNER: ${modeLabel}`);
console.log('═══════════════════════════════════════════════════════════════════\n');

for (const suite of selected) {
  const filePath = path.join(ROOT, suite.file);
  if (!fs.existsSync(filePath)) {
    console.error(`[FAIL] Missing test file: ${suite.file}`);
    failedSuites.push(suite.file);
    continue;
  }

  process.stdout.write(`► [${suite.domain}] ${path.basename(suite.file)}... `);
  const start = Date.now();
  const res = spawnSync(process.execPath, [filePath], {
    cwd: ROOT,
    stdio: 'pipe',
    encoding: 'utf8'
  });
  const duration = Date.now() - start;

  if (res.status === 0) {
    console.log(`✓ PASS (${duration}ms)`);
    totalPassedSuites++;
  } else {
    console.log(`✗ FAIL (${duration}ms)`);
    console.error(`\n--- [Output from ${suite.file}] ---`);
    if (res.stdout) console.error(res.stdout);
    if (res.stderr) console.error(res.stderr);
    console.error('--------------------------------\n');
    failedSuites.push(suite.file);
  }
}

console.log('\n═══════════════════════════════════════════════════════════════════');
console.log(`TOTAL SUITES: ${selected.length} | PASSED: ${totalPassedSuites} | FAILED: ${failedSuites.length}`);
console.log('═══════════════════════════════════════════════════════════════════');

if (failedSuites.length > 0) {
  console.error(`\nFailed suites: ${failedSuites.join(', ')}`);
  process.exit(1);
} else {
  console.log('\nAll suites passed cleanly. Zero regressions detected.');
  process.exit(0);
}
