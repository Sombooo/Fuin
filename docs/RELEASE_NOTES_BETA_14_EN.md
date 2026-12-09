# Fuin 1.0.0-Beta.14 — Release Notes

> **"WebAuthn Passkeys, Post-Quantum Hybrid Signatures, SSH Agent & KDBX 4.0"**  
> *Version:* `1.0.0-beta.14`  
> *Release Date:* December 2026  
> *Architecture Standard:* Zero Cloud, Offline-First, P2P Sync  

---

## 🌟 What's New in Beta 14

Introduces 100% offline WebAuthn/FIDO2 Passkeys on Desktop and Android 14+ (`ES256`, `EdDSA`, and RFC 9964 `ML-DSA`), a built-in local SSH Agent, bidirectional KeePass KDBX 4.0 import/export, `libsodium` memory wiping, custom fields & tags, and mandatory **Hybrid Ed25519 + ML-DSA-65 (NIST FIPS 204)** release signature enforcement.

---

## 🛡️ Key Changes & Improvements

1. **Offline WebAuthn / FIDO2 Passkeys (`services/passkeyEngine.js`, `browser-extension/passkey-bridge.js`, Android `CredentialProviderService`):**
   - Full offline Passkey registration and authentication via the browser extension (`v1.0.5`) and Android 14+ system Credential Manager.
   - Supports `ES256 (-7)`, `EdDSA (-8)`, and future-ready RFC 9964 Post-Quantum `ML-DSA-44 / 65 / 87` (`-48`, `-49`, `-50`).
   - Adds a native multi-account Passkey chooser on Desktop; private keys stay encrypted in renderer RAM until OS/Touch ID approval succeeds and are signed using a single-use bound approval token.
   - Synchronizes Passkeys and monotonic `signCount` counters across Desktop ↔ Mobile over offline LAN P2P sync.

2. **Mandatory Hybrid Post-Quantum Release Signing (`services/releaseSignature.js`, `scripts/sign_release.js`):**
   - Enforces fail-closed verification of `SHA256SUMS.txt.sig` against pinned **Ed25519 + ML-DSA-65 (FIPS 204)** public keys (`releaseSigEnforced: true`).
   - Unsigned, downgraded, or tampered updates are rejected before installation.
   - Mobile in-app self-updater now enforces mandatory SHA-256 (`APK_SHA256_REQUIRED`) and full anti-TOCTOU SHA-256 re-verification before launching PackageInstaller.

3. **Local SSH Agent, Ed25519 Keygen & KDBX 4.0 Portability:**
   - Adds a local Unix-socket (`0o600`) SSH Agent with per-sign OS approval on Desktop (`main/sshAgent.js`).
   - Adds Ed25519 SSH key generation and OpenSSH fingerprint parsing on both Desktop and Mobile.
   - Adds bidirectional KeePass `KDBX 4.0` (`Argon2id` + `ChaCha20` / `AES-256`) import/export (including Passkeys, SSH keys, custom fields, and tags) plus the standalone open-source decrypt tool (`scripts/fuin-decrypt.js` & `docs/VAULT_FORMAT.md`).

4. **Memory Hardening, Threat Model & Dependency Hygiene:**
   - Uses `services/secureMemory.js` (`sodium-native`) for deterministic RAM zeroization and adds hidden custom fields and tags.
   - Routes extension TOTP auto-copy through Desktop `copy-secure` (30s SHA-256 managed wipe) instead of the page's clipboard API.
   - Publishes `THREAT_MODEL.md`, pins CI actions to 40-hex commit SHAs, and reaches **0 production vulnerabilities** in `npm audit --omit=dev`.

---

## 🐞 Bug Fixes
- Validated malformed `expectedSha256` inputs fail-fast before making any network request in `download-update`.
- Fixed Android 14–17 Credential Manager `onBeginCreateCredentialRequest` compatibility and added an in-place upgrade hint in Settings `(i)`.
- Improved Mobile Settings contrast, compact `(i)` info popovers, and modal input alignment.

## ⚠️ Known Issues
- Prebuilt macOS and Windows installers are not yet signed with commercial Apple Developer ID or Windows Authenticode certificates, so Gatekeeper or SmartScreen warnings may appear; however, download integrity is now cryptographically enforced via in-app **Hybrid Ed25519 + ML-DSA-65** signatures.

## ⬆️ Upgrading
- Did the vault format change? Fully backwards-compatible; new entry types (`passkey`, `ssh_key`, `customFields`, `tags`) work seamlessly inside existing `.enc` vaults.
- Is an extension update required? **Yes (`1.0.5`)** — update to the rebuilt extension ZIP for the WebAuthn Passkey bridge (`passkey-bridge.js`) and Desktop-routed TOTP auto-copy.

---

## 📦 Verification

```bash
# 1. SHA-256 checksum verification (macOS / Linux)
sha256sum -c SHA256SUMS.txt

# 2. Hybrid Ed25519 + ML-DSA-65 signature verification (from repo)
npm run release:verify

# macOS single file SHA-256 check
shasum -a 256 Fuin-1.0.0-beta.14-arm64.dmg
```
