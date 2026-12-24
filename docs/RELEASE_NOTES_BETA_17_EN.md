# Fuin 1.0.0-Beta.17 — Release Notes

> **"SLSA/SBOM Release Pipeline, Electron Fuses, Native Zstd Sync V2 & Autofill Hardening"**  
> *Version:* `1.0.0-beta.17`  
> *Release Date:* December 2026  
> *Architecture Standard:* Zero Cloud, Offline-First, P2P Sync  

---

## 🌟 What's New in Beta 17

Hardens runtime isolation with Electron Fuses and modular `main/` IPC architecture, switches Sync V2 to native `libzstd` compression, strengthens domain normalization and browser extension autofill (`v1.0.6`), and ships automated SLSA Build Provenance, CycloneDX/SPDX SBOMs, OpenSSF Scorecard, and a standalone Python KAT verifier.

---

## 🛡️ Key Changes & Improvements

1. **Electron Fuses, Modular `main/` & SLSA/SBOM Release Pipeline (`build/afterPack.js`, `main/`, `.github/workflows/`):**
   - Enabled Electron Fuses runtime hardening and refactored `main.js` into modular `main/` and `main/ipc/*` modules.
   - Pinned `plist` to `5.2.2` via `package.json` `overrides` to resolve the build-time `GHSA-rwwr-mcmf-whxp` advisory (`npm audit --omit=dev`: `0` vulnerabilities).
   - Added automated **SLSA Build Provenance**, **CycloneDX 1.5 / SPDX 2.3 SBOM** generation, **OpenSSF Scorecard** tracking, and the standalone **`scripts/fuin-decrypt.py --self-test`** RFC/NIST verifier.

2. **Native `libzstd` Sync V2 & Deterministic Backup Ordering (`sync-v2-payload.js`, `main/vaultStorage.js`):**
   - Switched Sync V2 compression/decompression from pure-JS `zstdify` to native `zlib` `libzstd` with detached buffer cloning before zeroization.
   - Made vault backup ordering deterministic.

3. **Domain Isolation, Extension `v1.0.6` & Simplified Docs (`renderer/app.js`, `browser-extension/`, `README.md`):**
   - Hardened desktop `normalizeDomain` to reject `androidapp://` schemes and strip `user:pass@` prefixes.
   - Updated the browser extension (`1.0.6`) to reset stale `_pendingDirectFillEntryId` when no fillable form field exists.
   - Simplified `README.md`, `CONTRIBUTING.md`, and standardized Warm Dark / Warm Paper naming across docs.

---

## 🐞 Bug Fixes
- Fixed intermittent level-3 Zstd frame corruption caused by pure-JS `zstdify` in Sync V2 by preferring native `libzstd`.
- Resolved `GHSA-rwwr-mcmf-whxp` (`plist < 5.0.1`) in the build toolchain via `plist@5.2.2` override.
- Fixed stale direct-fill entry ID lingering when no fillable form field is found (`browser-extension` `1.0.6`).
- Normalized `cryptography` `InvalidTag` exceptions to `ValueError` in `scripts/fuin-decrypt.py`.
- Removed the broken `AGENTS.md` link from `CONTRIBUTING.md`.

## ⚠️ Known Issues
- Prebuilt macOS and Windows installers are not yet signed with commercial Apple Developer ID or Windows Authenticode certificates, so Gatekeeper or SmartScreen warnings may appear; download integrity is cryptographically verified via **Hybrid Ed25519 + ML-DSA-65** signatures, **SLSA Build Provenance**, and **CycloneDX SBOMs**.

## ⬆️ Upgrading
- Did the vault format change? Fully backwards-compatible; existing `.enc` vaults and backups open seamlessly.
- Is an extension update required? Recommended (`1.0.6`).

---

## 📦 Verification

```bash
# 1. SHA-256 checksum verification (macOS / Linux)
sha256sum -c SHA256SUMS.txt

# 2. Hybrid Ed25519 + ML-DSA-65 signature verification (from repo)
npm run release:verify

# 3. SLSA Build Provenance verification (GitHub CLI)
gh attestation verify Fuin-1.0.0-beta.17-arm64.dmg --repo Sombooo/Fuin

# macOS single file SHA-256 check
shasum -a 256 Fuin-1.0.0-beta.17-arm64.dmg
```
