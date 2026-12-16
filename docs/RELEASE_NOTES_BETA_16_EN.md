# Fuin 1.0.0-Beta.16 — Release Notes

> **"Security Hardening, Touch ID & Clipboard Fixes, and Enterprise Test Architecture"**  
> *Version:* `1.0.0-beta.16`  
> *Release Date:* December 2026  
> *Architecture Standard:* Zero Cloud, Offline-First, P2P Sync  

---

## 🌟 What's New in Beta 16

Hardens Touch ID Keychain detection and fixes Recovery Key paste/reprompt clipboard flows, refines Turkish uppercase localization and Lock button icon spacing, and introduces domain-based test architecture, deterministic parser fuzzing, and two-tier security CI.

---

## 🛡️ Key Changes & Improvements

1. **Touch ID Keychain Resilience, Recovery Key Paste & Reprompt Clipboard Flow (`main.js`, `renderer/app.js`):**
   - Prevented Touch ID Keychain state from being prematurely cleared when `mainWindow` is temporarily absent or recreating.
   - Added reliable context-menu / shortcut paste handling in Forgot Password & Recovery Key fields and stabilized clipboard writes after master-password reprompt verification.

2. **Domain-Based Test Suite, Parser Fuzzing & Two-Tier Security CI (`tests/`, `.github/workflows/`):**
   - Reorganized 40 Desktop test suites into `tests/<domain>/` (`crypto`, `storage`, `sync`, `importers`, `extensions`, `security`, `ui`) with `--fast`, `--fuzz`, and `--domain=` runner modes.
   - Added deterministic `tests/fuzz/test_parsers_fuzz.js` coverage across CSV/JSON/Detector, KDBX 4.0, TOTP, and Sync V2 parsers.
   - Pinned all GitHub Actions jobs to 40-char commit SHAs (PR Gate + Nightly Fuzzing & CodeQL SAST) and updated `THREAT_MODEL.md` to reflect pinned Hybrid Ed25519 + ML-DSA-65 keys.

3. **Turkish `İ`/`I` Uppercase Fixes & Sidebar Lock Button Spacing (`renderer/style.css`, `renderer/i18n.js`):**
   - Fixed Turkish locale `İ`/`I` capitalization inconsistencies in headings and labels.
   - Added `8px` icon-to-label gap and flex icon alignment to `.btn-lock-side` to match `.btn-sync-side`.

---

## 🐞 Bug Fixes
- Fixed edge case where Touch ID Keychain registration could be wiped when `mainWindow` was missing.
- Fixed Recovery Key paste context-menu / clipboard behavior and master-password-reprompted copy handling.
- Fixed Turkish `İ` / `I` uppercasing artifacts in Settings and UI chrome.
- Fixed missing spacing between the padlock icon and label in the Desktop sidebar Lock button.

## ⚠️ Known Issues
- Prebuilt macOS and Windows installers are not yet signed with commercial Apple Developer ID or Windows Authenticode certificates, so Gatekeeper or SmartScreen warnings may appear; download integrity is cryptographically verified via in-app **Hybrid Ed25519 + ML-DSA-65** signatures.

## ⬆️ Upgrading
- Did the vault format change? Fully backwards-compatible; existing `.enc` vaults and backups open seamlessly.
- Is an extension update required? No (`1.0.5` remains current).

---

## 📦 Verification

```bash
# 1. SHA-256 checksum verification (macOS / Linux)
sha256sum -c SHA256SUMS.txt

# 2. Hybrid Ed25519 + ML-DSA-65 signature verification (from repo)
npm run release:verify

# macOS single file SHA-256 check
shasum -a 256 Fuin-1.0.0-beta.16-arm64.dmg
```
