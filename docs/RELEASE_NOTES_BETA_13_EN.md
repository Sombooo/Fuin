# Fuin 1.0.0-Beta.13 — Release Notes

> **"Proton Pass CSV & JSON Import, Security Hardening & Proton Mail Autofill"**  
> *Version:* `1.0.0-beta.13`  
> *Release Date:* December 2026  
> *Architecture Standard:* Zero Cloud, Offline-First, P2P Sync  

---

## 🌟 What's New in Beta 13

Adds full Proton Pass CSV and JSON (`vaults`) export support, pre-launch core/extension/LAN security hardening, Proton Mail Android autofill package matching, and a quiet Support Fuin card in Settings.

---

## 🛡️ Key Changes & Improvements

1. **Proton Pass CSV & JSON Import Support (`detector.js`, `csvImporter.js`, `jsonImporter.js`):**
   - Fixed the issue where Proton Pass CSV exports dropped email logins when the `username` column was empty; empty `username` fields now fall back to `email`, and distinct secondary emails are preserved in notes.
   - Maps Proton `vault` names to Fuin categories, extracts primary URLs from multi-URL cells, imports secure notes, and adds full Proton Pass JSON (`data.json` `login`, `note`, `creditCard`) parsing with prototype pollution guards.

2. **Core Security & LAN Sync Hardening (`main.js`, `sync-lan.js`):**
   - Enforces canonical 48-character hex nonces and finite ±120s timestamps on LAN `/pair` and `/sync` requests, and blocks paired-device revocation while the vault is locked.
   - Adds dual-file atomic `.stage` rollback for `fuin.recovery` / `fuin.master.enc`, constant-time SHA-256 managed clipboard clearing on lock/quit, and a 60s inactivity timeout in the updater.

3. **Browser Extension & Native Host Hardening (`browser-extension/`, `native-host/`):**
   - Restricts extension tab messaging to `frameId: 0`, filters invisible/transparent (`opacity <= 0.05`) and `overflow: hidden` trap inputs, and expands multi-tenant subdomain isolation.
   - Hardens Native Host wrapper scripts against path injection and symlinks with strict `0o600`/`0o700` permissions and bounded `Buffer.concat` frame reads.

4. **Settings & TOTP Engine:**
   - Adds SHA-256 and SHA-512 algorithm resolution to the TOTP engine.
   - Adds a calm, Warm Dark / Warm Paper "Support Fuin" card at the bottom of Settings.

---

## 🐞 Bug Fixes
- Fixed missing login identifiers on ~80–90% of Proton Pass CSV imports where only the `email` column was populated.
- Fixed potential update download stalls on stream errors or dropped connections.
- Prevented autofill focus targeting on off-screen or zero-opacity hidden inputs.

## ⚠️ Known Issues
- Prebuilt macOS and Windows installers are not signed with commercial Apple Developer ID or Windows Authenticode certificates yet, so Gatekeeper or SmartScreen warnings may appear unless you build from source.

## ⬆️ Upgrading
- Did the vault format change? No, existing `.enc` vaults remain fully compatible.
- Is an extension update required? Recommended (`1.0.4`, rebuilt extension ZIPs include the latest DOM/frame isolation hardening).

---

## 📦 Verification

```bash
# macOS / Linux
sha256sum -c SHA256SUMS.txt

# macOS single file check
shasum -a 256 Fuin-1.0.0-beta.13-arm64.dmg
```
