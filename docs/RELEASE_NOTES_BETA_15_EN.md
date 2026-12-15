# Fuin 1.0.0-Beta.15 — Release Notes

> **"Atelier 3-Pane Desktop UI, Mobile-Harmonized Lock Screen & Smarter LAN Sync"**  
> *Version:* `1.0.0-beta.15`  
> *Release Date:* December 2026  
> *Architecture Standard:* Zero Cloud, Offline-First, P2P Sync  

---

## 🌟 What's New in Beta 15

Brings the **Warm Dark / Paper** visual language from Fuin Mobile (`v1.0.0-beta.15`) to Desktop with the **Atelier 3-pane** workspace, a harmonized Lock Screen, type-aware LAN P2P sync deduplication, and refined modal & Settings hierarchy.

---

## 🛡️ Key Changes & Improvements

1. **Atelier 3-Pane Workspace & Mobile-Harmonized Lock Screen (`renderer/atelier-layout.css`, `renderer/style.css`):**
   - Harmonized Sidebar, Entry List, and Detail Inspector panes on an `8pt / 4pt` spacing scale, unified `6px / 8px` radii, and disciplined **Geist Sans** (UI chrome/prose) + **Geist Mono** (secrets/codes/counters) typography.
   - Aligned the Desktop Lock Screen with Mobile's `LockScreen`: `42×42` hexagon emblem, monospace `QUIETLY SECURE` subtitle, `44px` height input & primary button, natural-case **Unlock / Kilidi Aç** button label, and borderless (`border: none`) Touch ID trigger.
   - Improved WCAG AA contrast tokens and nested card/control surface separation in Settings.

2. **Type-Aware LAN P2P Sync Deduplication (`sync-lan.js`, `renderer/app.js`):**
   - Enforces explicit per-type deduplication keys for logins, cards, secure notes, SSH keys, and Passkeys during bidirectional Desktop ↔ Mobile sync, preventing duplicate entries without affecting tombstone deletions.

3. **Modal Ergonomics, Recovery Split Footer & Accessibility (`renderer/index.html`, `renderer/modules/atelierInspector.js`):**
   - Placed **Download Emergency Kit (.html)** and **Saved, Close** buttons side by side in `#recoveryOverlay` using a 2-column `.modal-footer-split` grid.
   - Upgraded modals to fixed header/footer flex containers with scrollable bodies, GPU-only motion, and stronger `:focus-visible` / `prefers-reduced-motion` support.

---

## 🐞 Bug Fixes
- Restricted login-style deduplication in `onLanSyncApplied` explicitly to `login` entries while preserving dedicated keys for other entry types.
- Cleaned up undefined CSS variables and hardcoded dark-theme overrides in What's New cards.
- Restored text selection (`user-select: text`) and multi-line wrapping (`white-space: pre-wrap`) for inspected vault fields and notes.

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
shasum -a 256 Fuin-1.0.0-beta.15-arm64.dmg
```
