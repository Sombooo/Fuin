<div align="center">

<img src="assets/icon.png" width="80" alt="Fuin Logo" />

# Fuin
**Quietly secure.**

An offline-first password, passkey, SSH key, card, and 2FA manager—no accounts, no telemetry, and no cloud servers.

[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Sombooo/Fuin/badge)](https://scorecard.dev/viewer/?uri=github.com/Sombooo/Fuin)
[![Platform: macOS | Windows](https://img.shields.io/badge/Platform-macOS%20%7C%20Windows-lightgray.svg)](#)
[![Browser: Chrome | Firefox](https://img.shields.io/badge/Extensions-Chrome%20%7C%20Firefox-5a9a6e.svg)](./browser-extension/README.md)
[![Companion: Fuin Mobile](https://img.shields.io/badge/Mobile-Android-366347.svg)](https://github.com/Sombooo/FuinMobile)
[![Support: Buy Me A Coffee](https://img.shields.io/badge/Support-Buy_Me_A_Coffee-c88040.svg)](https://fuindev.lemonsqueezy.com/checkout/buy/c898c753-098b-4c0b-a721-77332db06bdc)

</div>

<br />

## An Honest Note

I built **Fuin** with the help of **AI coding tools**. There’s no big backstory—I simply wanted to build it, so I did. I’ve been working on it for a long time and I’m not going to stop.

I’m a solo builder, not a security company. I use and test Fuin every day, **but** no software is bug-free and Fuin hasn’t had an external third-party audit yet. Also, prebuilt installers aren’t code-signed for now, so macOS/Windows may show an "unrecognized developer" warning unless you build from source. Please don’t move your entire digital life over on day one—keep your current manager while testing. If something doesn’t work as expected, I’m genuinely sorry—let me know and I’ll do my best to fix it right away.

<br />

<table>
  <tr>
    <td align="center" width="50%">
      <img src="assets/screenshots/desktop-lock-dark.png" alt="Fuin Lock Screen (Zen Dark)" />
      <sub><b>Lock Screen (Zen Dark)</b></sub>
    </td>
    <td align="center" width="50%">
      <img src="assets/screenshots/desktop-vault-dark.png" alt="Fuin Vault (Zen Dark)" />
      <sub><b>Vault — Logins, Cards &amp; Secure Notes</b></sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="assets/screenshots/desktop-vault-light.png" alt="Fuin Vault (Warm Paper)" />
      <sub><b>Warm Paper Theme</b></sub>
    </td>
    <td align="center" width="50%">
      <img src="assets/screenshots/desktop-security-info.png" alt="Fuin Security Overview" />
      <sub><b>Security Overview</b></sub>
    </td>
  </tr>
</table>

---

## How It Works & Features

- **100% Local Vault:** Your vault lives as a single encrypted file on your machine. No accounts, no subscriptions, no background sync servers.
- **Logins, 2FA, Cards, Notes, Passkeys & SSH Keys:** Manage everyday logins, TOTP codes, payment cards, secure notes, WebAuthn passkeys, and local SSH keys (built-in SSH agent) with `#tags`, custom fields, and password history.
- **Direct Phone Sync (LAN P2P):** Pair once with **[Fuin Mobile](https://github.com/Sombooo/FuinMobile)** (Android) via QR code, then sync edits both ways directly over your local Wi-Fi or hotspot.
- **Browser Extensions:** Companion extensions for **[Chrome / Brave / Edge](https://chromewebstore.google.com/detail/fuin-%E2%80%94-password-autofill/fnnfdonpocachpdjkdjpgpmodjnahpbh)** and **[Firefox](https://addons.mozilla.org/en-US/firefox/addon/fuin-password-autofill/)** communicate strictly with Desktop over local native OS messaging—no external network requests, no silent background autofill ([setup guide](./browser-extension/README.md)).
- **Health Check & Recovery:** Offline password generator, local weak/reused password audit, opt-in HaveIBeenPwned k-Anonymity check, and a local emergency recovery key.
- **No Lock-In:** Bidirectional **KeePass (`.kdbx` 4.0)**, encrypted `.fuin` backups, imports from **Bitwarden**, **Proton Pass**, **1Password**, **LastPass**, and **Chrome CSV**, plus standalone decrypt tools (`scripts/fuin-decrypt.js` & `scripts/fuin-decrypt.py`).
- **Comfort:** **Zen Dark** and **Warm Paper** themes, Turkish & English UI, and **Touch ID** unlock on macOS.

---

## Fuin Mobile (Android)

Want the same offline vault on your phone? Check out **[Fuin Mobile](https://github.com/Sombooo/FuinMobile)** — the native Flutter Android companion app with native Autofill, 2FA QR scanning, and direct local Wi-Fi sync with Desktop.

---

## Technical Details

- **KDF & Vault Encryption:** **Argon2id** (`128 MiB`, `4` iterations) derives keys for **AES-256-GCM** encrypted vaults (`fuin.enc` / `.fuin`) with fresh CSPRNG salts/nonces and atomic file replacement (`.bak` snapshots).
- **Dual-Key & LAN P2P Transport:** Separate `VaultKey` + `SyncKey`. Ephemeral local HTTP sync listener (max `120s`, private `RFC1918` / link-local peers only, `Origin`-blocked) with **XChaCha20-Poly1305** AEAD and replay/reflection protection.
- **Memory & OS Isolation:** Main-process key buffers use `sodium-native` (`sodium_malloc` guarded pages, `mprotect`, `sodium_memzero`); renderer secrets are encrypted under an ephemeral WebCrypto key; clipboard auto-clears after `30s`; Electron runs with `sandbox: true`, `contextIsolation: true`, `nodeIntegration: false`, strict CSP, and `setContentProtection(true)`.
- **Local Extension Bridge:** Owner-only UNIX socket / Windows named pipe (`0o700`/`0o600`), symlink checks (`lstatSync`), HMAC auth, and rate limiting.
- **Passkeys & SSH Agent:** Local `ES256`, `EdDSA`, and `ML-DSA` (`RFC 9964`) passkeys; guarded `Ed25519` / `ECDSA P-256` SSH agent (`~/.fuin/ssh-agent.sock` / Windows named pipe) with per-sign OS confirmation.
- **Post-Quantum & Release Integrity:** Zero RSA; 256-bit symmetric cryptography throughout; fail-closed hybrid **Ed25519 + ML-DSA-65** (`NIST FIPS 204`) release signature verification (`services/releaseSignature.js`).

Docs: [`SECURITY.md`](./SECURITY.md) · [`PRIVACY.md`](./PRIVACY.md) · [`THREAT_MODEL.md`](./THREAT_MODEL.md) · [`docs/SECURITY_MODEL.md`](./docs/SECURITY_MODEL.md) · [`docs/VAULT_FORMAT.md`](./docs/VAULT_FORMAT.md) · [`VERIFYING_RELEASES.md`](./VERIFYING_RELEASES.md) · [`CONTRIBUTING.md`](./CONTRIBUTING.md)

### Build from Source

```bash
npm install
npm test
npm start

# Package installers (macOS .dmg / Windows .exe)
npm run build-mac
npm run build-win
```

---

## Support & Feedback

Fuin is free, open-source software under **AGPLv3**. If you find a bug or see something that can be safer, opening an issue or PR helps a lot. And if you’d like to support the project with a coffee, you can do that below.

Wishing you all happy days — stay hydrated!

[![Support via Lemon Squeezy](https://img.shields.io/badge/Support_Fuin-Buy_Me_A_Coffee-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=black)](https://fuindev.lemonsqueezy.com/checkout/buy/c898c753-098b-4c0b-a721-77332db06bdc)
