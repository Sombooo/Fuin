<div align="center">

<img src="assets/icon.png" width="80" alt="Fuin Logo" />

# Fuin
**Quietly secure.**

An offline-first password, passkey, SSH key, card, and 2FA manager I built for my own devices—with no accounts, no telemetry, and no cloud servers.

[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Platform: macOS | Windows | Linux](https://img.shields.io/badge/Platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgray.svg)](#)
[![Browser: Chrome | Firefox](https://img.shields.io/badge/Extensions-Chrome%20%7C%20Firefox-5a9a6e.svg)](#browser-extensions-chrome--firefox)
[![Companion: Fuin Mobile](https://img.shields.io/badge/Mobile-Android-366347.svg)](https://github.com/Sombooo/FuinMobile)
[![Support: Buy Me A Coffee](https://img.shields.io/badge/Support-Buy_Me_A_Coffee-c88040.svg)](https://fuindev.lemonsqueezy.com/checkout/buy/c898c753-098b-4c0b-a721-77332db06bdc)

</div>

<br />

## An Honest Note Before You Start

I built **Fuin** with the help of **AI coding tools** because I wanted a calm, private place to keep my logins and 2FA codes on my own hardware instead of paying for—or trusting—cloud servers.

I'm a solo builder, not a big security vendor. I've put a lot of care into testing and hardening the app, and I use it myself every day, **but** no software is bug-free and Fuin hasn't been through an external third-party audit yet. Also, because Apple and Windows code-signing certificates are expensive, the prebuilt installers aren't officially signed for now—so your OS may show an "unrecognized developer" warning unless you build from source.

If you decide to try it out, inspect the code, or break something and report it, I genuinely appreciate it.

<br />

<table>
  <tr>
    <td align="center" width="50%">
      <img src="assets/screenshots/desktop-lock-dark.png" alt="Fuin Lock Screen (Zen Dark)" />
      <sub><b>Lock Screen (Zen Dark)</b></sub>
    </td>
    <td align="center" width="50%">
      <img src="assets/screenshots/desktop-vault-dark.png" alt="Fuin Vault (Zen Dark)" />
      <sub><b>Vault — Logins, Cards & Secure Notes</b></sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="assets/screenshots/desktop-vault-light.png" alt="Fuin Vault (Warm Paper)" />
      <sub><b>Warm Paper Theme</b></sub>
    </td>
    <td align="center" width="50%">
      <img src="assets/screenshots/desktop-security-info.png" alt="Fuin Security Overview" />
      <sub><b>Under the Hood — Security Overview</b></sub>
    </td>
  </tr>
</table>

---

## What It Does

- **Logins, Passkeys, SSH Keys, Cards & Secure Notes:** Store website credentials, passkeys, SSH keys, payment cards (with formatting and brand recognition), and private notes in one calm interface—with custom fields (including RAM-encrypted hidden secrets), `#tag` filtering, and password history.
- **Passkeys (WebAuthn / FIDO2):** Store local `ES256`, `EdDSA`, and post-quantum `ML-DSA` (`RFC 9964`) passkeys in your vault and respond to `navigator.credentials` prompts via the Chrome and Firefox extensions with per-request approval—falling back smoothly to your browser or OS authenticator if Fuin is locked or you decline.
- **Built-in SSH Agent:** Keep `Ed25519` and `ECDSA P-256` keys in guarded memory and serve them over `~/.fuin/ssh-agent.sock` (or a local Windows named pipe) with per-sign Touch ID / OS confirmation for SSH logins and Git commit signing.
- **Direct Phone Sync (No Cloud):** Pair **[Fuin Mobile](https://github.com/Sombooo/FuinMobile)** once via QR code. When you tap sync, Desktop opens a temporary local listener for up to 120 seconds over your home Wi-Fi or hotspot, merges edits both ways without losing password history, and closes the port right after.
- **Built-in 2FA (TOTP):** Keep your TOTP secrets right next to your logins and copy 6-digit codes whenever you need them.
- **Recovery Key & Master Password Change:** Generate an emergency recovery key so you can reset access locally if you forget your master password, or rotate your master password cleanly from Settings.
- **Password Generator & Health Check:** Generate strong passwords offline, check weak or reused passwords locally, and optionally run a k-Anonymity breach check via HaveIBeenPwned (only the first 5 characters of a SHA-1 hash leave your machine).
- **No Lock-In (KDBX 4.0 & Open `.fuin` Format):** Import and export **KeePassXC (`.kdbx` 4.0)** vaults both ways, migrate from **Bitwarden (JSON)**, **1Password (CSV)**, **LastPass (CSV)**, or **Chrome / Edge (CSV)**, or decrypt `.fuin` / `fuin.enc` backups anytime with our documented open format ([`docs/VAULT_FORMAT.md`](./docs/VAULT_FORMAT.md)) and standalone zero-Fuin-dependency recovery CLI (`scripts/fuin-decrypt.js`).
- **Themes, Languages & Touch ID:** Includes **Zen Dark** and **Warm Paper**, Turkish & English language support, and **Touch ID** unlock on macOS.

---

## Browser Extensions (Chrome & Firefox)

Both the **Chrome / Chromium** (Chrome, Brave, Edge) and **Firefox** companion extensions are ready to use—you can grab them from their extension stores or load the [`./browser-extension`](./browser-extension) folder directly from source if you prefer inspecting what runs in your browser.

I tried to keep the extensions simple and cautious:
- **Local Desktop Bridge Only:** The extension talks solely to the Fuin Desktop app on your computer through native OS messaging. It never makes external network requests.
- **No Silent Background Filling:** It waits for your click, keyboard shortcut (`Ctrl+Shift+L` / `Cmd+Shift+L`), or popup choice rather than quietly injecting credentials into random forms on page load.
- **Save Prompt & Domain Checks:** When you sign in on a site, it offers to save or update the entry cleanly—and keeps shared platforms (like `github.io`, `wordpress.com`, `vercel.app`, etc.) isolated by exact subdomain.
- **Passkeys (WebAuthn / FIDO2):** Intercepts `https:` top-level registration and sign-in requests in an isolated bridge with strict `rpId` and multi-tenant checks, falling back to your OS or browser passkey if Fuin is locked or cancelled.

*(See [`browser-extension/README.md`](./browser-extension/README.md) if you'd like step-by-step setup instructions for Developer Mode or manual native host wiring.)*

---

## Fuin Mobile (Android)

I also built **[Fuin Mobile](https://github.com/Sombooo/FuinMobile)** for Android so I could carry the same offline vault in my pocket, use native Android Autofill, scan `otpauth://` QR codes, and sync directly with Desktop over local Wi-Fi.

<div align="center">
<table>
  <tr>
    <td align="center" width="33%">
      <img src="assets/screenshots/mobile-lock-dark.jpg" width="230" alt="Fuin Mobile Lock Screen" /><br />
      <sub><b>Lock Screen</b></sub>
    </td>
    <td align="center" width="33%">
      <img src="assets/screenshots/mobile-vault-dark.jpg" width="230" alt="Fuin Mobile Vault (Zen Dark)" /><br />
      <sub><b>Mobile Vault (Zen Dark)</b></sub>
    </td>
    <td align="center" width="33%">
      <img src="assets/screenshots/mobile-vault-light.jpg" width="230" alt="Fuin Mobile Vault (Warm Paper)" /><br />
      <sub><b>Warm Paper Theme</b></sub>
    </td>
  </tr>
</table>
</div>

---

## Technical Details & Source Build

For developers or anyone who wants to inspect how Fuin handles keys, sync packets, and local isolation under the hood:

### Security Design (Plainly Summarized)
No software can promise to be unbreakable, and local software ultimately relies on the health of the OS it runs on. Within those real-world limits, here is what I implemented:

- **Key Derivation:** Master passwords derive encryption keys via **Argon2id** (`128 MiB` memory cost, `4` iterations on Desktop; `64 MiB`, `3` iterations on Mobile), slowing down offline brute-force attempts.
- **Vault Encryption:** Local vaults (`fuin.enc`) and `.fuin` exports use **AES-256-GCM** with fresh CSPRNG nonces and salts on every write, plus atomic file replacement with `.bak` recovery snapshots.
- **In-Memory & OS Hygiene:** Sensitive key buffers in Electron's main process use `sodium_malloc` guarded pages with `mprotect` (`NOACCESS`/`READONLY`) and `sodium_memzero` (`services/secureMemory.js`), SSH agent private keys live in a guarded key store that wipes on lock, renderer secrets (including hidden custom fields and private keys) are held encrypted under an ephemeral WebCrypto key with modal DOM inputs scrubbed on close/lock, copied secrets auto-clear from the clipboard after 30 seconds, and Electron `BrowserWindow` runs with `sandbox: true`, `contextIsolation: true`, `nodeIntegration: false`, strict CSP headers, and `setContentProtection(true)` in production.
- **Local Extension Bridge Isolation:** The local UNIX socket / Windows named pipe and auth token (`fuin.ext-token`) enforce owner-only permissions (`0o700` / `0o600`), symlink checks (`lstatSync`), HMAC message auth, and per-socket failure throttling.
- **LAN P2P Sync Transport:** Sync sessions use an ephemeral HTTP listener capped at 120 seconds, accept only local private IPv4/IPv6 peers (`RFC1918` / link-local), block browser `Origin` headers, and encrypt payloads end-to-end with **XChaCha20-Poly1305** and nonces to guard against replay and reflection.
- **Post-Quantum / Post-AI Readiness:** Fuin uses zero RSA anywhere. Vault storage (`Argon2id` + `AES-256-GCM`) and out-of-band LAN sync (`256-bit` QR `pairKey` + `XChaCha20-Poly1305`) rely purely on 256-bit symmetric cryptography with no cloud Harvest-Now-Decrypt-Later surface, and release checksum verification uses a fail-closed hybrid **Ed25519 + ML-DSA-65** (NIST FIPS 204) pipeline via Electron's native `crypto` module (`services/releaseSignature.js`).

More details are documented in [`SECURITY.md`](./SECURITY.md), [`PRIVACY.md`](./PRIVACY.md), [`THREAT_MODEL.md`](./THREAT_MODEL.md), [`docs/SECURITY_MODEL.md`](./docs/SECURITY_MODEL.md), and [`docs/VAULT_FORMAT.md`](./docs/VAULT_FORMAT.md).

### Running & Building from Source

```bash
# Install dependencies
npm install

# Run static checks and test suites
npm test

# Start the app in development mode
npm start

# Package installers for macOS (.dmg) or Windows (.exe)
npm run build-mac
npm run build-win
```

---

## Support & Feedback

Fuin is free, open-source software under **AGPLv3**. If you try it out and hit a bug, notice a UX rough edge, or spot something that can be safer, feel free to open an issue or PR. And if it ends up being useful to you and you'd like to buy me a coffee, you can do that below.

Wishing you all happy days — and don't forget to drink some water and stay hydrated!

[![Support via Lemon Squeezy](https://img.shields.io/badge/Support_Fuin-Buy_Me_A_Coffee-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=black)](https://fuindev.lemonsqueezy.com/checkout/buy/c898c753-098b-4c0b-a721-77332db06bdc)
