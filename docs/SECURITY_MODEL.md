# Fuin Security Model & Threat Whitepaper

**Version:** 1.0 (Pre-Launch Hardened Baseline)  
**Date:** December 2026  
**Status:** Active Architectural Standard  
**Maintainer:** Fuin Security Core (`hellofuin@gmail.com`)  

---

## 1. Core Philosophy: "Quietly Secure"

Fuin is designed around an uncompromising offline-first, peer-to-peer security architecture. We reject the prevailing password manager paradigm of central multi-tenant cloud storage, mandatory accounts, and continuous background telemetry.

Secrets belong solely to the user's personal devices. Fuin has:
- **Zero central servers** (no user database, no relay proxy, no auth servers).
- **Zero telemetry & analytics** (no Sentry, no Google Analytics, no tracking pings).
- **Zero background cloud connections** (100% offline by default).

---

## 2. Adversarial Threat Model: What We Protect Against

Fuin's threat model explicitly defines adversary capabilities and technical mitigations across the four primary vectors:

```mermaid
flowchart TD
    subgraph Vectors["Adversarial Vectors"]
        A["1. Physical Storage Theft"]
        B["2. Hostile Local Network (LAN)"]
        C["3. Supply Chain / Memory Tampering"]
        D["4. Web / Phishing Context"]
    end

    subgraph Defenses["Fuin Cryptographic Defenses"]
        A -->|Argon2id 128MB + AES-256-GCM| D1["At-Rest Vault Jail"]
        B -->|Optical QR Pairing + XChaCha20-Poly1305| D2["Ephemeral LAN P2P Channel"]
        C -->|mlock + Buffer.fill(0) + Safe Memory| D3["Zeroization & Session Isolation"]
        D -->|contextIsolation + Domain Jailing| D4["Browser & IPC Isolation"]
    end
```

### 2.1 Vector 1: Stolen Storage, Device Seizure & Offline Brute-Force
- **Adversary Capability:** An attacker obtains a physical copy of `fuin.enc`, a flash backup, or the full disk from a stolen laptop or smartphone.
- **Mitigations:**
  - **Memory-Hard KDF:** The master password derives the master key via **Argon2id** (`m=131072` [128 MiB RAM], `t=4`, `p=1` on Desktop; `m=65536` [64 MiB], `t=3`, `p=1` on Mobile). This configuration imposes massive memory bandwidth requirements, rendering GPU and ASIC dictionary attacks economically infeasible.
  - **Authenticated Cipher at Rest:** All payloads are encrypted using **AES-256-GCM** with fresh 96-bit CSPRNG IVs on every write. Any single-bit modification to ciphertext or file headers triggers an immediate AEAD authentication tag mismatch; no plaintext is ever decrypted or surfaced.
  - **Tamper-Resistant Rate Limiting:** Consecutive failed unlock attempts trigger progressive exponential backoff (from 1s up to 300s). Lockout counters are persisted in an **HMAC-SHA256** authenticated state file (`fuin.lockout`), verified via constant-time equality (`crypto.timingSafeEqual`). Mutating or deleting the lockout file triggers an immediate safety lockout.

### 2.2 Vector 2: Hostile Local Network & Wi-Fi Eavesdropping (Man-in-the-Middle)
- **Adversary Capability:** An attacker controls the local Wi-Fi router, monitors coffee shop traffic, or runs an ARP/DNS spoofing attack on the LAN.
- **Mitigations:**
  - **Out-of-Band Trust (Optical QR Pairing):** Mutual trust is established exclusively out-of-band by scanning an optical QR code displayed on the desktop screen. The QR payload contains an ephemeral 256-bit CSPRNG `pairKey`, port, and device identifier.
  - **XChaCha20-Poly1305 AEAD Transport:** All network communications between paired devices are encrypted end-to-end using **XChaCha20-Poly1305** with 192-bit CSPRNG nonces.
  - **Strict Socket Jailing:** Ephemeral HTTP listeners bind strictly to local RFC1918 interfaces (or loopback). Non-private IP addresses, loopback forgery, and browser CORS cross-origin preflight requests are rejected at the TCP socket boundary.
  - **Replay & Reflection Defense:** Packets incorporate directional identifiers (`request` vs `response`), cryptographic `requestNonce` verification, a 120-second timestamp freshness window, and a persistent cross-session nonce cache.
  - **120-Second Ephemeral Lifecycle:** The local listener is opened only upon explicit user request, operates for at most 120 seconds, and shuts down immediately upon sync completion, user cancellation, or vault lock.
  - **Pairing vs. Sync Separation:** The QR code is strictly used for one-time optical device pairing. Vault synchronization is carried out peer-to-peer over the local network (home Wi-Fi or phone hotspot) without optical chunk transfers.

### 2.3 Vector 3: Memory Extraction & Application Tampering
- **Adversary Capability:** A background process attempts to dump RAM, capture windows, or harvest clipboard data.
- **Mitigations:**
  - **Guarded Native Memory & Zeroization:** Sensitive key buffers in the Electron main process are allocated in `sodium_malloc` guarded memory with `mprotect` (`NOACCESS`/`READONLY`/`READWRITE` transitions via `services/secureMemory.js`), pinned against swap, and deterministically wiped with `sodium_memzero` / `Buffer.fill(0)` immediately after use. SSH agent private keys live exclusively inside `GuardedKeyStore`, protected as `NOACCESS` while idle and wiped on vault lock.
  - **In-Memory Vault Entry Jailing & DOM Scrubbing:** While the vault is unlocked, sensitive entry fields (passwords, TOTP secrets, cards, notes, `sshPrivateKey`, `passkeyPrivateKey`, and hidden `customFields`) are encrypted in-memory under an ephemeral WebCrypto `sessionKey` and decrypted only when explicitly viewed or used. Sensitive modal DOM inputs are scrubbed on modal close and vault lock.
  - **Screen Protection:** Windows on Desktop enforce `setContentProtection(true)` to defeat background screen recorders; Mobile enforces synchronous `WindowManager.LayoutParams.FLAG_SECURE` across all sensitive Activities.
  - **Clipboard Auto-Clear:** Copied credentials are automatically purged from the operating system clipboard after 30–45 seconds with SHA-256 digest validation to prevent overwriting user data if the clipboard changed.

### 2.4 Vector 4: Malicious Files, KDBX Imports, IPC Hijacking & Renderer Exploitation
- **Adversary Capability:** A malformed KeePass (`.kdbx`), Bitwarden, 1Password, or CSV import file attempts XXE, resource exhaustion, or prototype pollution, or an attacker injects malicious IPC payloads into the renderer.
- **Mitigations:**
  - **Strict Context Isolation:** Electron windows run with `contextIsolation: true`, `nodeIntegration: false`, and `sandbox: true`. The renderer communicates with the main process solely through typed, validated IPC channels in `preload.js`.
  - **KDBX 4.0 Parser Hardening (`services/importers/kdbxService.js`):** External `.kdbx` 4.0 imports validate outer header SHA-256 and HMAC-SHA256 block streams before decrypting XML, reject XML external entities (`<!ENTITY` / XXE), enforce safe Argon2 memory/iteration bounds against DoS, and clear `_pendingKdbxImportPath` on vault lock.
  - **Object Prototype Immunization:** Importers sanitize incoming JSON/CSV/KDBX data against prototype pollution attacks, rejecting `__proto__`, `constructor`, and `prototype` keys.
  - **URL Protocol Whitelisting:** Outbound URL handlers allow only strictly validated `http:` and `https:` schemes, blocking `file:`, `javascript:`, `data:`, `ms-msdt:`, and shell injection primitives.

### 2.5 Vector 5: Built-in OpenSSH Agent Isolation (`main/sshAgent.js`)
- **Adversary Capability:** A co-resident local process attempts to hijack `~/.fuin/ssh-agent.sock`, inject unauthorized keys, or sign SSH challenges silently.
- **Mitigations:**
  - **Owner-Only Socket Isolation:** The listener binds inside `0o700` `~/.fuin` on `0o600` `ssh-agent.sock` (or an isolated Windows named pipe), rejects symlinks via `lstatSync`, and verifies owner UID.
  - **Read-Only Protocol & Guarded Keys:** Only identity listing and signing requests are served (`ADD_IDENTITY` and other write opcodes are rejected). Private keys remain in `GuardedKeyStore` (`NOACCESS` between signatures) and are wiped immediately on vault lock.
  - **Per-Sign User Approval:** Every SSH signature challenge (login or Git commit signing) fails closed if the vault is locked and requires explicit Touch ID / OS dialog approval showing the key fingerprint and request context.

### 2.6 Vector 6: WebAuthn Passkeys & Open Vault Portability
- **Adversary Capability:** A malicious or multi-tenant HTTPS site tries to spoof an `rpId` or extract WebAuthn keys, or a user needs disaster recovery without Fuin Desktop installed.
- **Mitigations:**
  - **Strict `rpId` & Top-Frame Validation (`services/passkeyEngine.js`, `browser-extension/passkey-bridge.js`):** Requests are accepted only from top-level `https:` frames (`sender.frameId === 0`), blocking cross-domain, IP-literal, HTTP, and shared-hosting `MULTI_TENANT_SUFFIXES` spoofing.
  - **CTAP2 Canonical CBOR & User Confirmation:** `ES256` (`-7`), `EdDSA` (`-8`), and post-quantum `ML-DSA-44/65/87` (`-48`/`-49`/`-50`, RFC 9964) credentials are encoded with deterministic CTAP2 Canonical CBOR and require Touch ID / OS approval displaying `rpId` and `origin`, falling back automatically to the OS/browser authenticator when locked or declined.
  - **Open Vault Format & Standalone Recovery (`docs/VAULT_FORMAT.md`, `scripts/fuin-decrypt.js`):** The `.fuin` / `fuin.enc` binary container and KDF parameters are openly specified alongside a standalone zero-Fuin-dependency recovery CLI (`scripts/fuin-decrypt.js`) and bidirectional KDBX 4.0 export so users remain free of vendor lock-in.

---

## 3. Trust Boundaries & Assumptions

Security engineering requires intellectual honesty about what is **out of scope**:

1. **Host Operating System Integrity:** Fuin assumes the host OS kernel and hardware are uncompromised. If an adversary installs a kernel rootkit, hardware keylogger, or physical debugger on the host machine, no userland software can prevent key extraction.
2. **V8 Engine Garbage Collection:** While byte buffers (`Buffer`, `Uint8Array`) are deterministically zeroized, transient JavaScript string representations created during UI rendering remain subject to V8 / Hermes garbage collection lifecycles until collected.
3. **Master Password Entropy:** Fuin cannot protect passwords if the user chooses a weak master password susceptible to dictionary lookup. Fuin provides built-in `zxcvbn` estimation to guide users toward high-entropy passphrases.

---

## 4. Cryptographic Specification Table

| Dimension | Desktop Specification | Mobile Specification |
|:---|:---|:---|
| **Cipher at Rest** | AES-256-GCM (NIST SP 800-38D) | AES-256-GCM (NIST SP 800-38D) |
| **KDF Algorithm** | Argon2id (RFC 9106) | Argon2id (RFC 9106) |
| **KDF Memory (`m`)** | 131,072 KiB (128 MiB) | 65,536 KiB (64 MiB) |
| **KDF Time (`t`)** | 4 iterations | 3 iterations |
| **KDF Parallelism (`p`)** | 1 lane | 1 lane |
| **Salt Length** | 256 bits (32 bytes CSPRNG) | 256 bits (32 bytes CSPRNG) |
| **IV / Nonce Length** | 96 bits (12 bytes CSPRNG) | 96 bits (12 bytes CSPRNG) |
| **AEAD Tag Length** | 128 bits (16 bytes) | 128 bits (16 bytes) |
| **P2P Transport Cipher** | XChaCha20-Poly1305 (RFC 8439 / draft) | XChaCha20-Poly1305 (RFC 8439 / draft) |
| **Transport Nonce** | 192 bits (24 bytes CSPRNG) | 192 bits (24 bytes CSPRNG) |
| **Pairing Key Length** | 256 bits (32 bytes CSPRNG) | 256 bits (32 bytes CSPRNG) |
| **Dual-Key Derivation** | HKDF-SHA256 (`VaultKey`, `SyncKey`) | HKDF-SHA256 (`VaultKey`, `SyncKey`) |
| **Guarded Key Memory** | `sodium_malloc` + `mprotect` + `sodium_memzero` | Android Keystore (`flutter_secure_storage`) + ephemeral in-memory session encryption |
| **Passkeys (WebAuthn)** | `ES256` (`-7`), `EdDSA` (`-8`), `ML-DSA-44/65/87` (`-48`/`-49`/`-50`, RFC 9964) + Canonical CBOR | Android 14+ `CredentialProviderService` (`FuinCredentialProviderService`) with `BiometricPrompt` |
| **OpenSSH Agent** | `Ed25519` & `ECDSA P-256` (`~/.fuin/ssh-agent.sock`) | N/A (Desktop only) |
| **Release Verification** | Hybrid `Ed25519 + ML-DSA-65` (NIST FIPS 204) | OS / Store package signing |
| **Portable Interop** | Open `.fuin` spec (`docs/VAULT_FORMAT.md`) + KDBX 4.0 | Open `.fuin` format compatible |
| **Storage Durability** | Atomic write + fsync + commit journal | Sandboxed storage + atomic `.tmp`/`.bak` writes + Android Keystore (`allowBackup="false"`) |

### 4.1 Post-Quantum & Post-AI Cryptographic Posture

Fuin's core vault and synchronization architecture avoids RSA completely and minimizes asymmetric attack surfaces against both quantum (Shor) and AI-assisted cryptanalysis:

| Subsystem | Cryptographic Primitives | Post-Quantum / Post-AI Posture |
|:---|:---|:---|
| **Vault At-Rest (`fuin.enc` / `.fuin`)** | `Argon2id` (`128 MiB`) + `AES-256-GCM` | 256-bit symmetric encryption & memory-hard KDF; zero RSA or ECC keys. |
| **In-Memory Session** | Non-extractable WebCrypto `AES-256-GCM` + `sodium_malloc`/`mprotect` | 256-bit symmetric RAM jailing; zero RSA or ECC keys. |
| **LAN P2P Sync (`sync-lan.js`)** | Out-of-band 256-bit QR `pairKey` + `XChaCha20-Poly1305` | Zero central servers, zero internet transit (no cloud Harvest-Now-Decrypt-Later surface), zero RSA/ECC. Coordinated Desktop + Mobile `ML-KEM-768` PQ forward secrecy is planned for `fuin-lan-v2`. |
| **Release Checksum Verification (`services/releaseSignature.js`)** | Hybrid `Ed25519 + ML-DSA-65` (NIST FIPS 204) | Fail-closed dual verification (both signatures must verify) via Electron/Node's native `crypto` module with zero external dependencies. |
| **WebAuthn Passkeys (`services/passkeyEngine.js`)** | `ML-DSA-44/65/87` (RFC 9964 / FIPS 204), `ES256`, `EdDSA` | Zero RSA. Native Post-Quantum `ML-DSA` (`-48`/`-49`/`-50`, COSE `AKP`) supported alongside backward-compatible `ES256`/`EdDSA` per relying-party negotiation. |
| **OpenSSH Agent (`main/sshAgent.js`)** | `Ed25519` / `ECDSA P-256` | Zero RSA. Uses `Ed25519` by default; OpenSSH 10.6+ hybrid `ssh-mldsa44-ed25519` is planned for `v1.1`. |

---

## 5. Zero-Network Verification Guide ("Don't Trust Us, Verify")

We encourage every user, systems administrator, and security auditor to verify Fuin's offline integrity independently.

### Step 1: Launch Your Preferred Network Monitor
Open any standard network inspection tool:
- **macOS:** [Little Snitch](https://www.obdev.at/products/littlesnitch/) or [Proxyman](https://proxyman.io/)
- **Linux:** `sudo tcpdump -i any -n "not port 53 and not arp"`
- **Windows:** [Wireshark](https://www.wireshark.org/) or [GlassWire](https://www.glasswire.com/)

### Step 2: Normal Usage Observation
1. Launch Fuin Desktop.
2. Unlock your vault, create new entries, search, and copy passwords.
3. **Result:** With automatic startup update checks disabled in Settings, observe **0 outbound network packets**. (During beta, startup update checks query the public GitHub Releases API over HTTPS unless disabled in Settings.)

### Step 3: Local P2P Sync Observation
1. Connect your computer and mobile phone to the same Wi-Fi router (or activate your phone's Personal Hotspot).
2. On Desktop, click **Sync**.
3. On Mobile, tap **Sync**.
4. **Result:**
   - Observe strictly local RFC1918 traffic (e.g. `192.168.1.X` to `192.168.1.Y`) over the ephemeral port.
   - All payload packets are ciphertext (`XChaCha20-Poly1305`).
   - The ephemeral port closes automatically within 120 seconds or as soon as sync completes.
   - Zero packets ever touch the public internet.

---

## 6. Responsible Disclosure & Security Audits

Fuin adheres to the [RFC 9116](https://datatracker.ietf.org/doc/html/rfc9116) reporting specification:
- **Security Contact:** `mailto:hellofuin@gmail.com`
- **Security Policy:** [/.well-known/security.txt](../.well-known/security.txt)
- **Vulnerability Reporting:** [GitHub Security Advisories](https://github.com/Sombooo/Fuin/security/advisories)
- **Response Commitment:** All valid security advisories receive an initial response within 48 hours. Fixes are prioritized and released with full cryptographic disclosure.
