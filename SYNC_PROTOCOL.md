# Fuin LAN P2P Synchronization Protocol (`fuin-lan-v1`)

**Version:** `fuin-lan-v1`  
**Desktop Implementation:** `sync-lan.js` (`PairingManager`, `EphemeralServer`, `mergeVaultEntries`)  
**Mobile Implementation:** `FuinMobile` (`lib/services/lan_sync_service.dart`, `lib/services/sync_merge.dart`)

---

## 1. Scope & Architecture

Fuin synchronizes vaults directly between a user's Desktop and Mobile devices without cloud servers, user accounts, or third-party relays.

- **Two-Way LAN P2P Sync:** Edits made on either Desktop or Mobile merge deterministically in both directions over a private local Wi-Fi network or phone Personal Hotspot.
- **Strict Separation of QR Pairing vs. Data Sync:** Optical QR codes are used **exclusively for one-time initial device pairing** (out-of-band key exchange). Vault payloads are never chunked or transferred over QR codes.
- **Ephemeral Listener Only:** Desktop starts its local HTTP listener only when the user explicitly opens Sync or Pairing, keeps it alive for at most **120 seconds**, and shuts it down immediately upon sync completion, cancellation, or vault lock.

---

## 2. Phase 1 — One-Time Optical QR Pairing

### 2.1 QR Payload Format
Desktop (`PairingManager.generatePairingData()`) generates an ephemeral 256-bit CSPRNG `pairKey` (held in memory only until confirmed) and renders a QR payload containing:
- JSON format:
  ```json
  {
    "protocol": "fuin-lan-v1",
    "type": "pairing",
    "deviceId": "<desktopDeviceId>",
    "pairKey": "<64-char hex (32 bytes)>",
    "port": 8765,
    "addresses": ["192.168.1.42"],
    "timestamp": 1764680000000
  }
  ```
- URI format (also accepted by Mobile's QR parser):
  `fuin://pair?id=<deviceId>&key=<pairKeyHex>&port=<port>&ips=<comma-separated-private-ips>`

### 2.2 Pairing Handshake (`POST /pair`)
1. Mobile scans the QR code, verifies at least one valid local `RFC1918` / loopback IPv4 candidate is present, and constructs an encrypted pairing proof using `pairKey`:
   ```json
   {
     "action": "pair",
     "direction": "request",
     "deviceId": "<mobileDeviceId>",
     "deviceName": "<deviceName>",
     "timestamp": 1764680000000
   }
   ```
2. Mobile sends `{ nonce, ciphertext }` over `POST /pair` to Desktop's ephemeral listener.
3. Desktop tests active non-expired in-memory `pendingPairings` keys only (never confirmed `pairedDevices`), validates `action === "pair"`, `direction === "request"`, non-empty inner `deviceId`, and timestamp freshness within `120s`.
4. Desktop records the paired device (`pairedDevices` persisted with `safeStorage` or a `0o600` local fallback key), clears the pending entry, and returns an AEAD-encrypted acknowledgment (`action: "pair-ack"`, `direction: "response"`, `requestNonce`, `desktopDeviceId`, `timestamp`).
5. Either side can revoke a pairing at any time with one click (`removePairedDevice` also purges any records sharing the revoked `pairKeyHex`).

---

## 3. Phase 2 — Encrypted Two-Way LAN Sync (`POST /sync`)

### 3.1 Cryptographic Framing
Every `/pair` and `/sync` message body is authenticated and encrypted end-to-end under the 32-byte `pairKey`:
- **Cipher:** `XChaCha20-Poly1305` AEAD
- **Nonce:** 192-bit (24-byte) CSPRNG per packet, encoded as canonical 48-character lowercase hex
- **Associated Authenticated Data (AAD):** Exact 25-byte UTF-8 constant `FUIN_LAN_SYNC_V1_PROTOCOL`

### 3.2 Sync Exchange Flow
1. Mobile encrypts its local vault snapshot (including `isDeleted` / `deletedAt` tombstones) with `protocol: "fuin-lan-v1"`, `direction: "request"`, `timestamp`, and `entries`, and submits `{ deviceId, nonce, ciphertext }` via `POST /sync`.
2. Desktop authenticates solely against confirmed `pairedDevices` (returning a unified HTTP `401` on all authentication failures so `deviceId` existence cannot be probed).
3. Desktop decrypts the packet, enforces anti-replay and anti-reflection checks, runs `mergeVaultEntries(desktopEntries, remoteEntries)`, persists the merged result locally, and encrypts `{ protocol: "fuin-lan-v1", direction: "response", requestNonce, timestamp, entries: mergedEntries, stats }` back to Mobile.
4. Mobile verifies `direction === "response"` and `requestNonce` matching its outbound request nonce, applies the merged entries locally, and Desktop stops the ephemeral listener immediately (`stop('completed')`).

---

## 4. Transport, Network & Replay Hardening

| Layer | Enforcement |
|---|---|
| **Private Network Scope** | Desktop TCP `connection` listener (`sync-lan.js`) accepts strictly canonical private IPv4 (`10/8`, `172.16/12`, `192.168/16`, `127/8`, `169.254/16`) and private IPv6 (`::1`, `fe80::/10`, `fc00::/7`); malformed/octal/public IPs are destroyed immediately. Mobile validates dotted-decimal `RFC1918` / loopback IPv4 targets and disables HTTP redirects. |
| **DNS Rebinding & Browser CSRF** | Rejects requests carrying `Origin` or `Sec-Fetch-Site` headers (`403`), requires `POST`, and strictly validates the `Host` header against local IP literals / `localhost`. |
| **Resource & Slowloris Limits** | `5 MB` max request body (destroys socket on overflow), `maxConnections = 8`, `headersTimeout = 10s`, `requestTimeout = 30s`, max 2 concurrent in-flight body reads. |
| **Replay & Reflection Defense** | Rejects packets with `direction === "response"` or cross-endpoint `pair` actions on `/sync`; enforces a `±120s` timestamp window and a persistent 5-minute (`NONCE_REPLAY_TTL_MS`) cross-session nonce cache; Mobile checks response nonces against a 5-minute replay map and binds responses to `requestNonce`. |

---

## 5. Deterministic Two-Way Merge (`mergeVaultEntries`)

- **Semantic Unification:** Entries are matched by `id` as well as normalized semantic credential keys (for logins, cards, notes, TOTP, SSH keys, and passkeys) so items created independently on Desktop and Mobile unify without creating duplicates.
- **Last-Write-Wins (LWW) with Clock-Skew Clamp:** Both sides compare `updatedAt` timestamps (clamped against a `+5 minute` future clock-skew ceiling to prevent future-timestamp poisoning).
- **Tombstone Deletions:** Deletions propagate safely via `isDeleted: true` + `deletedAt` timestamps instead of silent omissions.
- **Non-Destructive History:** When an edit conflict resolves, the superseded password/secret version is preserved inside the entry's `history` array (capped at 5 historical entries).

---

## 6. Compatibility Note (`sync-v2*.js`)

`sync-v2-crypto.js` provides the shared `XChaCha20-Poly1305` primitives used by `sync-lan.js`. The earlier chunked QR sync helper modules (`sync-v2.js`, `sync-v2-payload.js`, `sync-v2-transport.js`) remain covered by unit tests, while active Desktop↔Mobile synchronization exclusively uses `fuin-lan-v1` (`sync-lan.js`).
