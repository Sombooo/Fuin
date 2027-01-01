# Fuin Open Vault Format Specification (`fuin.enc` & `.fuin`)

**Status:** Open Architectural Standard (`v2.0` + `v1.0` backwards compatibility)  
**License:** AGPL-3.0-or-later  
**Goal:** Any user can decrypt and inspect their Fuin vault or encrypted `.fuin` backup independently using standard cryptographic primitives (**Argon2id** + **AES-256-GCM**), even without running the Fuin application.

---

## 0. Vault Format v2 (KEK/DEK Envelope + Canonical AAD)

Starting with the **Vault Format v2** upgrade (`fuin-vault-v2`), Fuin writes primary vaults (`fuin.enc`) and wraps encrypted exports using **Vault Format v2**:

```json
{
  "format": "fuin-vault-v2",
  "version": 2,
  "kdf": {
    "alg": "argon2id",
    "m": 131072,
    "t": 4,
    "p": 1,
    "salt": "<Base64 32-byte CSPRNG salt>"
  },
  "keyfile": false,
  "wrap": {
    "iv": "<Base64 12-byte nonce>",
    "tag": "<Base64 16-byte GCM tag>",
    "ct": "<Base64 32-byte wrapped DEK>"
  },
  "payload": {
    "iv": "<Base64 12-byte nonce>",
    "tag": "<Base64 16-byte GCM tag>",
    "ct": "<Base64 AES-256-GCM ciphertext>"
  }
}
```

### Canonical AAD (Authenticated Associated Data)

Both the `wrap` (KEK → DEK) and `payload` (DEK → JSON vault) AES-256-GCM operations **must** pass the exact UTF-8 canonical AAD string:

```text
FUIN-VAULT-V2|argon2id|m=<m>|t=<t>|p=<p>|kf=<0|1>|salt=<saltB64>
```

Modifying any header field (`m`, `t`, `p`, `keyfile`, or `salt`) causes immediate GCM authentication failure.

### Strict KDF Parameter Bounds

To prevent both downgrade attacks and resource-exhaustion (OOM/CPU DoS) attacks on untrusted files, decryptors **must** enforce:

- `m` (memoryCost in KiB): `65536` (64 MiB) ≤ `m` ≤ `1048576` (1 GiB)
- `t` (timeCost / iterations): `3` ≤ `t` ≤ `20`
- `p` (parallelism / lanes): `1` ≤ `p` ≤ `8`
- `salt`: exact `32` bytes (canonical Base64)

### Key Separation & Zero Renderer Master

- **KEK (Key Encryption Key):** Derived via Argon2id from the master password (or HMAC-mixed with `.keyx` keyfile when `keyfile: true`). Exists only transiently during unlock, password change, or KDF re-calibration.
- **DEK (Data Encryption Key):** 256-bit CSPRNG key wrapped by KEK. Held in main-process `GuardedKeyStore` (`sodium_malloc` + `PROT_NONE` when idle) and wiped immediately on lock. Normal vault saves re-encrypt only `payload` with a fresh 12-byte IV — zero plaintext master password is retained in renderer RAM.

### Legacy Format v1

Sections 1–4 below describe the legacy `v1.0` packet format, which remains fully readable on Desktop, Mobile, `scripts/fuin-decrypt.js`, and `scripts/fuin-decrypt.py`.

---

## 1. Container Types (v1.0 Legacy)

Fuin uses two outer container encodings around the same binary cryptographic packet:

1. **Primary Vault File (`fuin.enc`) & Rolling Snapshots (`backups/*.bak`):**
   - Raw UTF-8 text containing a single **Base64-encoded** binary packet.
2. **Portable Encrypted Backup (`.fuin`):**
   - A UTF-8 JSON envelope containing the Base64 ciphertext and optional KDF metadata:

```json
{
  "format": "fuin-encrypted-backup",
  "version": 1,
  "exportedAt": 1764680000000,
  "ciphertext": "<Base64 binary packet>",
  "kdf": "argon2id-128m-4t-1p"
}
```

- `kdf` is optional. If omitted, Desktop defaults to `argon2id-128m-4t-1p`. Mobile exports specify `"argon2id-64m-3t-1p"`.
- Older/minimal files may also store the packet as a JSON string (`"<Base64>"`), `{ "data": "<Base64>" }`, or raw Base64.

---

## 2. Binary Packet Layout

After Base64-decoding `ciphertext`, the binary packet has the following fixed header followed by variable-length ciphertext:

| Offset (bytes) | Length (bytes) | Field | Description |
|---:|---:|---|---|
| `0` | `32` | `salt` | 256-bit CSPRNG Argon2id salt |
| `32` | `12` | `iv` | 96-bit CSPRNG AES-256-GCM initialization vector (nonce) |
| `44` | `16` | `authTag` | 128-bit AES-256-GCM authentication tag |
| `60` | `N` | `ciphertext` | AES-256-GCM encrypted UTF-8 JSON bytes |

Minimum valid decoded length is `60` bytes (`salt + iv + authTag`).

---

## 3. Key Derivation (Argon2id — RFC 9106)

The 32-byte (256-bit) AES encryption key is derived directly from the UTF-8 master password bytes and the 32-byte `salt` using **Argon2id** (raw 32-byte output):

| KDF Profile Tag | Memory (`m`) | Iterations (`t`) | Parallelism (`p`) | Output Length | Usage |
|---|---:|---:|---:|---:|---|
| `argon2id-128m-4t-1p` *(default)* | `131072` KiB (128 MiB) | `4` | `1` | `32` bytes | Desktop `fuin.enc` & `.fuin` |
| `argon2id-64m-3t-1p` | `65536` KiB (64 MiB) | `3` | `1` | `32` bytes | Mobile `.fuin` backups |

> **Note on Legacy Hardware-Bound Vaults:** Early Fuin desktop betas appended UTF-8 `machineId` bytes to `salt` (`salt || machineId`). Since Beta 5+, all vaults and portable `.fuin` exports use standard portable `salt` directly with zero machine binding.

---

## 4. Authenticated Encryption (AES-256-GCM — NIST SP 800-38D)

- **Algorithm:** `AES-256-GCM`
- **Key:** 32-byte Argon2id output
- **IV / Nonce:** 12-byte `iv` (`[32..44)`)
- **AAD:** None (empty)
- **Authentication Tag:** 16-byte `authTag` (`[44..60)`)
- **Plaintext:** UTF-8 JSON string

If authentication fails, decryption **must abort immediately** and discard any output.

---

## 5. Plaintext JSON Schema (`fuin/vault`)

Decrypted plaintext parses to a JSON object:

```json
{
  "type": "fuin/vault",
  "exportedAt": 1764680000000,
  "categories": [],
  "entries": [ ... ]
}
```

### Entry Types & Fields

Every entry object carries common metadata:
- `id` (`string`, UUID v4)
- `type` (`"login" | "card" | "note"`)
- `title` / `site` (`string`)
- `category` (`string`, e.g. `"General"`, `"Personal"`, `"Work"`)
- `fav` (`boolean`)
- `reprompt` (`boolean`, optional master-password re-prompt flag)
- `note` / `notes` (`string`)
- `isDeleted` (`boolean`), `deletedAt` (`number | null`)
- `created` / `createdAt` (`number`, Unix epoch ms)
- `updated` / `updatedAt` (`number`, Unix epoch ms)

Type-specific fields:
- **`login`:** `username`, `password`, `url`, `totp` (`otpauth://` URI or Base32 secret), `history` (`[{ password, date }]`, up to 5 previous passwords).
- **`card`:** `cardholderName`, `cardNumber`, `cardExpiry`, `cardCvv`, `cardPin`, `cardBrand`.
- **`note`:** `secureNote` (fallback `note` / `notes`).

---

## 6. Independent Recovery (Zero Fuin Code Required)

### Using the Included Standalone Script

`scripts/fuin-decrypt.js` uses only Node.js built-ins (`crypto`, `fs`, `readline`) and the standard `argon2` package:

```bash
# Interactive hidden password prompt (prints JSON to stdout)
node scripts/fuin-decrypt.js /path/to/fuin-kasa-2026-12-02.fuin

# Write decrypted JSON to a 0600 file
node scripts/fuin-decrypt.js /path/to/fuin.enc --out recovered-vault.json

# Mobile backup profile via stdin
printf '%s' "$MASTER_PW" | node scripts/fuin-decrypt.js mobile.fuin --kdf argon2id-64m-3t-1p --password-stdin
```

### Using the Independent Python Decryptor & KAT Verifier

`scripts/fuin-decrypt.py` has zero dependency on Node.js or Fuin application code. It works with `argon2-cffi` + `cryptography`, or directly via system OpenSSL 3.2+ / 4.x `libcrypto` (`ctypes`) with no `pip` install required:

```bash
# Verify official RFC 9106 (Argon2id), NIST SP 800-38D (AES-256-GCM), and RFC 6238 (TOTP) vectors
python3 scripts/fuin-decrypt.py --self-test

# Interactive hidden password prompt (prints JSON to stdout)
python3 scripts/fuin-decrypt.py /path/to/fuin-kasa-2026-12-02.fuin

# Write decrypted JSON to a 0600 file
python3 scripts/fuin-decrypt.py /path/to/fuin.enc --out recovered-vault.json

# Mobile backup profile via stdin
printf '%s' "$MASTER_PW" | python3 scripts/fuin-decrypt.py mobile.fuin --kdf argon2id-64m-3t-1p --password-stdin
```

### Reference Python Algorithm

Using `argon2-cffi` and `cryptography`:

```python
import base64, json
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def decrypt_fuin(raw_text: str, password: str, kdf: str = "argon2id-128m-4t-1p") -> dict:
    text = raw_text.strip()
    if text.startswith("{"):
        env = json.loads(text)
        kdf = env.get("kdf") or kdf
        b64 = env.get("ciphertext") or env["data"]
    else:
        b64 = text

    blob = base64.b64decode(b64)
    salt, iv, tag, ct = blob[:32], blob[32:44], blob[44:60], blob[60:]

    mem, iters = (65536, 3) if kdf == "argon2id-64m-3t-1p" else (131072, 4)
    key = hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=iters,
        memory_cost=mem,
        parallelism=1,
        hash_len=32,
        type=Type.ID,
    )
    plaintext = AESGCM(key).decrypt(iv, ct + tag, None)
    return json.loads(plaintext.decode("utf-8"))
```
