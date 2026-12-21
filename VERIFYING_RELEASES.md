# Verifying Fuin Releases

Every Fuin Desktop release publishes a checksum list (`SHA256SUMS.txt`) and a detached hybrid post-quantum signature (`SHA256SUMS.txt.sig`) signed offline with **Ed25519 + ML-DSA-65** (`NIST FIPS 204`).

You can verify that an installer came from the Fuin maintainer and was not modified in transit using two commands.

---

## Quick Verification (2 Commands)

Download the installer you want along with `SHA256SUMS.txt` and `SHA256SUMS.txt.sig` from the [GitHub Releases](https://github.com/Sombooo/Fuin/releases) page into the same directory, then run:

### 1. Verify the Hybrid Signature (`Ed25519 + ML-DSA-65`)

From inside the repository (requires Node.js 24+ with built-in `crypto` — no extra packages required):

```bash
node scripts/sign_release.js verify SHA256SUMS.txt SHA256SUMS.txt.sig
```

Expected output:

```text
✓ Verified Ed25519 + ML-DSA-65 signature: SHA256SUMS.txt.sig matches SHA256SUMS.txt
```

This verifies `SHA256SUMS.txt.sig` against the pinned public keys in [`services/releaseSignature.js`](./services/releaseSignature.js) and fails closed on any signature mismatch, missing algorithm, or downgrade attempt.

### 2. Verify the Installer SHA-256 Checksum

**macOS:**

```bash
shasum -a 256 --ignore-missing -c SHA256SUMS.txt
```

**Linux:**

```bash
sha256sum --ignore-missing -c SHA256SUMS.txt
```

**Windows (PowerShell):**

```powershell
Get-FileHash .\Fuin.Setup.<version>.exe -Algorithm SHA256
```

Compare the printed hex digest (case-insensitive) against the matching line in `SHA256SUMS.txt`.

---

## Pinned Release Public Key Fingerprints

The public keys used for verification are pinned in [`services/releaseSignature.js`](./services/releaseSignature.js) (`RELEASE_PUBLIC_KEY_PEM` and `RELEASE_MLDSA65_PUBLIC_KEY_PEM`). Their SPKI DER SHA-256 fingerprints are:

| Algorithm | Constant | SPKI DER SHA-256 Fingerprint |
|---|---|---|
| `Ed25519` | `RELEASE_PUBLIC_KEY_PEM` | `28baed14eb1bbf82fd6fb7eee1c0d07bbd39841705c30534305e22af60846ec4` |
| `ML-DSA-65` (`NIST FIPS 204`) | `RELEASE_MLDSA65_PUBLIC_KEY_PEM` | `cf346825910c4b128325ba4875daabe943017d12a33ed09bcf2d0cc94b9da7dc` |

You can recompute these fingerprints directly from the source tree at any time:

```bash
node -e "const c=require('crypto'),rs=require('./services/releaseSignature.js'),k=rs.getPinnedReleasePublicKeys();for(const [n,p] of [['Ed25519',k.ed25519PublicKeyPem],['ML-DSA-65',k.mldsa65PublicKeyPem]]){const d=c.createPublicKey(p).export({type:'spki',format:'der'});console.log(n,c.createHash('sha256').update(d).digest('hex'));}"
```

---

## Verifying SLSA Build Provenance & SBOM (GitHub Artifact Attestations)

Releases built by [`.github/workflows/release.yml`](./.github/workflows/release.yml) publish Sigstore-backed SLSA Build Provenance attestations, CycloneDX SBOM attestations, and standalone SBOM files (`fuin-sbom.cdx.json` in CycloneDX 1.5 format and `fuin-sbom.spdx.json` in SPDX 2.3 format) tying each installer directly to its source commit and workflow run.

Using the [GitHub CLI](https://cli.github.com/):

```bash
# 1. Verify SLSA Build Provenance
gh attestation verify <installer-file> --repo Sombooo/Fuin

# 2. Verify attached CycloneDX SBOM attestation
gh attestation verify <installer-file> --repo Sombooo/Fuin --predicate-type https://cyclonedx.org/bom
```

Replace `<installer-file>` with the downloaded `.dmg`, `.exe`, `.AppImage`, or extension `.zip` file.

---

## Why OS Warnings May Appear

Prebuilt Fuin Desktop installers currently use ad-hoc signing on macOS and are unsigned on Windows (paid Apple Developer ID / notarization and Windows Authenticode certificates are deferred until `v1.0+`). Because of this, macOS Gatekeeper or Windows SmartScreen may show an "unrecognized developer" warning.

Checking both:
1. the detached hybrid **Ed25519 + ML-DSA-65** signature on `SHA256SUMS.txt` (which the built-in desktop updater also enforces automatically before launch), and
2. the **SHA-256 checksum** of your downloaded installer (plus `gh attestation verify` for CI-built releases)

confirms that the file has not been altered or replaced. If you prefer not to run prebuilt binaries at all, you can inspect the source and build locally with `npm ci && npm run package`.
