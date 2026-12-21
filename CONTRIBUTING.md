# Contributing to Fuin

Thank you for helping keep Fuin safe, simple, and dependable. Contributions of bug reports, documentation improvements, security fixes, and well-scoped features are welcome.

## Reporting Bugs vs. Security Vulnerabilities

- **Bugs and feature ideas:** Open an issue on [GitHub Issues](https://github.com/Sombooo/Fuin/issues) with clear reproduction steps, your OS, and the Fuin version. Please do not include real passwords, vault files, or personal secrets in issues.
- **Security vulnerabilities:** **Do not open a public issue.** Follow [`SECURITY.md`](./SECURITY.md) to report confidentially via [GitHub Security Advisories](https://github.com/Sombooo/Fuin/security/advisories) or email [hellofuin@gmail.com](mailto:hellofuin@gmail.com).

## Architectural Invariants

Every pull request must preserve Fuin's core guarantees (see [`AGENTS.md`](./AGENTS.md)):

- **Zero cloud & zero telemetry:** Fuin is 100% offline-first. No analytics, tracking, central servers, or background cloud sync.
- **Cryptography:** Use authenticated **AES-256-GCM**, **XChaCha20-Poly1305**, and memory-hard **Argon2id**. Do not introduce plain SHA-256/MD5 password hashing or unauthenticated modes.
- **Optical pairing & LAN P2P sync:** QR codes are strictly for one-time initial device pairing; vault sync runs directly over private LAN / hotspot. Do not break the pairing or merge protocol.
- **Screen protection:** Keep `setContentProtection(true)` (Desktop) and `FLAG_SECURE` (Android) enabled in production.
- **Design system & i18n:** Follow Fuin's Warm Dark / Warm Paper palette and keep Turkish and English translation keys in 1:1 parity.

## Pull Request & Commit Workflow

The `main` branch enforces signed commits, pull requests, and CI checks:

1. Fork or create a feature branch from `main` (for example, `fix/updater-check` or `docs/vault-format`).
2. Keep each PR focused on a single concern.
3. Sign your commits with SSH or GPG (`git commit -S`).
4. Run the local verification commands below before opening a PR.
5. Open a pull request against `main` and wait for **PR Fast Security Gate (Node 24.x)** to pass. When merging, prefer **Merge** or **Squash and merge** so commit signatures remain intact.

## Local Verification

```bash
# Static syntax, const-reassignment, CSP, and packaging checks
npm run lint

# Full automated test suite (crypto, storage, sync, importers, extensions, security, UI)
npm test

# Production dependency vulnerability audit
npm audit --omit=dev

# Independent Python verifier and RFC/NIST self-test
python3 scripts/fuin-decrypt.py --self-test
```

For cryptographic, sync, or packaging changes, please also review [`THREAT_MODEL.md`](./THREAT_MODEL.md) and [`docs/VAULT_FORMAT.md`](./docs/VAULT_FORMAT.md).

## License

By contributing to Fuin, you agree that your contributions will be licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**, matching [`LICENSE`](./LICENSE).
