# Fuin 1.0.0-Beta.17 — Sürüm Notları (Release Notes)

> **"SLSA/SBOM Yayın Hattı, Electron Fuses, Native Zstd Sync V2 & Otomatik Doldurma Sertleştirmesi"**  
> *Sürüm:* `1.0.0-beta.17`  
> *Yayın Tarihi:* Aralık 2026  
> *Mimari Standart:* Sıfır Bulut, Çevrimdışı-Öncelikli, P2P Eşitleme  

---

## 🌟 Beta 17 Neler Getiriyor?

Electron Fuses ve modüler `main/` mimarisiyle çalışma zamanı izolasyonu güçlendirildi; Sync V2 native `libzstd` sıkıştırmasına geçirildi, alan adı doğrulama ve tarayıcı eklentisi (`v1.0.6`) sertleştirildi, ayrıca SLSA Build Provenance, CycloneDX/SPDX SBOM, OpenSSF Scorecard ve bağımsız Python doğrulayıcı devreye alındı.

---

## 🛡️ Başlıca Değişiklikler ve İyileştirmeler

1. **Electron Fuses, Modüler `main/` & SLSA/SBOM Yayın Hattı (`build/afterPack.js`, `main/`, `.github/workflows/`):**
   - Electron Fuses ile çalışma zamanı sertleştirmesi eklendi ve `main.js` modüler `main/` ile `main/ipc/*` bileşenlerine ayrıldı.
   - `package.json` `overrides` üzerinden `plist` `5.2.2` sürümüne sabitlenerek build aracı kaynaklı `GHSA-rwwr-mcmf-whxp` uyarısı giderildi (`npm audit --omit=dev`: `0` zafiyet).
   - Otomatik **SLSA Build Provenance**, **CycloneDX 1.5 / SPDX 2.3 SBOM** üretimi, **OpenSSF Scorecard** izleme ve bağımsız **`scripts/fuin-decrypt.py --self-test`** RFC/NIST doğrulayıcısı eklendi.

2. **Native `libzstd` Sync V2 & Deterministik Yedek Sıralaması (`sync-v2-payload.js`, `main/vaultStorage.js`):**
   - Sync V2 sıkıştırma/açma hattı saf-JS `zstdify` yerine yerel `zlib` native `libzstd` kullanımına geçirildi ve bellek sıfırlaması öncesinde ayrık buffer kopyalaması eklendi.
   - Kasa yedek dosyalarının sıralaması deterministik hale getirildi.

3. **Alan Adı İzolasyonu, Eklenti `v1.0.6` & Sadeleştirilmiş Dokümanlar (`renderer/app.js`, `browser-extension/`, `README.md`):**
   - Masaüstü `normalizeDomain` ayrıştırıcısı `androidapp://` şemalarını reddedip `user:pass@` ön eklerini temizleyecek şekilde sertleştirildi.
   - Tarayıcı eklentisi (`1.0.6`) doldurulabilir form alanı bulunamadığında bekleyen doğrudan doldurma kimliğini (`_pendingDirectFillEntryId`) sıfırlayacak şekilde güncellendi.
   - `README.md`, `CONTRIBUTING.md` ve Warm Dark / Warm Paper dokümantasyonu sadeleştirildi ve eşitlendi.

---

## 🐞 Düzeltilen Hatalar
- Saf-JS `zstdify` kaynaklı aralıklı seviye-3 Zstd frame bozulması (Sync V2) native `libzstd` ile giderildi.
- Build aracı bağımlılığındaki `GHSA-rwwr-mcmf-whxp` (`plist < 5.0.1`) uyarısı `plist@5.2.2` sabitlemesiyle kapatıldı.
- Doldurulabilir form alanı olmadığında eski doğrudan doldurma kimliğinin bellekte kalması giderildi (`browser-extension` `1.0.6`).
- `scripts/fuin-decrypt.py` doğrulayıcısında `cryptography` `InvalidTag` hatası `ValueError` olarak normalize edildi.
- `CONTRIBUTING.md` içindeki kırık `AGENTS.md` bağlantısı kaldırıldı.

## ⚠️ Bilinen Sorunlar
- macOS (`Developer ID`) ve Windows (`Authenticode`) ticari kod imzalama sertifikaları henüz bulunmadığından kurulumda Gatekeeper veya SmartScreen uyarısı görülebilir; indirme bütünlüğü **Hibrit Ed25519 + ML-DSA-65** imzaları, **SLSA Build Provenance** ve **CycloneDX SBOM** ile doğrulanır.

## ⬆️ Güncelleme
- Kasa formatı değişti mi? Geriye dönük tam uyumludur; mevcut `.enc` kasaları ve yedekleri ek işlem gerekmeden açılır.
- Eklenti güncellemesi gerekli mi? Önerilir (`1.0.6`).

---

## 📦 Kurulum ve Bütünlük Doğrulama

```bash
# 1. SHA-256 bütünlük kontrolü (macOS / Linux)
sha256sum -c SHA256SUMS.txt

# 2. Hibrit Ed25519 + ML-DSA-65 imza doğrulaması (repo içinden)
npm run release:verify

# 3. SLSA Build Provenance doğrulaması (GitHub CLI)
gh attestation verify Fuin-1.0.0-beta.17-arm64.dmg --repo Sombooo/Fuin

# veya tekil SHA-256 kontrolü (macOS)
shasum -a 256 Fuin-1.0.0-beta.17-arm64.dmg
```
