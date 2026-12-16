# Fuin 1.0.0-Beta.16 — Sürüm Notları (Release Notes)

> **"Güvenlik Sertleştirmesi, Touch ID & Pano Düzeltmeleri ve Kurumsal Test Mimarisi"**  
> *Sürüm:* `1.0.0-beta.16`  
> *Yayın Tarihi:* Aralık 2026  
> *Mimari Standart:* Sıfır Bulut, Çevrimdışı-Öncelikli, P2P Eşitleme  

---

## 🌟 Beta 16 Neler Getiriyor?

Touch ID Keychain algılama dayanıklılığı, Kurtarma Anahtarı yapıştırma ve ana şifre onaylı kopyalama akışı düzeltildi; Türkçe büyük harf yerelleştirmesi ve Kilitle butonu ikon aralığı iyileştirildi, ayrıca 40 suite alan bazlı test, parser fuzzing ve iki kademeli güvenlik CI devreye alındı.

---

## 🛡️ Başlıca Değişiklikler ve İyileştirmeler

1. **Touch ID Dayanıklılığı, Kurtarma Anahtarı Yapıştırma & Ana Şifre Pano Akışı (`main.js`, `renderer/app.js`):**
   - `mainWindow` geçici olarak kapalı veya hazır değilken `checkTouchIdAvailable` üzerinden Keychain kaydının yanlışlıkla temizlenmesi engellendi.
   - Şifremi Unuttum ve Kurtarma Anahtarı giriş alanlarına sağ tık menüsü / `Ctrl+V` / `Cmd+V` yapıştırma desteği ve ana şifre yeniden doğrulaması gereken kopyalama işlemlerinde pano yazma dayanıklılığı güçlendirildi.

2. **Alan Bazlı Test Mimarisi, Parser Fuzzing & İki Kademeli Güvenlik CI (`tests/`, `.github/workflows/`):**
   - 40 masaüstü test paketi `tests/<domain>/` (`crypto`, `storage`, `sync`, `importers`, `extensions`, `security`, `ui`) altına düzenlendi; `--fast`, `--fuzz` ve `--domain=` seçenekleri eklendi.
   - CSV/JSON/Detector, KDBX 4.0, TOTP ve Sync V2 ayrıştırıcıları için deterministik `tests/fuzz/test_parsers_fuzz.js` paketi oluşturuldu.
   - Tüm GitHub Actions iş akışları 40 karakterlik tam commit SHA'larına sabitlendi (PR Kapısı + Nightly Fuzzing & CodeQL SAST) ve `THREAT_MODEL.md` gömülü Hibrit Ed25519 + ML-DSA-65 anahtar durumunu yansıtacak şekilde güncellendi.

3. **Türkçe `İ`/`I` Yerelleştirme & Kilitle Butonu Hizalaması (`renderer/style.css`, `renderer/i18n.js`):**
   - Türkçe arayüzdeki büyük harf (`İ`/`I`) dönüşüm tutarsızlıkları giderildi.
   - Kenar çubuğundaki Kilitle (`.btn-lock-side`) butonunun ikon ve metni arasına Eşitle (`.btn-sync-side`) butonuyla eşleşen `8px` boşluk eklendi.

---

## 🐞 Düzeltilen Hatalar
- `mainWindow` yokken Touch ID Keychain kaydının silinmesine yol açan durum düzeltildi.
- Şifremi Unuttum / Kurtarma Anahtarı ekranında yapıştırma bağlam menüsü ve ana şifre onaylı pano kopyalama kesintileri giderildi.
- Türkçe arayüz başlıklarında görülen `İ` / `I` büyük harf hatası düzeltildi.
- Masaüstü kenar çubuğundaki Kilitle (`Lock`) butonunda ikon ile metnin bitişik görünmesi düzeltildi.

## ⚠️ Bilinen Sorunlar
- macOS (`Developer ID`) ve Windows (`Authenticode`) ticari kod imzalama sertifikaları henüz bulunmadığından kurulumda Gatekeeper veya SmartScreen uyarısı görülebilir; indirme bütünlüğü **Hibrit Ed25519 + ML-DSA-65** imzalarıyla kriptografik olarak doğrulanır.

## ⬆️ Güncelleme
- Kasa formatı değişti mi? Geriye dönük tam uyumludur; mevcut `.enc` kasaları ve yedekleri ek işlem gerekmeden açılır.
- Eklenti güncellemesi gerekli mi? Hayır (`1.0.5` uyumludur).

---

## 📦 Kurulum ve Bütünlük Doğrulama

```bash
# 1. SHA-256 bütünlük kontrolü (macOS / Linux)
sha256sum -c SHA256SUMS.txt

# 2. Hibrit Ed25519 + ML-DSA-65 imza doğrulaması (repo içinden)
npm run release:verify

# veya tekil SHA-256 kontrolü (macOS)
shasum -a 256 Fuin-1.0.0-beta.16-arm64.dmg
```
