# Fuin 1.0.0-Beta.15 — Sürüm Notları (Release Notes)

> **"Atelier 3 Panelli Masaüstü Arayüzü, Mobil Uyumlu Kilit Ekranı & Akıllı LAN Eşitleme"**  
> *Sürüm:* `1.0.0-beta.15`  
> *Yayın Tarihi:* Aralık 2026  
> *Mimari Standart:* Sıfır Bulut, Çevrimdışı-Öncelikli, P2P Eşitleme  

---

## 🌟 Beta 15 Neler Getiriyor?

Fuin Masaüstü, Flutter Mobil sürümle (`v1.0.0-beta.15`) aynı **Warm Dark / Paper** tasarım diline, **Atelier 3 panelli** çalışma alanına ve sadeleştirilmiş kilit ekranına kavuşur. Çift yönlü LAN P2P eşitlemede tür bazlı mükerrer kayıt koruması ve Kurtarma Anahtarı penceresi dahil tüm modal ergonomi iyileştirmeleri tamamlanır.

---

## 🛡️ Başlıca Değişiklikler ve İyileştirmeler

1. **Atelier 3 Panelli Masaüstü Düzeni & Mobil Uyumlu Kilit Ekranı (`renderer/atelier-layout.css`, `renderer/style.css`):**
   - Kenar Çubuğu, Kayıt Listesi ve Detay İnceleyici panelleri `8pt / 4pt` boşluk ölçeği, birleşik `6px / 8px` köşe yarıçapları ve tutarlı `Geist Sans / Geist Mono` tipografisiyle hizalandı.
   - Kilit ekranı mobil `LockScreen` tasarımıyla eşitlendi: `42×42` altıgen amblem, `QUIETLY SECURE` monospace alt başlığı, `44px` giriş/aksiyon alanı, doğal harfli **Kilidi Aç / Unlock** düğmesi ve çerçevesiz (`border: none`) Touch ID düğmesi.
   - Açık ve koyu temalarda AA kontrast belirteçleri ve Ayarlar içindeki iç içe yüzey hiyerarşisi güçlendirildi.

2. **Çift Yönlü LAN P2P Eşitlemede Tekilleştirme Sertleştirmesi (`sync-lan.js`, `renderer/app.js`):**
   - Giriş, kredi kartı, güvenli not, SSH anahtarı ve Passkey kayıtları için tür bazlı benzersiz tekilleştirme anahtarları uygulanarak Masaüstü ↔ Mobil eşitlemede kopya kayıt oluşumu önlendi.

3. **Modallar, Kurtarma Anahtarı Düzeni & Erişilebilirlik (`renderer/index.html`, `renderer/modules/atelierInspector.js`):**
   - Kurtarma Anahtarı modalında **Acil Durum Kiti İndir (.html)** ve **Kaydettim, Kapat** düğmeleri 2 sütunlu yan yana düzene alındı.
   - Modallar sabit başlık / alt çubuk ve kaydırılabilir gövde yapısına geçirildi; `prefers-reduced-motion` ile klavye odak halkası (`:focus-visible`) uyumluluğu iyileştirildi.

---

## 🐞 Düzeltilen Hatalar
- `onLanSyncApplied` ve `sync-lan.js` içindeki tür bazlı eşitleme birleştirmesinde farklı kayıt türlerinin yanlışlıkla giriş kaydı olarak tekilleştirilmesi engellendi.
- What's New modalındaki tanımsız CSS değişkenleri ve sabit koyu tema geçersiz kılmaları temizlendi.
- Detay inceleyiciden kopyalanacak alanlarda metin seçimi (`user-select: text`) ve güvenli not satır sonu koruma (`white-space: pre-wrap`) düzeltildi.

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
shasum -a 256 Fuin-1.0.0-beta.15-arm64.dmg
```
