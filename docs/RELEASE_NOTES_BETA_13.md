# Fuin 1.0.0-Beta.13 — Sürüm Notları (Release Notes)

> **"Proton Pass CSV & JSON İçe Aktarımı, Güvenlik Sertleştirmesi & Proton Mail Autofill"**  
> *Sürüm:* `1.0.0-beta.13`  
> *Yayın Tarihi:* Aralık 2026  
> *Mimari Standart:* Sıfır Bulut, Çevrimdışı-Öncelikli, P2P Eşitleme  

---

## 🌟 Beta 13 Neler Getiriyor?

Proton Pass CSV ve JSON (`vaults`) formatları için tam içe aktarım desteği, lansman öncesi çekirdek/eklenti/LAN güvenlik sertleştirmesi, mobilde Proton Mail otomatik doldurma eşleşmesi ve Ayarlar içine Fuin Destek kartı eklenir.

---

## 🛡️ Başlıca Değişiklikler ve İyileştirmeler

1. **Proton Pass CSV & JSON İçe Aktarım Desteği (`detector.js`, `csvImporter.js`, `jsonImporter.js`):**
   - Proton Pass CSV dışa aktarımlarında `username` sütunu boşken `email` sütununun düşmesi sorunu çözüldü; `username` boşsa otomatik olarak `email` sütunu alınır, ikisi de dolu ve farklıysa `email` notlara eklenir.
   - `vault` sütunu kategori (`category`) olarak eşlenir; çoklu URL hücreleri, notlar ve Proton Pass JSON (`data.json` içindeki `login`, `note`, `creditCard` ve `vaults`) prototype pollution korumasıyla içe aktarılır.

2. **Çekirdek Güvenlik & LAN Eşitleme Sertleştirmesi (`main.js`, `sync-lan.js`):**
   - LAN eşitlemede kanonik 48 karakterlik hex nonce ve sonlu zaman damgası doğrulaması zorunlu kılındı; kasa kilitliyken cihaz yetkisi iptali engellendi.
   - Kurtarma ve ana şifre çifti (`fuin.recovery` & `fuin.master.enc`) için atomik `.stage` geri alma koruması, kilit/çıkışta SHA-256 sabit-zamanlı pano temizliği ve güncelleyicide 60 sn hareketsizlik zaman aşımı eklendi.

3. **Tarayıcı Eklentisi & Native Host Savunması (`browser-extension/`, `native-host/`):**
   - Tarayıcı eklentisi yalnızca üst çerçeve (`frameId: 0`) ile haberleşir, görünmez/şeffaf (`opacity <= 0.05`) ve `overflow: hidden` tuzak inputları eler, genişletilmiş multi-tenant alan adı izolasyonu uygular.
   - Native Host kurulum betiği yol enjeksiyonuna ve symlinklere karşı sertleştirildi (`0o600`/`0o700` dosya izinleri, `Buffer.concat` boyut sınırı).

4. **Ayarlar & TOTP Motoru:**
   - TOTP motoruna SHA-256 ve SHA-512 algoritma desteği eklendi.
   - Ayarlar ekranının en altına sakin, Warm Dark / Warm Paper uyumlu "Fuin'i Destekle" kartı eklendi.

---

## 🐞 Düzeltilen Hatalar
- Proton Pass CSV içe aktarımında kullanıcı adlarının %80–90 oranında boş gelmesi hatası giderildi.
- `download-update` akışında yazma akışı hatası veya ağ duraksaması durumunda takılma ihtimali giderildi.
- Eklentide gizli/ekran dışı sahte alanlara odaklanma engellendi.

## ⚠️ Bilinen Sorunlar
- macOS (`Developer ID`) ve Windows (`Authenticode`) kod imzalama sertifikaları henüz bulunmadığından kurulumda Gatekeeper veya SmartScreen uyarısı görülebilir (dileyenler doğrudan kaynak koddan derleyebilir).

## ⬆️ Güncelleme
- Kasa formatı değişti mi? Hayır, mevcut `.enc` kasalarıyla tamamen uyumludur.
- Eklenti güncellemesi gerekli mi? Önerilir (`1.0.4`, yeni güvenlik sertleştirmeleri için güncel ZIP veya mağaza paketi kullanılabilir).

---

## 📦 Kurulum ve Bütünlük Doğrulama

```bash
# macOS / Linux
sha256sum -c SHA256SUMS.txt

# veya tekil kontrol (macOS)
shasum -a 256 Fuin-1.0.0-beta.13-arm64.dmg
```
