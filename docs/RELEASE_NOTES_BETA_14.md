# Fuin 1.0.0-Beta.14 — Sürüm Notları (Release Notes)

> **"WebAuthn Passkeys, Kuantum-Sonrası Hibrit İmzalar, SSH Agent & KDBX 4.0"**  
> *Sürüm:* `1.0.0-beta.14`  
> *Yayın Tarihi:* Aralık 2026  
> *Mimari Standart:* Sıfır Bulut, Çevrimdışı-Öncelikli, P2P Eşitleme  

---

## 🌟 Beta 14 Neler Getiriyor?

Masaüstü ve Android 14+ için tam çevrimdışı WebAuthn/FIDO2 Passkey desteği (`ES256`, `EdDSA` ve RFC 9964 `ML-DSA`), yerleşik yerel SSH Agent, çift yönlü KeePass KDBX 4.0 içe/dışa aktarım, `libsodium` bellek temizleme, özel alanlar/etiketler ve zorunlu **Hibrit Ed25519 + ML-DSA-65 (NIST FIPS 204)** sürüm imzalama eklenir.

---

## 🛡️ Başlıca Değişiklikler ve İyileştirmeler

1. **Çevrimdışı WebAuthn / FIDO2 Passkeys (`services/passkeyEngine.js`, `browser-extension/passkey-bridge.js`, Android `CredentialProviderService`):**
   - Tarayıcı eklentisi (`v1.0.5`) ve Android 14+ sistem Credential Manager üzerinden `%100` çevrimdışı Passkey oluşturma ve oturum açma desteği eklendi.
   - `ES256 (-7)`, `EdDSA (-8)` ve gelecek-hazır RFC 9964 Kuantum-Sonrası `ML-DSA-44 / 65 / 87` (`-48`, `-49`, `-50`) desteği eklendi.
   - Çoklu Passkey hesabı olan sitelerde yerel hesap seçici diyalog eklendi; özel anahtarlar yalnızca OS onayı / Touch ID geçtikten sonra bellekte çözülür ve tek kullanımlık bağlamlı token ile imzalanır.
   - Passkey kayıtları ve monoton `signCount` sayaçları Masaüstü ↔ Mobil LAN P2P eşitleme ile güvenle senkronize olur.

2. **Zorunlu Hibrit Kuantum-Sonrası Sürüm İmzalama (`services/releaseSignature.js`, `scripts/sign_release.js`):**
   - Gömülü **Ed25519 + ML-DSA-65 (FIPS 204)** açık anahtarlarıyla `SHA256SUMS.txt.sig` doğrulaması artık fail-closed zorunludur (`releaseSigEnforced: true`).
   - İmzası eksik, bozuk veya uyuşmayan güncellemeler indirilmeden reddedilir.
   - Mobilde uygulama içi güncelleyici için zorunlu SHA-256 (`APK_SHA256_REQUIRED`) ve kurulum öncesi anti-TOCTOU yeniden doğrulama eklendi.

3. **Yerel SSH Agent, Ed25519 Anahtar Üretimi & KDBX 4.0 Taşınabilirliği:**
   - Masaüstünde yerel Unix soket (`0o600`) SSH Agent ve per-imza OS onay akışı (`main/sshAgent.js`) eklendi.
   - Hem Masaüstü hem Mobilde Ed25519 SSH anahtarı oluşturma ve OpenSSH parmak izi doğrulama eklendi.
   - KeePass `KDBX 4.0` (`Argon2id` + `ChaCha20` / `AES-256`) çift yönlü içe/dışa aktarım (Passkey, SSH anahtarı, özel alanlar ve etiketler dahil) ve bağımsız kurtarma betiği (`scripts/fuin-decrypt.js` + `docs/VAULT_FORMAT.md`) eklendi.

4. **Bellek Güvenliği, Tehdit Modeli & Bağımlılık Temizliği:**
   - `services/secureMemory.js` (`sodium-native`) ile hassas tamponların RAM'de güvenli sıfırlanması ve gizli özel alanlar/etiketler eklendi.
   - Eklenti TOTP otomatik kopyalaması web sayfasının clipboard API'si yerine Masaüstü `copy-secure` (30 sn SHA-256 temizlik) üzerinden yönlendirildi.
   - `THREAT_MODEL.md` yayınlandı, CI aksiyonları 40-hex commit SHA'larına sabitlendi ve üretim bağımlılıklarında `npm audit --omit=dev` **0 zafiyet** seviyesine getirildi.

---

## 🐞 Düzeltilen Hatalar
- `download-update` akışında bozuk biçimli `expectedSha256` değerlerinin ağ isteğinden önce anında reddedilmesi sağlandı.
- Android 14–17 sürüm yükseltmelerinde Passkey sağlayıcı önbelleği için Ayarlar bilgi (`i`) ipucu ve `onBeginCreateCredentialRequest` uyumluluğu düzeltildi.
- Mobilde Ayarlar kontrastı, `(i)` bilgi butonları ve ekleme/düzenleme penceresi hizalamaları iyileştirildi.

## ⚠️ Bilinen Sorunlar
- macOS (`Developer ID`) ve Windows (`Authenticode`) ticari kod imzalama sertifikaları henüz bulunmadığından kurulumda Gatekeeper veya SmartScreen uyarısı görülebilir; ancak indirme bütünlüğü artık uygulama içi **Hibrit Ed25519 + ML-DSA-65** imzalarıyla kriptografik olarak doğrulanır.

## ⬆️ Güncelleme
- Kasa formatı değişti mi? Geriye dönük tam uyumludur; yeni kayıt türleri (`passkey`, `ssh_key`, `customFields`, `tags`) mevcut `.enc` kasalarında sorunsuz çalışır.
- Eklenti güncellemesi gerekli mi? **Evet (v1.0.5)** — WebAuthn Passkey köprüsü (`passkey-bridge.js`) ve güvenli TOTP kopyalama için güncel ZIP veya mağaza sürümünü yükleyin.

---

## 📦 Kurulum ve Bütünlük Doğrulama

```bash
# 1. SHA-256 bütünlük kontrolü (macOS / Linux)
sha256sum -c SHA256SUMS.txt

# 2. Hibrit Ed25519 + ML-DSA-65 imza doğrulaması (repo içinden)
npm run release:verify

# veya tekil SHA-256 kontrolü (macOS)
shasum -a 256 Fuin-1.0.0-beta.14-arm64.dmg
```
