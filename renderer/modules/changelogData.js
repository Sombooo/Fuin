// ═══════════════════════════════════════════════════════════════════
// FUIN CHANGELOG DATA
// renderer/modules/changelogData.js
// 100% Offline, static release notes catalog for Fuin ecosystem.
// ═══════════════════════════════════════════════════════════════════

(function(window) {
  'use strict';

  const CHANGELOG_ENTRIES = [
    {
      version: '1.0.0-beta.17',
      tag: 'v1.0.0-beta.17',
      date: 'Aralık 2026',
      dateEn: 'December 2026',
      isCurrent: true,
      title: 'SLSA/SBOM Yayın Hattı, Electron Fuses, Native Zstd Sync V2 & Otomatik Doldurma Sertleştirmesi',
      titleEn: 'SLSA/SBOM Release Pipeline, Electron Fuses, Native Zstd Sync V2 & Autofill Hardening',
      summary: 'Electron Fuses ve modüler main/ mimarisiyle çalışma zamanı izolasyonu güçlendirildi; Sync V2 native libzstd sıkıştırmasına geçirildi, alan adı doğrulama ve tarayıcı eklentisi (v1.0.6) sertleştirildi, ayrıca SLSA Build Provenance, CycloneDX/SPDX SBOM, OpenSSF Scorecard ve bağımsız Python doğrulayıcı devreye alındı.',
      summaryEn: 'Hardens runtime isolation with Electron Fuses and modular main/ IPC architecture, switches Sync V2 to native libzstd compression, strengthens domain normalization and browser extension autofill (v1.0.6), and ships automated SLSA Build Provenance, CycloneDX/SPDX SBOMs, OpenSSF Scorecard, and a standalone Python KAT verifier.',
      highlights: [
        {
          badge: 'security',
          badgeText: 'TEDARİK ZİNCİRİ & FUSES',
          badgeTextEn: 'SUPPLY CHAIN & FUSES',
          icon: 'shield-check',
          title: 'Electron Fuses, Modüler main/ & SLSA/SBOM Yayın Hattı',
          titleEn: 'Electron Fuses, Modular main/ & SLSA/SBOM Release Pipeline',
          desc: 'Electron Fuses (build/afterPack.js) ve modüler main/ + main/ipc/* ayrımı devreye alındı; plist 5.2.2 sabitlemesiyle GHSA-rwwr-mcmf-whxp giderildi, SLSA Build Provenance, CycloneDX 1.5 / SPDX 2.3 SBOM, OpenSSF Scorecard ve bağımsız scripts/fuin-decrypt.py RFC/NIST doğrulayıcısı eklendi.',
          descEn: 'Enables Electron Fuses (build/afterPack.js) and modular main/ + main/ipc/* separation, pins plist to 5.2.2 to resolve GHSA-rwwr-mcmf-whxp, and adds SLSA Build Provenance, CycloneDX 1.5 / SPDX 2.3 SBOMs, OpenSSF Scorecard, and a standalone scripts/fuin-decrypt.py RFC/NIST verifier.'
        },
        {
          badge: 'sync',
          badgeText: 'SYNC V2 & DEPOLAMA',
          badgeTextEn: 'SYNC V2 & STORAGE',
          icon: 'refresh',
          title: 'Native libzstd Sync V2 & Deterministik Yedek Sıralaması',
          titleEn: 'Native libzstd Sync V2 & Deterministic Backup Ordering',
          desc: 'Sync V2 sıkıştırma/açma hattı saf-JS zstdify yerine yerel zlib native libzstd kullanımına geçirildi ve bellek sıfırlaması öncesi ayrık buffer kopyalaması eklendi; kasa yedek sıralaması deterministik hale getirildi.',
          descEn: 'Switches Sync V2 compression/decompression from pure-JS zstdify to native zlib libzstd with detached buffer cloning before zeroization, and makes vault backup ordering deterministic.'
        },
        {
          badge: 'extension',
          badgeText: 'EKLENTİ v1.0.6 & DOKÜMANLAR',
          badgeTextEn: 'EXTENSION v1.0.6 & DOCS',
          icon: 'puzzle',
          title: 'Alan Adı İzolasyonu, Eklenti v1.0.6 & Sadeleştirilmiş Dokümanlar',
          titleEn: 'Domain Isolation, Extension v1.0.6 & Simplified Docs',
          desc: 'Masaüstü normalizeDomain ayrıştırıcısı androidapp:// şemalarını reddedip user:pass@ ön eklerini temizler; tarayıcı eklentisi (v1.0.6) form alanı bulunamadığında bekleyen doğrudan doldurma kimliğini sıfırlar; README.md, CONTRIBUTING.md ve Warm Dark / Warm Paper dokümantasyonu sadeleştirildi.',
          descEn: 'Hardens desktop normalizeDomain to reject androidapp:// schemes and strip user:pass@ prefixes, updates the browser extension (v1.0.6) to clear stale direct-fill IDs when no fillable field exists, and streamlines README.md, CONTRIBUTING.md, and Warm Dark / Warm Paper docs.'
        }
      ]
    },
    {
      version: '1.0.0-beta.16',
      tag: 'v1.0.0-beta.16',
      date: 'Aralık 2026',
      dateEn: 'December 2026',
      isCurrent: false,
      title: 'Güvenlik Sertleştirmesi, Touch ID & Pano Düzeltmeleri ve Kurumsal Test Mimarisi',
      titleEn: 'Security Hardening, Touch ID & Clipboard Fixes, and Enterprise Test Architecture',
      summary: 'Touch ID Keychain algılama dayanıklılığı, Kurtarma Anahtarı yapıştırma ve ana şifre onaylı kopyalama akışı düzeltildi; Türkçe büyük harf yerelleştirmesi ve Kilitle butonu ikon aralığı iyileştirildi, ayrıca 40 suite alan bazlı test, parser fuzzing ve iki kademeli güvenlik CI devreye alındı.',
      summaryEn: 'Hardens Touch ID Keychain detection and fixes Recovery Key paste/reprompt clipboard flows, refines Turkish uppercase localization and Lock button icon spacing, and introduces domain-based test architecture, deterministic parser fuzzing, and two-tier security CI.',
      highlights: [
        {
          badge: 'security',
          badgeText: 'KİLİT & PANO',
          badgeTextEn: 'LOCK & CLIPBOARD',
          icon: 'key',
          title: 'Touch ID Dayanıklılığı, Kurtarma Anahtarı Yapıştırma & Ana Şifre Pano Akışı',
          titleEn: 'Touch ID Keychain Resilience, Recovery Key Paste & Reprompt Clipboard Flow',
          desc: 'Electron penceresi gizli/kapalı durumdayken Touch ID Keychain kaydının erken silinmesi önlendi; Kurtarma Anahtarı alanlarına sağ tık/Ctrl+V yapıştırma ve ana şifre onayı sonrası kesintisiz pano kopyalama güvenilirliği sağlandı.',
          descEn: 'Prevents premature Touch ID Keychain record deletion when mainWindow is temporarily unavailable, enables reliable paste/context-menu handling in Recovery Key inputs, and stabilizes master-password-reprompted clipboard copies.'
        },
        {
          badge: 'security',
          badgeText: 'TEST & CI KAPISI',
          badgeTextEn: 'TEST & CI GATE',
          icon: 'shield-check',
          title: 'Alan Bazlı Test Mimarisi, Parser Fuzzing & İki Kademeli Güvenlik CI',
          titleEn: 'Domain-Based Test Suite, Parser Fuzzing & Two-Tier Security CI',
          desc: '40 test paketi alan klasörlerine (tests/<domain>/) ayrıldı, CSV/JSON/KDBX/TOTP/SyncV2 ayrıştırıcıları için deterministik fuzzing paketi eklendi, SHA-sabitli PR + Nightly/CodeQL iş akışları ve THREAT_MODEL.md güncellendi.',
          descEn: 'Reorganized 40 suites into tests/<domain>/ folders, added deterministic fuzzing for CSV/JSON/KDBX/TOTP/SyncV2 parsers, deployed SHA-pinned PR + Nightly/CodeQL workflows, and updated THREAT_MODEL.md.'
        },
        {
          badge: 'ui',
          badgeText: 'ARAYÜZ & YERELLEŞTİRME',
          badgeTextEn: 'UI & L10N',
          icon: 'sparkles',
          title: 'Türkçe İ/I Büyük Harf Düzeltmeleri & Kilitle Butonu İkon Aralığı',
          titleEn: 'Turkish İ/I Uppercase Fixes & Sidebar Lock Button Spacing',
          desc: 'Türkçe arayüzde başlık ve etiket dönüşümlerindeki İ/I tutarsızlıkları giderildi; kenar çubuğundaki Kilitle (Lock) butonunun ikon ve metin aralığı Eşitle (Sync) butonuyla aynı 8px boşluğa hizalandı.',
          descEn: 'Fixed Turkish locale İ/I uppercasing inconsistencies across headings/badges and aligned the sidebar Lock button icon-to-text gap to match the Sync button (8px).'
        }
      ]
    },
    {
      version: '1.0.0-beta.15',
      tag: 'v1.0.0-beta.15',
      date: 'Aralık 2026',
      dateEn: 'December 2026',
      isCurrent: false,
      title: 'Atelier 3 Panelli Masaüstü Arayüzü, Mobil Uyumlu Kilit Ekranı & Akıllı LAN Eşitleme',
      titleEn: 'Atelier 3-Pane Desktop UI, Mobile-Harmonized Lock Screen & Smarter LAN Sync',
      summary: 'Masaüstü arayüzü mobil sürümle aynı Warm Dark/Paper tasarım diline, 3 panelli (Kenar Çubuğu · Liste · Detay İnceleyici) çalışma düzenine ve birleştirilmiş kilit ekranına kavuşur; LAN P2P eşitleme yineleme koruması ve ayar katman hiyerarşisi güçlendirilir.',
      summaryEn: 'Brings the Atelier 3-pane workspace (Sidebar · List · Detail Inspector), a Mobile-harmonized Lock Screen, unified Geist Sans/Mono typography, stronger LAN P2P duplicate prevention, and cleaner modal/settings hierarchy to Desktop.',
      highlights: [
        {
          badge: 'ui',
          badgeText: 'ATELIER ARAYÜZ',
          badgeTextEn: 'ATELIER UI',
          icon: 'layers',
          title: '3 Panelli Masaüstü Düzeni & Mobil Uyumlu Kilit Ekranı',
          titleEn: '3-Pane Desktop Workspace & Mobile-Harmonized Lock Screen',
          desc: '42×42 altıgen amblemli sade kilit ekranı ("Kilidi Aç" / "Unlock" & çerçevesiz Touch ID), 8pt/4pt boşluk düzeni, kenar çubuğu–liste–detay bölünmüş görünüm ve daha net Ayarlar katman kontrastı eklendi.',
          descEn: 'Introduces a unified lock screen with 42×42 hexagon emblem, natural-case Unlock button, borderless Touch ID, 8pt/4pt spacing rhythm, 3-pane vault navigation, and clearer Settings surface contrast.'
        },
        {
          badge: 'sync',
          badgeText: 'LAN P2P EŞİTLEME',
          badgeTextEn: 'LAN P2P SYNC',
          icon: 'refresh',
          title: 'Çift Yönlü Eşitlemede Tür Bazlı Tekilleştirme Sertleştirmesi',
          titleEn: 'Type-Aware Deduplication Hardening in Two-Way LAN Sync',
          desc: 'Masaüstü ve Flutter Mobil eşitlemesinde giriş, kart, güvenli not, SSH anahtarı ve Passkey kayıtlarının çakışma veya mükerrer kopya oluşturmaması için tür bazlı benzersiz anahtar tekilleştirmesi eklendi.',
          descEn: 'Hardens LAN sync deduplication across Desktop and Flutter Mobile with explicit per-type keys for logins, cards, notes, SSH keys, and Passkeys while preserving tombstone deletions.'
        },
        {
          badge: 'ux',
          badgeText: 'MODALLAR & ERİŞİLEBİLİRLİK',
          badgeTextEn: 'MODALS & A11Y',
          icon: 'sparkles',
          title: 'Kurtarma Anahtarı Düzeni, Esnek Modallar & GPU Dostu Hareket',
          titleEn: 'Recovery Key Split Footer, Scrollable Modals & GPU-Safe Motion',
          desc: 'Kurtarma Anahtarı yenileme penceresindeki "Acil Durum Kiti İndir" ve "Kaydettim, Kapat" butonları yan yana hizalandı; sabit başlık/alt çubuklu kaydırılabilir modal yapısı ve prefers-reduced-motion desteği güçlendirildi.',
          descEn: 'Aligns Emergency Kit and Close actions side by side in the Recovery Key modal, upgrades modals to fixed header/footer scroll containers, and enforces prefers-reduced-motion compliance.'
        }
      ]
    },
    {
      version: '1.0.0-beta.14',
      tag: 'v1.0.0-beta.14',
      date: 'Aralık 2026',
      dateEn: 'December 2026',
      isCurrent: false,
      title: 'WebAuthn Passkeys, Kuantum-Sonrası Hibrit İmzalar, SSH Agent & KDBX 4.0',
      titleEn: 'WebAuthn Passkeys, Post-Quantum Hybrid Signatures, SSH Agent & KDBX 4.0',
      summary: 'Masaüstü ve Android 14+ için tam çevrimdışı WebAuthn/FIDO2 Passkey desteği (ES256, EdDSA ve RFC 9964 ML-DSA), yerleşik SSH Agent, tam KDBX 4.0 içe/dışa aktarım, libsodium bellek koruması ve zorunlu Hibrit Ed25519 + ML-DSA-65 sürüm imzalama eklenir.',
      summaryEn: 'Introduces 100% offline WebAuthn/FIDO2 Passkeys on Desktop and Android 14+ (ES256, EdDSA & RFC 9964 ML-DSA), a built-in local SSH Agent, full KDBX 4.0 import/export, libsodium memory wiping, and mandatory Hybrid Ed25519 + ML-DSA-65 release signature enforcement.',
      highlights: [
        {
          badge: 'security',
          badgeText: 'PASSKEYS & PQC',
          badgeTextEn: 'PASSKEYS & PQC',
          icon: 'key',
          title: 'Çevrimdışı WebAuthn Passkeys (ES256, EdDSA & RFC 9964 ML-DSA)',
          titleEn: 'Offline WebAuthn Passkeys (ES256, EdDSA & RFC 9964 ML-DSA)',
          desc: 'Tarayıcı eklentisi (v1.0.5) ve Android 14+ CredentialProviderService ile yerel Passkey oluşturma/giriş; çoklu hesap seçici, onay öncesi özel anahtar şifreli tutma ve Masaüstü ↔ Mobil LAN P2P eşitlemesi eklendi.',
          descEn: 'Adds native Passkey registration & sign-in via the browser extension (v1.0.5) and Android 14+ CredentialProviderService, with multi-account selection, post-approval private key decryption, and Desktop ↔ Mobile LAN P2P sync.'
        },
        {
          badge: 'security',
          badgeText: 'HİBRİT İMZA',
          badgeTextEn: 'HYBRID SIGNING',
          icon: 'shield-check',
          title: 'Zorunlu Ed25519 + ML-DSA-65 (FIPS 204) Güncelleme Doğrulaması',
          titleEn: 'Mandatory Ed25519 + ML-DSA-65 (FIPS 204) Update Verification',
          desc: 'Masaüstü güncelleyici artık gömülü Hibrit Ed25519 + ML-DSA-65 açık anahtarlarıyla SHA256SUMS.txt.sig imzasını fail-closed doğrular; mobil güncelleyicide ise APK SHA-256 doğrulaması ve TOCTOU koruması zorunlu kılındı.',
          descEn: 'The desktop updater now enforces fail-closed Hybrid Ed25519 + ML-DSA-65 signature verification on SHA256SUMS.txt.sig against pinned public keys, while mobile self-updates require mandatory SHA-256 + anti-TOCTOU re-verification.'
        },
        {
          badge: 'vault',
          badgeText: 'SSH & KDBX 4.0',
          badgeTextEn: 'SSH & KDBX 4.0',
          icon: 'key',
          title: 'Yerel SSH Agent, Ed25519 Anahtar Üretimi & KDBX 4.0 Tam Desteği',
          titleEn: 'Local SSH Agent, Ed25519 Keygen & Full KDBX 4.0 Portability',
          desc: 'Masaüstünde yerel Unix soket SSH Agent + Touch ID/onay akışı, her iki platformda Ed25519 SSH anahtarı oluşturma, KeePass KDBX 4.0 (Argon2id + ChaCha20/AES-256) içe/dışa aktarım ve açık kaynak bağımsız kurtarma aracı (fuin-decrypt.js) eklendi.',
          descEn: 'Adds a local Unix-socket SSH Agent with Touch ID/approval on Desktop, Ed25519 SSH key generation on both platforms, bidirectional KeePass KDBX 4.0 (Argon2id + ChaCha20/AES-256), and the standalone open-source decrypt tool (fuin-decrypt.js).'
        },
        {
          badge: 'mobile',
          badgeText: 'BELLEK & TEHDİT MODELİ',
          badgeTextEn: 'MEMORY & HARDENING',
          icon: 'smartphone',
          title: 'libsodium Bellek Kilidi, Özel Alanlar, Etiketler & 0 Bağımlılık Açığı',
          titleEn: 'libsodium Memory Protection, Custom Fields, Tags & Zero Audit Vulns',
          desc: 'Hassas veriler RAM içinde libsodium ile korunup temizlenir; özel alanlar/etiketler eklendi, TOTP otomatik kopyalama masaüstü copy-secure köprüsüne taşındı ve üretim npm audit 0 zafiyete indirildi.',
          descEn: 'Protects and zeroizes secrets in RAM with libsodium, adds custom fields and tags, routes extension TOTP auto-copy through Desktop copy-secure, and reaches 0 production npm audit vulnerabilities.'
        }
      ]
    },
    {
      version: '1.0.0-beta.13',
      tag: 'v1.0.0-beta.13',
      date: 'Aralık 2026',
      dateEn: 'December 2026',
      isCurrent: false,
      title: 'Proton Pass CSV & JSON İçe Aktarımı, Güvenlik Sertleştirmesi & Proton Mail Autofill',
      titleEn: 'Proton Pass CSV & JSON Import, Security Hardening & Proton Mail Autofill',
      summary: 'Proton Pass CSV ve JSON (vaults) formatları için tam içe aktarım desteği, lansman öncesi çekirdek/eklenti/LAN güvenlik sertleştirmesi, mobilde Proton Mail otomatik doldurma eşleşmesi ve Ayarlar içine Fuin Destek kartı eklenir.',
      summaryEn: 'Adds full Proton Pass CSV and JSON export support, pre-launch core/extension/LAN security hardening, Proton Mail Android autofill package matching, and a quiet Support Fuin card in Settings.',
      highlights: [
        {
          badge: 'vault',
          badgeText: 'PROTON PASS AKTARIMI',
          badgeTextEn: 'PROTON PASS IMPORT',
          icon: 'key',
          title: 'Proton Pass CSV & JSON (Kasa, E-posta, 2FA, Kart & Not)',
          titleEn: 'Proton Pass CSV & JSON (Vaults, Email, 2FA, Cards & Notes)',
          desc: 'Proton Pass CSV dışa aktarımlarında username sütunu boşken email sütununun düşmesi sorunu çözüldü; vault kategorileri, çoklu URL\'ler, notlar, kredi kartları ve Proton JSON (data.json) desteği prototype pollution korumasıyla eklendi.',
          descEn: 'Fixes missing email identifiers when Proton Pass CSV leaves username blank; maps vault categories, multi-URLs, notes, credit cards, and Proton JSON (data.json) with prototype pollution guards.'
        },
        {
          badge: 'security',
          badgeText: 'ÇEKİRDEK GÜVENLİK',
          badgeTextEn: 'CORE SECURITY',
          icon: 'shield-check',
          title: 'LAN Replay Sertleştirmesi, Çift Dosyalı Rollback & Pano Temizliği',
          titleEn: 'LAN Replay Hardening, Dual-File Rollback & Managed Clipboard Wipe',
          desc: 'LAN eşitlemede kanonik hex nonce ve sonlu zaman damgası doğrulaması zorunlu kılındı; kurtarma çifti için atomik .stage geri alma, kilit/çıkışta SHA-256 kontrollü pano temizliği ve güncelleyicide 60 sn duraksama koruması eklendi.',
          descEn: 'Enforces canonical hex nonces and finite timestamps in LAN sync; adds dual-file atomic rollback for recovery pairs, constant-time clipboard clearing on lock/quit, and a 60s updater stall guard.'
        },
        {
          badge: 'extension',
          badgeText: 'EKLENTİ & KÖPRÜ',
          badgeTextEn: 'EXTENSION & BRIDGE',
          icon: 'puzzle',
          title: 'Üst Çerçeve İzolasyonu, CSS Clickjacking Filtresi & Wrapper Güvenliği',
          titleEn: 'Top-Frame Isolation, CSS Clickjacking Filter & Wrapper Hardening',
          desc: 'Tarayıcı eklentisi yalnızca frameId: 0 ile haberleşir, şeffaf/gizli overflow tuzaklarını eler ve genişletilmiş multi-tenant alan adı izolasyonu uygular; Native Host kurulum betiği yol enjeksiyonu ve symlinklere karşı sertleştirildi.',
          descEn: 'Restricts extension tab messaging to frameId: 0, filters hidden/transparent overflow traps, expands multi-tenant isolation, and hardens Native Host wrapper scripts against path injection and symlinks.'
        },
        {
          badge: 'mobile',
          badgeText: 'MOBİL & DESTEK',
          badgeTextEn: 'MOBILE & SUPPORT',
          icon: 'heart',
          title: 'Proton Mail Android Autofill, Minimum İzinler & Destek Kartı',
          titleEn: 'Proton Mail Android Autofill, Minimal Permissions & Support Card',
          desc: 'Mobilde ch.protonmail.android için sertifika korumalı alan adı eşleşmesi ve Compose sanal alan algılaması eklendi; gereksiz Android izinleri manifestten kaldırıldı ve Ayarlar altına sade Fuin\'i Destekle kartı konuldu.',
          descEn: 'Adds APK-cert-gated ch.protonmail.android domain matching and Compose leaf input detection on Android, strips unused manifest permissions via tools:node="remove", and adds a quiet Support Fuin card in Settings.'
        }
      ]
    },
    {
      version: '1.0.0-beta.12',
      tag: 'v1.0.0-beta.12',
      date: 'Kasım 2026',
      dateEn: 'November 2026',
      isCurrent: false,
      title: 'Native Android Pano Güvenliği, Uygulama İçi Güncelleyici & Acil Durum Kiti Düzeltmeleri',
      titleEn: 'Native Android Clipboard Security, In-App Updater Reliability & Emergency Kit Fixes',
      summary: 'Fuin Mobile için native EXTRA_IS_SENSITIVE + AlarmManager + clearPrimaryClip() pano koruması, Masaüstü uygulama içi güncelleyicide çift tıklama/atomik indirme düzeltmesi, Acil Durum Kiti kurtarma anahtarı senkronizasyonu ve sadeleştirilmiş eklenti ayarları sunar.',
      summaryEn: 'Delivers native Android EXTRA_IS_SENSITIVE + AlarmManager + clearPrimaryClip() clipboard protection for Fuin Mobile, desktop in-app updater double-trigger & atomic download fixes, up-to-date Emergency Kit recovery key sync, and streamlined browser extension settings.',
      highlights: [
        {
          badge: 'mobile',
          badgeText: 'MOBİL GÜVENLİK',
          badgeTextEn: 'MOBILE SECURITY',
          icon: 'smartphone',
          title: 'Native Android Pano Koruması (EXTRA_IS_SENSITIVE & AlarmManager)',
          titleEn: 'Native Android Clipboard Protection (EXTRA_IS_SENSITIVE & AlarmManager)',
          desc: 'Fuin Mobile artık kopyalanan şifre ve kurtarma anahtarlarını Android 13+ üzerinde hassas (EXTRA_IS_SENSITIVE) işaretler, arka planda AlarmManager + BroadcastReceiver ile clearPrimaryClip() çalıştırır ve harici kullanıcı kopyalarını OnPrimaryClipChangedListener ile korur.',
          descEn: 'Fuin Mobile now flags copied secrets and recovery keys as EXTRA_IS_SENSITIVE on Android 13+, wipes expired clips in the background via AlarmManager + clearPrimaryClip(), and preserves newer user copies with OnPrimaryClipChangedListener.'
        },
        {
          badge: 'security',
          badgeText: 'GÜNCELLEYİCİ',
          badgeTextEn: 'UPDATER',
          icon: 'shield-check',
          title: 'Güvenilir Uygulama İçi Güncelleyici (.part Atomik İndirme)',
          titleEn: 'Reliable In-App Updater (.part Atomic Downloads)',
          desc: 'Kurulumu Başlat tıklandığında indirilen .dmg dosyasını sıfırlayan çift olay dinleyicisi hatası giderildi; indirmeler artık geçici .part dosyasına yazılıp boyut doğrulaması sonrası atomik taşınır.',
          descEn: 'Fixed the duplicate click listener bug that truncated downloaded .dmg images upon install launch; updates now stream to a temporary .part file and atomically rename after size verification.'
        },
        {
          badge: 'vault',
          badgeText: 'KURTARMA & YEDEK',
          badgeTextEn: 'RECOVERY & BACKUP',
          icon: 'key',
          title: 'Acil Durum Kiti Anahtar Senkronizasyonu & Yedek Geçmişi UI',
          titleEn: 'Emergency Kit Key Sync & Backup History Polish',
          desc: 'Kurtarma anahtarı yenilendiğinde veya doğrulandığında Argon2id + AES-256-GCM zarfı korunarak Acil Durum Kitine her oturumda güncel anahtar aktarılır; Otomatik Yedekler kaydırma çubuğu warm-dark temaya uyarlandı.',
          descEn: 'Preserves an Argon2id + AES-256-GCM envelope when regenerating or verifying recovery keys so Emergency Kit exports always match across lock/unlock cycles; styled Backup History scrollbars to match the warm-dark palette.'
        },
        {
          badge: 'extension',
          badgeText: 'EKLENTİ AYARLARI',
          badgeTextEn: 'EXTENSION UI',
          icon: 'puzzle',
          title: 'Sıfır Kurulumlu Tarayıcı Eklentisi Ayar Kartı',
          titleEn: 'Zero-Setup Browser Extension Settings Card',
          desc: 'Resmi Chrome Web Store ve Firefox eklenti kimlikleri yerleşik olarak bağlandığı için Ayarlar kartı gereksiz ID rozetleri ve manuel geliştirici alanından arındırıldı.',
          descEn: 'With official Chrome Web Store and Firefox extension bridges built in, Settings removes cluttered raw ID badges and manual developer inputs for a calm, ready-to-use overview.'
        }
      ]
    },
    {
      version: '1.0.0-beta.11',
      tag: 'v1.0.0-beta.11',
      date: 'Kasım 2026',
      dateEn: 'November 2026',
      isCurrent: false,
      title: '2FA QR Tarayıcı, Eklenti Protokol Kontrolü & Kart/Not Kopyalama ve Taşınabilir Yedek Eşliği',
      titleEn: '2FA QR Scanner, Extension Protocol Handshake & Card/Note Copy, and Portable Backup Parity',
      summary: 'Native-Host ↔ Eklenti protokol sürüm el sıkışması, eklenti açılır penceresinde sıfır-bilgi Kredi Kartı & Güvenli Not kopyalama, Mobil 2FA QR tarayıcı, tek adım biyometrik kilit açma, çapraz platform .fuin yedekleme eşliği ve LAN Eşitleme Hotspot rehberliği sunar.',
      summaryEn: 'Brings Native-Host <-> Extension protocol version handshake, zero-knowledge Credit Card & Secure Note copy in the extension popup, Mobile 2FA QR scanner, single-step biometric unlock, cross-platform .fuin backup parity, and LAN Sync AP Isolation / Hotspot guidance.',
      highlights: [
        {
          badge: 'extension',
          badgeText: 'EKLENTİ & KÖPRÜ',
          badgeTextEn: 'EXTENSION & BRIDGE',
          icon: 'puzzle',
          title: 'Protokol Sürüm Kontrolü & Eklentide Kart/Not Kopyalama',
          titleEn: 'Protocol Version Handshake & Extension Card/Note Copy',
          desc: 'Native Host ve tarayıcı eklentisi arasında zorunlu protokol el sıkışması (PROTOCOL_VERSION=1) devreye alındı; eklenti açılır penceresine Girişler, Kartlar ve Notlar sekmeleri eklenerek 30 sn otomatik temizlemeli sıfır-bilgi kopyalama sağlandı.',
          descEn: 'Enforces protocol version handshake (PROTOCOL_VERSION=1) between Native Host and browser extension; adds Logins, Cards, and Notes tabs in the popup with 30s auto-clearing zero-knowledge copy via Desktop.'
        },
        {
          badge: 'crypto',
          badgeText: 'İÇE AKTAR & 2FA',
          badgeTextEn: 'IMPORT & 2FA',
          icon: 'key',
          title: 'Evrensel 2FA QR Çözücü & Taşınabilir .fuin / CSV / JSON Aktarım',
          titleEn: 'Universal 2FA QR Parser & Portable .fuin / CSV / JSON Import Parity',
          desc: 'Masaüstü ve Mobilde otpauth:// QR URI ayrıştırma, Bitwarden/1Password/Chrome CSV-JSON kart ve güvenli not içe aktarma ile Argon2id/PBKDF2 çapraz şifreli .fuin yedek uyumluluğu tamamlandı.',
          descEn: 'Unifies otpauth:// QR URI parsing, Bitwarden/1Password/Chrome CSV & JSON card/note importers, and cross-platform Argon2id/PBKDF2 .fuin backup portability across Desktop and Mobile.'
        },
        {
          badge: 'mobile',
          badgeText: 'MOBİL',
          badgeTextEn: 'MOBILE',
          icon: 'smartphone',
          title: 'Fuin Mobile 2FA QR Tarayıcı, Canlı TOTP & Tek Adım Biyometrik Kilit',
          titleEn: 'Fuin Mobile 2FA QR Scanner, Live TOTP & Single-Step Biometric Unlock',
          desc: 'Android tam ekran kamera düzeni düzeltildi, canlı 30 sn 2FA TOTP sayacı kartlara eklendi ve kilit açılışındaki çift biyometrik onay tek adıma indirildi.',
          descEn: 'Fixes full-screen Android QR camera layout, adds live 30s 2FA TOTP countdown codes directly to vault items, and streamlines unlock to a single biometric prompt.'
        },
        {
          badge: 'security',
          badgeText: 'AĞ & GÜVENLİK',
          badgeTextEn: 'SYNC & SECURITY',
          icon: 'shield-check',
          title: 'AP İzolasyonu (Hotspot) Rehberliği & Reprompt Koruması',
          titleEn: 'LAN Sync AP Isolation Guidance & Reprompt Protection',
          desc: 'Kurumsal/yurt Wi-Fi ağlarında LAN eşitlemesi zaman aşımı ve hata pencerelerine Kişisel Erişim Noktası (Hotspot) rehberliği eklendi; korumalı kart/not kayıtlarının eklentiden sessiz kopyalanması engellendi.',
          descEn: 'Adds Personal Hotspot guidance for AP-isolated corporate/dorm Wi-Fi during LAN sync and blocks silent extension copy on reprompt-protected cards and notes.'
        }
      ]
    },
    {
      version: '1.0.0-beta.10',
      tag: 'v1.0.0-beta.10',
      date: 'Kasım 2026',
      dateEn: 'November 2026',
      isCurrent: false,
      title: 'Kredi Kartı & Güvenli Not Kasası, Otomatik Formatlama ve Kurumsal Güvenlik Denetimi',
      titleEn: 'Credit Card & Secure Note Vault, Auto-Formatting, and Enterprise Security Audit',
      summary: 'Kredi kartı ve şifreli güvenli not kasa türleri, otomatik 4\'lü kart numarası/CVV/SKT formatlayıcı, dinamik TR/EN anlık dil desteği ve kurumsal seviye siber güvenlik denetimi doğrulaması getirir.',
      summaryEn: 'Introduces Credit Card and Secure Note vault item types, auto-formatting for card numbers/CVV/expiry, dynamic TR/EN live language switching, and comprehensive enterprise security audit verification.',
      highlights: [
        {
          badge: 'vault',
          badgeText: 'KART KASASI',
          badgeTextEn: 'CARD VAULT',
          icon: 'credit-card',
          title: 'Kredi Kartı Kasası & Akıllı Otomatik Formatlama',
          titleEn: 'Credit Card Vault & Smart Auto-Formatting',
          desc: 'Kart numaralarını yazarken otomatik 4\'lü gruplama, AA/YY son kullanma tarihi ve CVV maskeleme; Visa, Mastercard, Troy marka tespiti ve tek tıkla güvenli kopyalama eklendi.',
          descEn: 'Auto-formats card numbers into 4-digit groups, MM/YY expiry and CVV masks; automatically detects Visa, Mastercard, Troy, and provides one-click secure clipboard copy.'
        },
        {
          badge: 'notes',
          badgeText: 'GÜVENLİ NOT',
          badgeTextEn: 'SECURE NOTE',
          icon: 'file-text',
          title: 'AES-256-GCM Şifreli Güvenli Notlar',
          titleEn: 'AES-256-GCM Encrypted Secure Notes',
          desc: 'Kurtarma kodları, sunucu anahtarları veya özel notlar için sıfır bilgi mimarisinde güvenli not saklama ve kopyalama desteği sunuldu.',
          descEn: 'Store private recovery codes, server keys, or confidential notes with zero-knowledge AES-256-GCM encryption and one-click copy.'
        },
        {
          badge: 'ui',
          badgeText: 'ARAYÜZ & İ18N',
          badgeTextEn: 'UI & I18N',
          icon: 'layout',
          title: 'Dinamik Çoklu Dil Eşliği ve Arayüz Cilalaması',
          titleEn: 'Dynamic Multi-Language Parity & UI Polish',
          desc: 'Kart/Not modalı açıkken anlık TR/EN dil geçişi, nötr İsim Soyisim yer tutucusu, 2FA flexbox boşluğu ve kenarlıksız Touch ID butonu ile kusursuz Warm Dark UX sağlandı.',
          descEn: 'Live TR/EN language switching in open modals, neutral name placeholders, 2FA flexbox spacing, and borderless Touch ID styling aligned with Fuin design guidelines.'
        },
        {
          badge: 'security',
          badgeText: 'GÜVENLİK',
          badgeTextEn: 'SECURITY',
          icon: 'shield-check',
          title: 'Kapsamlı Güvenlik Denetimi & Depo Hijyeni',
          titleEn: 'Comprehensive Security Audit & Repo Hygiene',
          desc: 'AST regex sızıntı taraması (0 sızıntı), işletim sistemi kalıntılarının temizliği, electron-builder kurulum boyutu optimizasyonu ve 29/29 test paketi ile sıfır regresyon garantilendi.',
          descEn: 'AST regex secret leak scanning (0 leaks found), OS artifact purge, electron-builder packaging optimization, and 29/29 test suite pass guaranteeing zero regressions.'
        }
      ]
    },
    {
      version: '1.0.0-beta.9',
      tag: 'v1.0.0-beta.9',
      date: 'Kasım 2026',
      dateEn: 'November 2026',
      isCurrent: false,
      title: 'SHA-256 Yedek Geçmişi, Kurtarma Anahtarı Doğrulama & Acil Durum Kiti Yenilemesi',
      titleEn: 'SHA-256 Backup History, Recovery Key Self-Test & Emergency Kit Redesign',
      summary: 'SHA-256 bütünlük doğrulamalı kasa yedek günlüğü, anlık yedek geri yükleme, şifreli .fuin yedeği, Kurtarma Anahtarı kendi kendine doğrulama (Self-Test) ve yenilenen çevrimdışı Acil Durum Kiti sunar.',
      summaryEn: 'Introduces SHA-256 integrity-verified backup history, point-in-time snapshot restore, encrypted .fuin vault backups, Recovery Key self-verification, and a redesigned offline Emergency Kit.',
      highlights: [
        {
          badge: 'storage',
          badgeText: 'YEDEKLEME',
          badgeTextEn: 'BACKUP & WAL',
          icon: 'database',
          title: 'SHA-256 Yedek Geçmişi & Anlık Geri Yükleme',
          titleEn: 'SHA-256 Backup History & Point-in-Time Restore',
          desc: 'Otomatik ve manuel kasa yedekleri SHA-256 bütünlük imzasıyla kaydedilir; Ayarlar > Otomatik Yedekler üzerinden tek tıkla doğrulanıp geri yüklenebilir.',
          descEn: 'Automatic and manual vault snapshots are tracked with SHA-256 integrity verification and one-click point-in-time restore.'
        },
        {
          badge: 'crypto',
          badgeText: 'KURTARMA',
          badgeTextEn: 'RECOVERY',
          icon: 'key',
          title: 'Kurtarma Anahtarı Doğrulama (Self-Test) & .fuin Yedeği',
          titleEn: 'Recovery Key Self-Test & Encrypted .fuin Backup',
          desc: 'Kurtarma anahtarınızı kasanızı sıfırlamadan çevrimdışı test edebilir ve kasanızı Argon2id + AES-256-GCM şifreli .fuin dosyası olarak dışa/içe aktarabilirsiniz.',
          descEn: 'Verify your Recovery Key offline without resetting your vault, and export/import portable Argon2id + AES-256-GCM encrypted .fuin backups.'
        },
        {
          badge: 'ui',
          badgeText: 'ACİL DURUM KİTİ',
          badgeTextEn: 'EMERGENCY KIT',
          icon: 'scroll',
          title: 'Warm Dark & Warm Paper Acil Durum Kiti Tasarımı',
          titleEn: 'Warm Dark & Warm Paper Emergency Kit Redesign',
          desc: 'Acil Durum Kiti HTML çıktısı Fuin renk paleti, resmi altıgen logo, açık/koyu tema geçişi, A4 baskı optimizasyonu ve sıkı çevrimdışı CSP ile yenilendi.',
          descEn: 'Redesigned Emergency Kit HTML with Fuin warm palette, official flat-top hexagon logo, light/dark toggle, A4 print layout, and strict offline CSP.'
        },
        {
          badge: 'security',
          badgeText: 'GÜVENLİK',
          badgeTextEn: 'SECURITY',
          icon: 'shield-check',
          title: 'Derin Güvenlik Sertleştirmesi & Eklenti Bellek Korunumu',
          titleEn: 'Deep Security Hardening & Extension Memory Scrubbing',
          desc: 'Yedek IPC kilit doğrulaması, lstatSync sembolik bağ koruması, tarayıcı eklentisinde tohumlu özet (keyed digest) ve kilitlenmede tam DOM/closure temizliği eklendi.',
          descEn: 'Enforced unlocked-vault guard and lstatSync symlink rejection on backup IPCs, keyed digests in extension memory, and full DOM/closure scrubbing on lock.'
        }
      ]
    },
    {
      version: '1.0.0-beta.8',
      tag: 'v1.0.0-beta.8',
      date: 'Kasım 2026',
      dateEn: 'November 2026',
      isCurrent: false,
      title: "Neler Yeni (What's New) Modalı, Dinamik Dil Senkronizasyonu & Gelişmiş UI Cilalaması",
      titleEn: "What's New Modal, Reactive Dynamic i18n Sync & UI Refinement",
      summary: "Kullanıcıların en son güncellemeleri ve güvenlik iyileştirmelerini çevrimdışı inceleyebileceği 'Neler Yeni?' yama modalı, yeniden başlatma gerektirmeyen anlık reaktif dil senkronizasyonu ve sadeleştirilmiş dikkatsiz-tasarım arayüzü sunar.",
      summaryEn: "Introduces an offline-first 'What's New?' changelog modal, instant dynamic multi-language reactivity without application restart, and distraction-free centered action layouts.",
      highlights: [
        {
          badge: 'ui',
          badgeText: 'ARAYÜZ',
          badgeTextEn: 'UI / UX',
          icon: 'scroll',
          title: "Çevrimdışı 'Neler Yeni?' ve Yama Notları Gezgini",
          titleEn: "Offline 'What's New?' & Release Navigator",
          desc: "Ayarlar ve kasa açılışında en son sürüm değişikliklerini, güvenlik iyileştirmelerini ve özelliklerini gösteren sıcak organik koyu temalı sürüm gezgini eklendi.",
          descEn: "Integrated a warm organic dark release explorer showing latest features, security enhancements, and changelog history directly within the vault."
        },
        {
          badge: 'ui',
          badgeText: 'DİL & i18N',
          badgeTextEn: 'i18N / SYNC',
          icon: 'sliders',
          title: 'Anlık Reaktif Çoklu Dil (TR / EN) Senkronizasyonu',
          titleEn: 'Instant Reactive Multi-Language (TR / EN) Parity',
          desc: "Dinamik arayüz bileşenleri için onLanguageChanged reaktif kancası tanımlandı; dil değiştiğinde modallar, rozetler ve sürüm sekmeleri yeniden başlatmaya gerek kalmadan anında çevrilir.",
          descEn: "Reactive onLanguageChanged hook for dynamic components ensuring tabs, badges, and modals translate immediately upon language toggle without app restart."
        },
        {
          badge: 'ui',
          badgeText: 'SADELİK',
          badgeTextEn: 'CLEAN UX',
          icon: 'lock',
          title: 'Sakin ve Odaklı Modal Mimarisi (Quietly Secure)',
          titleEn: 'Calm & Centered Action Hierarchy',
          desc: "Aksiyon modallarındaki gereksiz alt sloganlar ve yinelenen linkler kaldırıldı; onay butonları tam odaklı, ortalanmış ve konforlu genişliğe (max 360px) kavuşturuldu.",
          descEn: "Removed repetitive marketing slogans from modal footers; action buttons are now prominently centered, comfortably wide, and free of visual noise."
        },
        {
          badge: 'security',
          badgeText: 'GÜVENLİK',
          badgeTextEn: 'SECURITY',
          icon: 'shield-check',
          title: 'Kapsamlı Karşıt Güvenlik & Regresyon Doğrulaması',
          titleEn: 'Exhaustive Adversarial Security Verification',
          desc: "41 statik kontrol ve 22/22 masaüstü güvenlik paketi (NIST KAT, WAL çökme dayanıklılığı, IPC izolasyonu, RFC1918 kısıtı) sıfır regresyonla doğrulandı.",
          descEn: "Verified 41 static checks and 22/22 desktop security suites (NIST KATs, WAL crash durability, IPC isolation, RFC1918 constraints) with zero regressions."
        }
      ]
    },
    {
      version: '1.0.0-beta.7',
      tag: 'v1.0.0-beta.7',
      date: 'Kasım 2026',
      dateEn: 'November 2026',
      isCurrent: false,
      title: 'Resmi AGPLv3 Lisansı, Uygulama İçi Güncelleme & Dokunsal Arayüz',
      titleEn: 'Official AGPLv3 License, In-App Update Management & Tactile UI',
      summary: "Fuin'in sıfır-bulut felsefesini tam metin GNU AGPL-3.0 standardına taşırken; tek tıkla güncelleme indirici, tarayıcı eklentisi v1.0.2 güvenliği ve dokunsal arayüz mikro-geçişleri sunar.",
      summaryEn: 'Transfers Fuin to the official GNU AGPL-3.0 open-source standard with in-app direct updater, browser extension v1.0.2 hardening, and 120ms tactile UI transitions.',
      highlights: [
        {
          badge: 'license',
          badgeText: 'LİSANS',
          badgeTextEn: 'LICENSE',
          icon: 'scroll',
          title: 'Resmi GNU AGPL-3.0 Lisansı',
          titleEn: 'Official GNU AGPL-3.0 License',
          desc: 'Projenin açık kaynak mirasını ve kullanıcı gizliliğini korumak amacıyla tam resmi GNU AGPLv3 lisansına geçildi ve package.json standartlarına bağlandı.',
          descEn: 'Adopted full official GNU Affero GPLv3 to preserve permanent open-source user rights and zero-knowledge privacy.'
        },
        {
          badge: 'update',
          badgeText: 'GÜNCELLEME',
          badgeTextEn: 'UPDATE',
          icon: 'download-cloud',
          title: 'Uygulama İçi Doğrudan Güncelleme & İndirici',
          titleEn: 'In-App Direct Update & Downloader',
          desc: 'Ayarlar > Sistem altına açılışta güncelleme denetimi açma/kapama seçeneği eklendi. Yeni sürüm çıktığında harici tarayıcıya gitmeden DMG/EXE/APK tek tıkla indirilip kurulabilir.',
          descEn: 'Settings toggle for automatic startup update checks with direct one-click DMG/EXE downloading and installer launching from within the app.'
        },
        {
          badge: 'extension',
          badgeText: 'EKLENTİ',
          badgeTextEn: 'EXTENSION',
          icon: 'puzzle',
          title: 'Tarayıcı Eklentisi (v1.0.2) Dayanıklılığı & Paritesi',
          titleEn: 'Browser Extension (v1.0.2) Resilience & Parity',
          desc: 'Firefox Promise API tam uyumluluğu, kayıt istemi reddedildiğinde RAM/form sıfırlaması, sıkı Content-Security-Policy ve sender.id izolasyon muhafızları getirildi.',
          descEn: 'Full Firefox Promise API compatibility, RAM/form zeroization upon dismiss, strict CSP, and top-frame sender.id isolation guards.'
        },
        {
          badge: 'ui',
          badgeText: 'ARAYÜZ',
          badgeTextEn: 'UI / UX',
          icon: 'sliders',
          title: 'Dokunsal Arayüz & Şifre Üretici Buton Cilalaması',
          titleEn: 'Tactile Micro-Transitions & Generator UI Polish',
          desc: 'Gelişmiş şifre üretici modalındaki buton tabana sıfır (border-radius: 0 0 3px 3px) oturtuldu ve tüm gezinme menülerine 120ms dokunsal mikro-geçiş standardı tanımlandı.',
          descEn: 'Flush button alignment in password generator modal with snappy 120ms micro-transitions across all interactive sidebar and button controls.'
        },
        {
          badge: 'security',
          badgeText: 'GÜVENLİK',
          badgeTextEn: 'SECURITY',
          icon: 'shield-check',
          title: '21/21 Kapsamlı Güvenlik Testi Doğrulaması',
          titleEn: '21/21 Exhaustive Security Verification',
          desc: 'NIST KAT vektörleri, Argon2id KDF, WAL veri dayanıklılığı ve LAN P2P senkronizasyon test paketleri %100 başarıyla onaylandı.',
          descEn: 'Cryptographic KATs, Argon2id KDF bounds, WAL crash durability, and LAN P2P pairing suites verified with zero regressions.'
        }
      ]
    },
    {
      version: '1.0.0-beta.6',
      tag: 'v1.0.0-beta.6',
      date: 'Kasım 2026',
      dateEn: 'November 2026',
      isCurrent: false,
      title: 'Yerel Android Autofill & Doğrulanmış APK Güncelleyici',
      titleEn: 'Native Android Autofill & Verified APK Self-Updater',
      summary: 'Tam yerel Android AutofillService ile donanım destekli Android Keystore AES-256-GCM zarfı, ters-domain ve phishing koruması, doğrulanmış APK self-updater ve WAL veri dayanıklılığı.',
      summaryEn: 'Hardware-backed Android Keystore AES-256-GCM envelope storage, reverse-domain phishing defenses, verified in-app APK self-updater, and WAL crash durability.',
      highlights: [
        {
          badge: 'mobile',
          badgeText: 'MOBİL',
          badgeTextEn: 'MOBILE',
          icon: 'smartphone',
          title: 'Yerel Android Autofill Servisi',
          titleEn: 'Native Android AutofillService',
          desc: 'Android Keystore AES-256-GCM donanım zarfı ile Chrome ve mobil uygulamalarda tek dokunuşla otomatik doldurma ve şifre kaydetme desteği.',
          descEn: 'Hardware-backed Android Keystore AES-256-GCM envelope storage with seamless autofill and credential save across Chrome and mobile apps.'
        },
        {
          badge: 'security',
          badgeText: 'GÜVENLİK',
          badgeTextEn: 'SECURITY',
          icon: 'shield',
          title: 'Ters-Domain ve Phishing Engelleme',
          titleEn: 'Reverse-Domain & Phishing Guard',
          desc: 'Kimlik bilgisi sızdırmaya çalışan sahte paket adları ve @-userinfo phishing saldırılarına karşı akıllı alan adı eşleştirici geliştirildi.',
          descEn: 'Heuristic domain matcher preventing package-name spoofing and userinfo-based phishing attempts.'
        },
        {
          badge: 'update',
          badgeText: 'GÜNCELLEME',
          badgeTextEn: 'UPDATE',
          icon: 'package',
          title: 'Doğrulanmış Uygulama İçi APK Güncelleyici',
          titleEn: 'Verified In-App APK Self-Updater',
          desc: 'GitHub Releases üzerinden SHA-256 sağlama toplamı, X.509 APK sertifika doğrulaması ve sürüm düşürme (anti-downgrade) koruması.',
          descEn: 'Direct in-app APK downloads with streaming SHA-256 checksum and anti-downgrade verification.'
        },
        {
          badge: 'storage',
          badgeText: 'DEPOLAMA',
          badgeTextEn: 'STORAGE',
          icon: 'database',
          title: 'WAL (Write-Ahead Logging) ve Çökme İzolasyonu',
          titleEn: 'Write-Ahead Log (WAL) Durability',
          desc: 'Beklenmeyen güç kesintisi veya işletim sistemi kapanmalarında kasa verisinin bozulmasını önleyen atomik yazma mimarisi.',
          descEn: 'Atomic crash-resilient persistence ensuring zero data corruption during unexpected system power loss.'
        }
      ]
    }
  ];

  window.FuinChangelog = {
    CHANGELOG_ENTRIES,
    getLatestEntry() {
      return CHANGELOG_ENTRIES[0];
    },
    getEntryByVersion(ver) {
      if (!ver) return CHANGELOG_ENTRIES[0];
      const clean = String(ver).trim().replace(/^v/i, '');
      return CHANGELOG_ENTRIES.find(e => e.version === clean) || CHANGELOG_ENTRIES[0];
    }
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = window.FuinChangelog;
  }
})(typeof window !== 'undefined' ? window : globalThis);
