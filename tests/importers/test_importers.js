'use strict';

/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * FUIN TEST SUITE: test_importers.js
 *
 * Verifies Acceptance Criteria (Phase 1 Domain Services - Importers):
 *   1. RFC 4180 CSV Tokenizer:
 *      - Multiline entries inside quotes (\r\n and \n)
 *      - Escaped double quotes ("" -> ")
 *      - Commas within quoted values
 *      - UTF-8 BOM stripping (\uFEFF)
 *      - Mixed CRLF and LF delimiters
 *      - Trailing blank lines & unclosed quote recovery
 *   2. Format Detection:
 *      - Bitwarden CSV & unencrypted JSON
 *      - LastPass CSV
 *      - 1Password CSV (Classic & Modern)
 *      - Google Chrome CSV
 *      - Fuin native CSV & JSON
 *      - Unknown/empty content handling
 *   3. Data Normalization & Schema Compliance:
 *      - Standard schema: { id, title, username, password, url, notes, totp, category, created, updated }
 *      - Backward compatibility: title === site, notes === note
 *      - Password whitespace preservation (no unwanted trimming)
 *      - RFC 4122 v4 UUID format verification
 *   4. Edge Cases & Resilience:
 *      - Bitwarden encrypted JSON rejection
 *      - Bitwarden folderId-to-category resolution
 *      - Missing title or password row skipping
 *      - In-flight deduplication against existing vault entries
 * ═══════════════════════════════════════════════════════════════════════════════
 */

const assert = require('assert');

// Target module
const FuinImporters = require('../../services/importers');

console.log('═'.repeat(75));
console.log('FUIN TEST: CSV & JSON IO IMPORTERS DOMAIN SERVICE (M1 §R1)');
console.log('═'.repeat(75));

let passes = 0;
let failures = 0;

function test(desc, fn) {
  try {
    fn();
    console.log(`  ✓ [PASS] ${desc}`);
    passes++;
  } catch (err) {
    console.error(`  ✕ [FAIL] ${desc}`);
    console.error(`         ${err.message}`);
    failures++;
  }
}

// ── TEST GROUP 1: RFC 4180 CSV TOKENIZER ─────────────────────────────────────

test('1.1 Tokenizer: Handles basic 3-column CSV with CRLF', () => {
  const csv = 'site,username,password\r\ngithub.com,alice,secret123\r\ngoogle.com,bob,secret456';
  const rows = FuinImporters.parseCSV(csv);
  assert.strictEqual(rows.length, 3);
  assert.deepStrictEqual(rows[0], ['site', 'username', 'password']);
  assert.deepStrictEqual(rows[1], ['github.com', 'alice', 'secret123']);
  assert.deepStrictEqual(rows[2], ['google.com', 'bob', 'secret456']);
});

test('1.2 Tokenizer: Handles commas inside quoted fields', () => {
  const csv = 'site,notes,password\r\n"Google, Inc","Mountain View, CA",pw123';
  const rows = FuinImporters.parseCSV(csv);
  assert.strictEqual(rows.length, 2);
  assert.strictEqual(rows[1][0], 'Google, Inc');
  assert.strictEqual(rows[1][1], 'Mountain View, CA');
  assert.strictEqual(rows[1][2], 'pw123');
});

test('1.3 Tokenizer: Handles escaped double quotes ("")', () => {
  const csv = 'site,notes,password\r\nAcme,"She said ""Hello World"" yesterday",pw123';
  const rows = FuinImporters.parseCSV(csv);
  assert.strictEqual(rows[1][1], 'She said "Hello World" yesterday');
});

test('1.4 Tokenizer: Handles multiline notes inside quotes (RFC 4180 §2.6)', () => {
  const csv = 'site,notes,password\r\nGitHub,"Line 1\r\nLine 2\r\nLine 3",pw123\r\nGitLab,SingleLine,pw456';
  const rows = FuinImporters.parseCSV(csv);
  assert.strictEqual(rows.length, 3, 'Multiline field must NOT split into multiple records');
  assert.strictEqual(rows[1][0], 'GitHub');
  assert.strictEqual(rows[1][1], 'Line 1\r\nLine 2\r\nLine 3');
  assert.strictEqual(rows[1][2], 'pw123');
  assert.strictEqual(rows[2][0], 'GitLab');
});

test('1.5 Tokenizer: Strips UTF-8 BOM (\\uFEFF) from file start', () => {
  const csv = '\uFEFFsite,username,password\r\ngithub.com,alice,pw123';
  const rows = FuinImporters.parseCSV(csv);
  assert.strictEqual(rows[0][0], 'site', 'BOM character must be removed from first header');
});

test('1.6 Tokenizer: Ignores trailing blank lines', () => {
  const csv = 'site,username,password\r\ngithub.com,alice,pw123\r\n\r\n';
  const rows = FuinImporters.parseCSV(csv);
  assert.strictEqual(rows.length, 2);
});

test('1.7 Tokenizer: Gracefully recovers from unclosed quotes', () => {
  const csv = 'site,username,password\r\n"unclosed quote,alice,pw123';
  const rows = FuinImporters.parseCSV(csv);
  assert.ok(rows.length >= 2, 'Should not throw or crash on unclosed quotes');
});

// ── TEST GROUP 2: FORMAT DETECTION ───────────────────────────────────────────

test('2.1 Detector: Bitwarden CSV detection', () => {
  const text = 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp';
  assert.strictEqual(FuinImporters.detectFormat(text), 'bitwarden');
});

test('2.2 Detector: Bitwarden unencrypted JSON detection', () => {
  const json = JSON.stringify({
    encrypted: false,
    folders: [{ id: 'f1', name: 'Work' }],
    items: [{ name: 'GitHub', login: { username: 'alice', password: 'pw' } }]
  });
  assert.strictEqual(FuinImporters.detectFormat(json), 'bitwarden');
});

test('2.3 Detector: LastPass CSV detection', () => {
  const text = 'url,username,password,totp,extra,name,grouping,fav';
  assert.strictEqual(FuinImporters.detectFormat(text), 'lastpass');
});

test('2.4 Detector: 1Password 8 CSV detection', () => {
  const text = 'Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes';
  assert.strictEqual(FuinImporters.detectFormat(text), '1password');
});

test('2.4b Detector: Apple Passwords CSV detection', () => {
  const text = 'Title,URL,Username,Password,Notes,OTPAuth';
  assert.strictEqual(FuinImporters.detectFormat(text), 'apple');
});

test('2.5 Detector: 1Password Modern CSV detection', () => {
  const text = 'title,website,username,password,notes,one-time password';
  assert.strictEqual(FuinImporters.detectFormat(text), '1password');
});

test('2.6 Detector: Chrome / Edge CSV detection', () => {
  const text = 'name,url,username,password,note';
  assert.strictEqual(FuinImporters.detectFormat(text), 'chrome');
});

test('2.7 Detector: Fuin native CSV detection', () => {
  const text = 'site,category,username,password,url,note,totp';
  assert.strictEqual(FuinImporters.detectFormat(text), 'fuin');
});

test('2.8 Detector: Fuin native JSON detection', () => {
  const json = JSON.stringify({
    type: 'fuin/vault',
    entries: [{ site: 'github.com', password: 'pw' }]
  });
  assert.strictEqual(FuinImporters.detectFormat(json), 'fuin');
});

test('2.9 Detector: Unknown format handling', () => {
  const text = 'col_a,col_b,col_c\r\nval_a,val_b,val_c';
  assert.strictEqual(FuinImporters.detectFormat(text), 'unknown');
});

// ── TEST GROUP 3: FORMAT-SPECIFIC IMPORTERS ──────────────────────────────────

test('3.1 Bitwarden CSV: Full field import and normalization', () => {
  const csv = 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\r\n' +
              'Dev,1,1,GitHub,"Recovery: 1111",,0,https://github.com,alice,bwSecret123!,JBSWY3DPEHPK3PXP';
  const res = FuinImporters.importFromText(csv);
  assert.strictEqual(res.format, 'bitwarden');
  assert.strictEqual(res.count, 1);
  const e = res.entries[0];
  assert.strictEqual(e.title, 'GitHub');
  assert.strictEqual(e.site, 'GitHub');
  assert.strictEqual(e.username, 'alice');
  assert.strictEqual(e.password, 'bwSecret123!');
  assert.strictEqual(e.url, 'https://github.com');
  assert.strictEqual(e.notes, 'Recovery: 1111');
  assert.strictEqual(e.note, 'Recovery: 1111');
  assert.strictEqual(e.totp, 'JBSWY3DPEHPK3PXP');
  assert.strictEqual(e.category, 'Dev');
  assert.strictEqual(e.fav, true);
  assert.match(e.id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
});

test('3.2 Bitwarden JSON: Folder-to-category mapping and Login filter', () => {
  const data = {
    encrypted: false,
    folders: [{ id: 'f-work', name: 'Office Work' }],
    items: [
      {
        folderId: 'f-work',
        name: 'Work Email',
        notes: 'Exchange server',
        favorite: false,
        login: {
          username: 'alice@corp.com',
          password: 'corporatePassword99!',
          uris: [{ uri: 'https://mail.corp.com' }],
          totp: 'OTP123'
        }
      },
      {
        name: 'Credit Card (Ignored)',
        card: { number: '4000123456789010' } // Should be skipped (no login)
      }
    ]
  };
  const res = FuinImporters.importFromText(JSON.stringify(data));
  assert.strictEqual(res.format, 'bitwarden');
  assert.strictEqual(res.count, 1, 'Only login items must be imported');
  const e = res.entries[0];
  assert.strictEqual(e.title, 'Work Email');
  assert.strictEqual(e.category, 'Office Work', 'Folder ID should be resolved to category name');
  assert.strictEqual(e.url, 'https://mail.corp.com');
});

test('3.3 Bitwarden Encrypted JSON: Rejects with informative error', () => {
  const encData = JSON.stringify({ encrypted: true, items: [] });
  assert.throws(() => {
    FuinImporters.importFromText(encData);
  }, /şifreli.*desteklenmemektedir/i);
});

test('3.4 LastPass CSV: Mapping and URL fallback', () => {
  const csv = 'url,username,password,extra,name,grouping,fav\r\n' +
              'https://aws.amazon.com,root,awsSecret!,console access,AWS Console,Cloud,1\r\n' +
              'https://unnamed.com,user,pw!,"",,Other,0';
  const res = FuinImporters.importFromText(csv);
  assert.strictEqual(res.format, 'lastpass');
  assert.strictEqual(res.count, 2);
  assert.strictEqual(res.entries[0].title, 'AWS Console');
  assert.strictEqual(res.entries[0].category, 'Cloud');
  assert.strictEqual(res.entries[0].fav, true);
  // Fallback to URL when name is missing
  assert.strictEqual(res.entries[1].title, 'unnamed.com');
});

test('3.5 1Password 8 CSV: Maps OTPAuth, URL, and Favorite', () => {
  const csv = 'Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\r\n' +
              'GitLab,https://gitlab.com,dev,glSecret!,otpauth://totp/GitLab:dev?secret=JBSWY3DPEHPK3PXP,true,false,work,my notes';
  const res = FuinImporters.importFromText(csv);
  assert.strictEqual(res.format, '1password');
  assert.strictEqual(res.count, 1);
  assert.strictEqual(res.entries[0].totp, 'otpauth://totp/GitLab:dev?secret=JBSWY3DPEHPK3PXP');
  assert.strictEqual(res.entries[0].fav, true);
});

test('3.6 Chrome CSV: Imports credentials and notes', () => {
  const csv = 'name,url,username,password,note\r\n' +
              'Twitter,https://twitter.com,tweetguy,pass1234,chrome note';
  const res = FuinImporters.importFromText(csv);
  assert.strictEqual(res.format, 'chrome');
  assert.strictEqual(res.entries[0].title, 'Twitter');
  assert.strictEqual(res.entries[0].notes, 'chrome note');
});

test('3.7 Fuin Native JSON: Preserves existing valid UUIDs and categories', () => {
  const vault = {
    type: 'fuin/vault',
    categories: ['İş', 'Finans'],
    entries: [
      {
        id: '12345678-1234-4234-8234-123456789abc',
        site: 'Kasa Girişi',
        username: 'admin',
        password: 'vaultMasterPassword',
        category: 'İş',
        note: 'Önemli not',
        created: 1600000000000,
        updated: 1600000001000
      }
    ]
  };
  const res = FuinImporters.importFromText(JSON.stringify(vault));
  assert.strictEqual(res.format, 'fuin');
  assert.strictEqual(res.entries[0].id, '12345678-1234-4234-8234-123456789abc');
  assert.strictEqual(res.entries[0].site, 'Kasa Girişi');
  assert.strictEqual(res.entries[0].created, 1600000000000);
});

// ── TEST GROUP 4: EDGE CASES & DATA HYGIENE ──────────────────────────────────

test('4.1 Hygiene: Preserves exact password whitespace (no trimming)', () => {
  const csv = 'site,username,password\r\n' +
              'spaced.com,user,"  leading and trailing  "';
  const res = FuinImporters.importFromText(csv);
  assert.strictEqual(res.entries[0].password, '  leading and trailing  ');
});

test('4.2 Hygiene: Skips entries missing title or password', () => {
  const csv = 'site,username,password\r\n' +
              'valid.com,user,pass\r\n' +
              ',user,pass\r\n' +
              'nopass.com,user,\r\n' +
              'valid2.com,user2,pass2';
  const res = FuinImporters.importFromText(csv);
  assert.strictEqual(res.count, 2);
  assert.strictEqual(res.skippedCount, 2);
  assert.strictEqual(res.entries[0].title, 'valid.com');
  assert.strictEqual(res.entries[1].title, 'valid2.com');
});

test('4.3 Deduplication: Filters candidate duplicates against existing vault', () => {
  const existing = [
    { site: 'github.com', username: 'alice', password: 'pw1' }
  ];
  const csv = 'site,username,password\r\n' +
              'github.com,alice,pw1\r\n' +
              'github.com,alice,pw2\r\n' +
              'gitlab.com,alice,pw1';
  const res = FuinImporters.importFromText(csv, { existingEntries: existing });
  assert.strictEqual(res.count, 2, 'Candidate matching site, user, pass must be skipped');
  assert.strictEqual(res.skippedCount, 1);
});

test('4.4 Interface Contract: importEntries returns Array<VaultEntry>', () => {
  const csv = 'site,username,password\r\ngoogle.com,test,pw999';
  const entries = FuinImporters.importEntries(csv, 'fuin');
  assert.ok(Array.isArray(entries));
  assert.strictEqual(entries.length, 1);
  assert.strictEqual(entries[0].title, 'google.com');
  assert.strictEqual(entries[0].site, 'google.com');
});

test('4.5 Fuin Native JSON: Preserves credit card and secure note entries cleanly', () => {
  const vault = {
    type: 'fuin/vault',
    entries: [
      {
        id: 'card-1234567890',
        type: 'card',
        site: 'Troy Banka Kartı',
        cardholderName: 'Sombo',
        cardNumber: '9792 1234 5678 9012',
        cardExpiry: '08/29',
        cardCvv: '321',
        cardPin: '4321',
        category: 'Finans'
      },
      {
        id: 'note-1234567890',
        type: 'note',
        site: 'Sunucu SSH Key',
        secureNote: 'ssh-ed25519 AAAA... secret',
        category: 'İş'
      }
    ]
  };
  const res = FuinImporters.importFromText(JSON.stringify(vault));
  assert.strictEqual(res.format, 'fuin');
  assert.strictEqual(res.count, 2);
  const card = res.entries.find(e => e.type === 'card');
  const note = res.entries.find(e => e.type === 'note');
  assert.ok(card && card.cardNumber === '9792 1234 5678 9012' && card.cardCvv === '321' && card.cardPin === '4321');
  assert.strictEqual(card.cardLastFour, '9012');
  assert.ok(note && note.secureNote === 'ssh-ed25519 AAAA... secret');

  // Same title card with different number must NOT be dropped as false duplicate
  const dupCheck = FuinImporters.importJSON({
    type: 'fuin/vault',
    entries: [
      { type: 'card', site: 'Troy Banka Kartı', cardholderName: 'Sombo', cardNumber: '9792 0000 0000 1111', cardCvv: '999' },
      vault.entries[0]
    ]
  }, { existingEntries: res.entries });
  assert.strictEqual(dupCheck.count, 1);
  assert.strictEqual(dupCheck.skippedCount, 1);
});

test('4.6 Bitwarden JSON: Imports typed Card (3) and SecureNote (2) items', () => {
  const bw = {
    encrypted: false,
    items: [
      {
        type: 3,
        name: 'Visa Platinum',
        notes: 'Banka notu',
        card: { cardholderName: 'Ali Veli', number: '4111111111111111', expMonth: '5', expYear: '2029', code: '777', brand: 'Visa' }
      },
      {
        type: 2,
        name: 'Wi-Fi Şifreleri',
        notes: 'Misafir ağı: FuinGuest2026',
        secureNote: { type: 0 }
      }
    ]
  };
  const res = FuinImporters.importFromText(JSON.stringify(bw));
  assert.strictEqual(res.format, 'bitwarden');
  assert.strictEqual(res.count, 2);
  assert.strictEqual(res.entries[0].type, 'card');
  assert.strictEqual(res.entries[0].cardExpiry, '05/29');
  assert.strictEqual(res.entries[0].cardLastFour, '1111');
  assert.strictEqual(res.entries[1].type, 'note');
  assert.strictEqual(res.entries[1].secureNote, 'Misafir ağı: FuinGuest2026');
});

test('4.7 Chrome/Google CSV: Supports Excel sep=;, semicolon delimiter, Turkish headers, and android:// URI', () => {
  const csv = 'sep=;\r\n' +
              'ad;web sitesi;kullanıcı adı;şifre;not\r\n' +
              ';android://Abc/Def+Ghi==@com.whatsapp/;+905551112233;WaSecret!99;Mobil hesap\r\n' +
              'Google;https://accounts.google.com;sombo@gmail.com;GoogPass123;';
  assert.strictEqual(FuinImporters.detectFormat(csv), 'chrome');
  const res = FuinImporters.importCSV(csv);
  assert.strictEqual(res.format, 'chrome');
  assert.strictEqual(res.count, 2);
  assert.strictEqual(res.entries[0].title, 'com.whatsapp');
  assert.strictEqual(res.entries[0].password, 'WaSecret!99');
  assert.strictEqual(res.entries[0].notes, 'Mobil hesap');
  assert.strictEqual(res.entries[1].title, 'Google');
});

test('4.8 Proton Pass CSV: Falls back to email when username is empty, maps vault->category, handles notes & multi-URLs', () => {
  const csv = [
    'type,name,url,email,username,password,note,totp,createTime,modifyTime,vault',
    'login,Proton Mail,"https://account.proton.me, https://mail.proton.me",ali@proton.me,,  ProtonPass!  ,Primary mail,otpauth://totp/Proton?secret=JBSWY3DPEHPK3PXP,1719737504,1719737504,Personal',
    'login,GitHub,https://github.com,,alidev,GhSecret!23,, ,1719737504,1719737504,Work',
    'login,Steam,https://store.steampowered.com,ali@mail.com,steam_ali,SteamPass!9,Game account,,1719737504,1719737504,Gaming',
    'note,Recovery Codes,,,,,Backup: 1234-5678,,1719737504,1719737504,Personal',
    'alias,Shop Alias,,shop@passmail.net,,,Alias note,,1719737504,1719737504,Personal'
  ].join('\r\n');

  assert.strictEqual(FuinImporters.detectFormat(csv), 'proton');
  const res = FuinImporters.importFromText(csv);
  assert.strictEqual(res.format, 'proton');
  assert.strictEqual(res.count, 4);
  assert.strictEqual(res.skippedCount, 1);

  const e0 = res.entries[0];
  assert.strictEqual(e0.title, 'Proton Mail');
  assert.strictEqual(e0.username, 'ali@proton.me', 'Empty username must fall back to email column');
  assert.strictEqual(e0.password, '  ProtonPass!  ', 'Password whitespace must remain verbatim');
  assert.strictEqual(e0.url, 'https://account.proton.me');
  assert.strictEqual(e0.category, 'Personal', 'Proton vault column must map to category (not type)');
  assert.strictEqual(e0.totp, 'otpauth://totp/Proton?secret=JBSWY3DPEHPK3PXP');

  const e1 = res.entries[1];
  assert.strictEqual(e1.username, 'alidev');
  assert.strictEqual(e1.category, 'Work');

  const e2 = res.entries[2];
  assert.strictEqual(e2.username, 'steam_ali');
  assert.ok(e2.notes.includes('Email: ali@mail.com'), 'Secondary email must be preserved in notes when distinct');

  const e3 = res.entries[3];
  assert.strictEqual(e3.type, 'note');
  assert.strictEqual(e3.secureNote, 'Backup: 1234-5678');
  assert.strictEqual(e3.category, 'Personal');
});

test('4.9 Proton Pass JSON: Imports logins (itemEmail fallback), notes, credit cards, vaults, and skips trashed items', () => {
  const protonJson = {
    version: '1.40.2',
    userId: 'u-123',
    vaults: {
      'share-1': {
        name: 'Personal',
        items: [
          {
            itemId: 'i-1',
            state: 1,
            pinned: true,
            createTime: 1719737504,
            modifyTime: 1719737600,
            data: {
              type: 'login',
              metadata: { name: 'Proton', note: 'Main account' },
              content: {
                itemEmail: 'sombo@proton.me',
                itemUsername: '',
                password: 'PassWord!99',
                totpUri: 'otpauth://totp/Proton?secret=JBSWY3DPEHPK3PXP',
                urls: ['https://account.proton.me']
              }
            }
          },
          {
            itemId: 'i-2',
            state: 1,
            createTime: 1719737504,
            modifyTime: 1719737600,
            data: {
              type: 'login',
              metadata: { name: 'Forum', note: '' },
              content: {
                itemEmail: 'sombo@example.com',
                itemUsername: 'sombo_handle',
                password: 'ForumPass!1',
                urls: ['https://forum.example.com']
              }
            }
          },
          {
            itemId: 'i-3',
            state: 1,
            data: {
              type: 'creditCard',
              metadata: { name: 'Bank Card', note: 'Main card' },
              content: {
                cardholderName: 'Sombo',
                number: '4111111111111111',
                expirationDate: '2028-05',
                verificationNumber: '777',
                pin: '1234',
                cardType: 'Visa'
              }
            }
          },
          {
            itemId: 'i-4',
            state: 1,
            data: {
              type: 'note',
              metadata: { name: 'Wi-Fi', note: 'GuestNet2026' },
              content: {}
            }
          },
          {
            itemId: 'i-trashed',
            state: 2,
            data: {
              type: 'login',
              metadata: { name: 'Old Site', note: '' },
              content: { itemEmail: 'old@example.com', password: 'OldPass123' }
            }
          }
        ]
      }
    }
  };

  assert.strictEqual(FuinImporters.detectFormat(JSON.stringify(protonJson)), 'proton');
  const res = FuinImporters.importFromText(JSON.stringify(protonJson));
  assert.strictEqual(res.format, 'proton');
  assert.strictEqual(res.count, 4);
  assert.deepStrictEqual(res.categories, ['Personal']);

  assert.strictEqual(res.entries[0].username, 'sombo@proton.me');
  assert.strictEqual(res.entries[0].fav, true);
  assert.strictEqual(res.entries[0].created, 1719737504000);
  assert.strictEqual(res.entries[0].category, 'Personal');
  assert.strictEqual(res.entries[0].totp, 'otpauth://totp/Proton?secret=JBSWY3DPEHPK3PXP');

  assert.strictEqual(res.entries[1].username, 'sombo_handle');
  assert.ok(res.entries[1].notes.includes('Email: sombo@example.com'));

  assert.strictEqual(res.entries[2].type, 'card');
  assert.strictEqual(res.entries[2].cardExpiry, '05/28');
  assert.strictEqual(res.entries[2].cardLastFour, '1111');
  assert.strictEqual(res.entries[2].cardBrand, 'Visa');

  assert.strictEqual(res.entries[3].type, 'note');
  assert.strictEqual(res.entries[3].secureNote, 'GuestNet2026');
});

test('4.10 Generic/Chrome CSV: Falls back to email column when username column is empty', () => {
  const csv = 'name,url,email,username,password,note\r\n' +
              'Example,https://example.com,user@example.com,,ExPass!1,test';
  const res = FuinImporters.importCSV(csv);
  assert.strictEqual(res.count, 1);
  assert.strictEqual(res.entries[0].username, 'user@example.com');
});

console.log('═'.repeat(75));
console.log(`SONUÇ: ${passes} BAŞARILI, ${failures} BAŞARISIZ`);
console.log('═'.repeat(75));

if (failures > 0) process.exit(1);
