/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * FUIN IMPORT SERVICE: detector.js
 *
 * Fast, accurate format detection for password manager exports:
 * - Bitwarden (CSV and JSON)
 * - LastPass (CSV)
 * - 1Password (CSV - Classic & Modern)
 * - Google Chrome / Edge / Brave (CSV)
 * - Fuin native (CSV and JSON)
 * ═══════════════════════════════════════════════════════════════════════════════
 */

(function (root, factory) {
  if (typeof define === 'function' && define.amd) {
    define([], factory);
  } else if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.FuinImporters = root.FuinImporters || {};
    root.FuinImporters.detector = factory();
  }
}(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  /**
   * Strip UTF-8 Byte Order Mark (BOM) if present.
   */
  function stripBOM(str) {
    if (typeof str !== 'string') return '';
    return str.charCodeAt(0) === 0xFEFF ? str.slice(1) : str;
  }

  /**
   * Strip leading BOM, blank lines, and optional Excel `sep=<char>` directive line.
   * Returns normalized text plus an explicit delimiter if declared via `sep=`.
   * @param {string} text Raw CSV content.
   * @returns {{ text: string, delimiter: string|null }}
   */
  function preprocessCSV(text) {
    if (typeof text !== 'string') return { text: '', delimiter: null };
    var clean = stripBOM(text).replace(/^[\r\n]+/, '');
    if (!clean.trim()) return { text: '', delimiter: null };

    var explicitDelimiter = null;
    var firstBreak = clean.search(/[\r\n]/);
    var firstLine = firstBreak === -1 ? clean : clean.slice(0, firstBreak);
    var sepMatch = firstLine.match(/^\s*sep\s*=\s*([^\w\r\n "'])\s*$/i);
    if (sepMatch && firstBreak !== -1) {
      explicitDelimiter = sepMatch[1];
      clean = clean.slice(firstBreak).replace(/^[\r\n]+/, '');
    }

    return { text: clean, delimiter: explicitDelimiter };
  }

  /**
   * Detect CSV column delimiter (',' default, ';' or '\t') from the first logical row outside quotes.
   * Ties preserve ',' so standard RFC 4180 CSVs are never altered.
   * @param {string} cleanText Preprocessed CSV text.
   * @returns {string}
   */
  function detectCSVDelimiter(cleanText) {
    if (typeof cleanText !== 'string' || !cleanText) return ',';
    var inQuotes = false;
    var counts = { ',': 0, ';': 0, '\t': 0 };
    var len = cleanText.length;

    for (var i = 0; i < len; i++) {
      var c = cleanText[i];
      if (inQuotes) {
        if (c === '"') {
          if (i + 1 < len && cleanText[i + 1] === '"') {
            i++;
          } else {
            inQuotes = false;
          }
        }
      } else {
        if (c === '"') {
          inQuotes = true;
        } else if (c === '\r' || c === '\n') {
          break;
        } else if (c === ',' || c === ';' || c === '\t') {
          counts[c]++;
        }
      }
    }

    if (counts[','] > 0) {
      if (counts[';'] > counts[','] * 2) return ';';
      if (counts['\t'] > counts[','] * 2) return '\t';
      return ',';
    }
    if (counts[';'] > 0) return ';';
    if (counts['\t'] > 0) return '\t';
    return ',';
  }

  /**
   * Parse the first line/row of CSV to extract normalized headers.
   * Single-pass RFC 4180 compliant tokenizer:
   * - Preserves escaped quotes ("" -> ") within field content
   * - Delimiters inside quoted fields are never treated as column delimiters
   * - Preserves newlines inside quoted fields without premature row termination
   * - Stops cleanly at the first unquoted CRLF / LF / CR
   * - Strips BOM / Excel `sep=`, trims whitespace, converts to lowercase, and strips outer quotes
   * @param {string} text Full or partial CSV text content.
   * @returns {string[]} Array of normalized header column names.
   */
  function extractCSVHeaders(text) {
    if (typeof text !== 'string') return [];
    var prep = preprocessCSV(text);
    var clean = prep.text.trim();
    if (!clean) return [];

    var delimiter = prep.delimiter || detectCSVDelimiter(clean);
    var headers = [];
    var cur = '';
    var inQuotes = false;
    var len = clean.length;

    for (var i = 0; i < len; i++) {
      var c = clean[i];

      if (inQuotes) {
        if (c === '"') {
          if (i + 1 < len && clean[i + 1] === '"') {
            // Escaped quote: "" represents a single literal quote
            cur += '"';
            i++;
          } else {
            // Closing quote
            inQuotes = false;
          }
        } else {
          // Inside quotes, all characters (delimiters, newlines, etc.) are literal
          cur += c;
        }
      } else {
        if (c === '"') {
          inQuotes = true;
        } else if (c === delimiter) {
          headers.push(cur.trim().toLowerCase().replace(/^["']|["']$/g, ''));
          cur = '';
        } else if (c === '\r' || c === '\n') {
          break;
        } else {
          cur += c;
        }
      }
    }

    headers.push(cur.trim().toLowerCase().replace(/^["']|["']$/g, ''));
    return headers.filter(Boolean);
  }

  /**
   * Detailed format detection returning metadata.
   * @param {string} text Raw file content.
   * @returns {{ format: string, type: 'csv'|'json', confidence: 'high'|'medium'|'low'|'none', isEncrypted?: boolean }}
   */
  function detectFormatDetails(text) {
    if (typeof text !== 'string' || !text.trim()) {
      return { format: 'unknown', type: 'csv', confidence: 'none' };
    }

    var clean = stripBOM(text).trim();

    // 1. Check for JSON format
    if (clean.charAt(0) === '{' || clean.charAt(0) === '[') {
      try {
        var parsed = JSON.parse(clean);
        // Bitwarden JSON export
        if (parsed && typeof parsed === 'object') {
          if (parsed.encrypted === true) {
            return { format: 'bitwarden', type: 'json', confidence: 'high', isEncrypted: true };
          }
          if (Array.isArray(parsed.items) || (parsed.folders && Array.isArray(parsed.folders))) {
            return { format: 'bitwarden', type: 'json', confidence: 'high', isEncrypted: false };
          }
          // Proton Pass JSON export (data.json inside export ZIP)
          if (parsed.vaults && typeof parsed.vaults === 'object' && !Array.isArray(parsed.vaults) && !parsed.entries) {
            var vaultKeys = Object.keys(parsed.vaults);
            var hasProtonVault = false;
            for (var vi = 0; vi < vaultKeys.length; vi++) {
              var vk = vaultKeys[vi];
              if (vk === '__proto__' || vk === 'constructor' || vk === 'prototype') continue;
              if (!Object.prototype.hasOwnProperty.call(parsed.vaults, vk)) continue;
              var vObj = parsed.vaults[vk];
              if (vObj && typeof vObj === 'object' && Array.isArray(vObj.items)) {
                hasProtonVault = true;
                break;
              }
            }
            if (hasProtonVault || typeof parsed.userId === 'string') {
              return { format: 'proton', type: 'json', confidence: 'high', isEncrypted: false };
            }
          }
          // 1Password .1pux raw export.data JSON
          if (Array.isArray(parsed.accounts) && parsed.accounts.some(function (acc) { return acc && typeof acc === 'object' && Array.isArray(acc.vaults); })) {
            return { format: '1password-1pux', type: 'json', confidence: 'high', isEncrypted: false };
          }
          // Fuin native full vault JSON
          if (parsed.type === 'fuin/vault' || (parsed.entries && Array.isArray(parsed.entries))) {
            return { format: 'fuin', type: 'json', confidence: 'high', isEncrypted: false };
          }
        }
        // Bare Fuin entries array JSON
        if (Array.isArray(parsed) && parsed.length > 0) {
          var first = parsed[0];
          if (first && (
            first.site !== undefined ||
            (first.title !== undefined && (
              first.password !== undefined ||
              first.cardNumber !== undefined ||
              first.secureNote !== undefined ||
              first.type === 'card' ||
              first.type === 'note'
            ))
          )) {
            return { format: 'fuin', type: 'json', confidence: 'high', isEncrypted: false };
          }
        }
      } catch (_) {
        // Not valid JSON, continue to CSV detection
      }
    }

    // 2. Check for CSV format
    var headers = extractCSVHeaders(clean);
    if (headers.length === 0) {
      return { format: 'unknown', type: 'csv', confidence: 'none' };
    }

    var has = function (k) { return headers.indexOf(k) !== -1; };
    var hasAny = function (arr) {
      for (var k = 0; k < arr.length; k++) {
        if (headers.indexOf(arr[k]) !== -1) return true;
      }
      return false;
    };

    // Bitwarden CSV: folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
    if (has('login_username') || has('login_password') || has('login_uri') || has('login_totp')) {
      return { format: 'bitwarden', type: 'csv', confidence: 'high' };
    }

    // LastPass CSV: url,username,password,totp,extra,name,grouping,fav
    if (has('grouping') || (has('extra') && (has('url') || has('username')))) {
      return { format: 'lastpass', type: 'csv', confidence: 'high' };
    }

    // Apple Passwords / Safari / iCloud Keychain CSV:
    // Title,URL,Username,Password,Notes,OTPAuth (or localized TR: Başlık,URL,Kullanıcı Adı,Parola,Notlar,OTPAuth)
    // Distinguished from 1Password CSV by absence of 1Password-specific columns.
    var has1pExtra = hasAny(['website', 'one-time password', 'favorite', 'archived', 'tags', 'vault', 'type', 'category']);
    if (
      !has1pExtra &&
      hasAny(['title', 'başlık', 'baslik']) &&
      has('url') &&
      hasAny(['username', 'kullanıcı adı', 'kullanici adi']) &&
      hasAny(['password', 'parola', 'şifre', 'sifre']) &&
      (hasAny(['notes', 'note', 'notlar', 'not']) || has('otpauth'))
    ) {
      return { format: 'apple', type: 'csv', confidence: 'high' };
    }

    // 1Password CSV: Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes OR title,website,username,password,notes,one-time password
    if (
      has('one-time password') ||
      (has('title') && has('website')) ||
      (has('title') && has('url') && has('username') && has('password') && hasAny(['favorite', 'archived', 'tags', 'vault', 'type', 'category'])) ||
      has('otpauth') ||
      (has('title') && has('username') && (has('notes') || has('url')))
    ) {
      return { format: '1password', type: 'csv', confidence: 'high' };
    }

    // Proton Pass CSV: type,name,url,email,username,password,note,totp,createTime,modifyTime,vault
    if (
      has('email') &&
      has('username') &&
      has('password') &&
      (has('vault') || has('createtime') || has('modifytime'))
    ) {
      return { format: 'proton', type: 'csv', confidence: 'high' };
    }

    // Google Chrome / Edge / Brave CSV: name,url,username,password,note (plus localized TR variants)
    if (
      hasAny(['name', 'ad', 'isim', 'başlık', 'site adı']) &&
      hasAny(['url', 'web sitesi', 'adres', 'internet adresi', 'site adresi']) &&
      hasAny(['username', 'kullanıcı adı', 'kullanici adi', 'e-posta', 'eposta']) &&
      hasAny(['password', 'şifre', 'sifre', 'parola'])
    ) {
      return { format: 'chrome', type: 'csv', confidence: 'high' };
    }

    // Fuin native CSV: site,category,username,password,url,note,totp
    if (has('site') && (hasAny(['password', 'şifre', 'sifre', 'parola']) || hasAny(['username', 'kullanıcı adı', 'kullanici adi']))) {
      return { format: 'fuin', type: 'csv', confidence: 'high' };
    }

    // Fallback: Generic CSV if title/name/url and password columns exist
    if (
      hasAny(['title', 'name', 'site', 'service', 'url', 'ad', 'isim', 'başlık', 'site adı', 'web sitesi', 'adres']) &&
      hasAny(['password', 'pass', 'secret', 'şifre', 'sifre', 'parola'])
    ) {
      return { format: 'fuin', type: 'csv', confidence: 'medium' };
    }

    return { format: 'unknown', type: 'csv', confidence: 'none' };
  }

  /**
   * Primary detection entry point matching project contract:
   * returns 'bitwarden' | 'lastpass' | '1password' | 'proton' | 'chrome' | 'fuin' | 'unknown'
   * @param {string} text Raw file content.
   * @returns {string} Detected format name.
   */
  function detectFormat(text) {
    return detectFormatDetails(text).format;
  }

  return {
    detectFormat: detectFormat,
    detectFormatDetails: detectFormatDetails,
    stripBOM: stripBOM,
    preprocessCSV: preprocessCSV,
    detectCSVDelimiter: detectCSVDelimiter,
    extractCSVHeaders: extractCSVHeaders
  };
}));
