// ═══════════════════════════════════════════════════════════════════════════════
// FUIN STANDALONE NATIVE MESSAGING HOST (Pure Rust std — Zero External Crates)
//
// Chrome / Firefox Native Messaging stdio protocol:
//   [4-byte little-endian u32 length][UTF-8 JSON payload]
//
// Replaces ELECTRON_RUN_AS_NODE=1 wrapper so Electron FuseV1Options.RunAsNode
// can be permanently locked to `false` in production builds.
// ═══════════════════════════════════════════════════════════════════════════════

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PRODUCT_NAME: &str = "Fuin";
const MAX_MSG_SIZE: usize = 1024 * 1024; // 1 MiB
const PROTOCOL_VERSION: i64 = 1;
const MAX_JSON_DEPTH: usize = 16;

// ── Minimal RFC 8259 JSON Value ───────────────────────────────────────────────

#[derive(Clone, Debug)]
enum JsonVal {
    Null,
    Bool(bool),
    Num(f64, bool), // (value, is_int)
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            JsonVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_obj(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            JsonVal::Obj(m) => Some(m),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[JsonVal]> {
        match self {
            JsonVal::Arr(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    fn as_i64_loose(&self) -> Option<i64> {
        match self {
            JsonVal::Num(n, _) if n.is_finite() => {
                if n.fract() == 0.0 && *n >= (i64::MIN as f64) && *n < ((1u64 << 63) as f64) {
                    Some(*n as i64)
                } else {
                    None
                }
            }
            JsonVal::Str(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        }
    }

    fn as_f64_loose(&self) -> Option<f64> {
        match self {
            JsonVal::Num(n, _) if n.is_finite() => Some(*n),
            JsonVal::Str(s) => s.trim().parse::<f64>().ok().filter(|v| v.is_finite()),
            _ => None,
        }
    }

    fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    fn write_json(&self, out: &mut String) {
        match self {
            JsonVal::Null => out.push_str("null"),
            JsonVal::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            JsonVal::Num(n, is_int) => {
                if !n.is_finite() {
                    out.push_str("null");
                } else if *is_int && *n >= (i64::MIN as f64) && *n < ((1u64 << 63) as f64) {
                    out.push_str(&(*n as i64).to_string());
                } else {
                    out.push_str(&n.to_string());
                }
            }
            JsonVal::Str(s) => write_json_str(s, out),
            JsonVal::Arr(arr) => {
                out.push('[');
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_json(out);
                }
                out.push(']');
            }
            JsonVal::Obj(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_str(k, out);
                    out.push(':');
                    v.write_json(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_json_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse(&mut self) -> Result<JsonVal, &'static str> {
        self.skip_ws();
        let val = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("trailing characters");
        }
        Ok(val)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, &'static str> {
        if depth > MAX_JSON_DEPTH {
            return Err("max recursion depth exceeded");
        }
        self.skip_ws();
        match self.peek().ok_or("unexpected eof")? {
            b'"' => self.parse_string().map(JsonVal::Str),
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b't' => self.parse_literal(b"true", JsonVal::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonVal::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err("unexpected token"),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, &'static str> {
        if self.bytes.len() - self.pos >= lit.len() && &self.bytes[self.pos..self.pos + lit.len()] == lit {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err("invalid literal")
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, &'static str> {
        if self.bytes.len() - self.pos < 4 {
            return Err("truncated unicode escape");
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).map_err(|_| "invalid hex")?;
        let val = u16::from_str_radix(s, 16).map_err(|_| "invalid hex digit")?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        if self.peek() != Some(b'"') {
            return Err("expected quote");
        }
        self.pos += 1;
        let mut out = String::new();
        let mut start = self.pos;

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "invalid utf8")?;
                out.push_str(slice);
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err("unescaped control char");
            }
            if b == b'\\' {
                let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "invalid utf8")?;
                out.push_str(slice);
                self.pos += 1;
                let esc = self.peek().ok_or("truncated escape")?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.bytes.len() - self.pos < 2
                                || self.bytes[self.pos] != b'\\'
                                || self.bytes[self.pos + 1] != b'u'
                            {
                                return Err("missing low surrogate");
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low surrogate");
                            }
                            let cp = 0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(cp).ok_or("invalid scalar value")?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("unexpected low surrogate");
                        } else {
                            let ch = char::from_u32(code as u32).ok_or("invalid scalar value")?;
                            out.push(ch);
                        }
                    }
                    _ => return Err("invalid escape"),
                }
                start = self.pos;
            } else {
                self.pos += 1;
            }
        }
        Err("unterminated string")
    }

    fn parse_number(&mut self) -> Result<JsonVal, &'static str> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid number"),
        }
        let mut is_int = true;
        if self.peek() == Some(b'.') {
            is_int = false;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid fraction");
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_int = false;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid exponent");
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "invalid number utf8")?;
        let val = s.parse::<f64>().map_err(|_| "number overflow")?;
        if !val.is_finite() {
            return Err("non-finite number");
        }
        Ok(JsonVal::Num(val, is_int))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, &'static str> {
        self.pos += 1; // '['
        let mut arr = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(arr));
        }
        loop {
            arr.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(arr));
                }
                _ => return Err("expected comma or closing bracket"),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, &'static str> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("expected object key string");
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected colon");
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err("expected comma or closing brace"),
            }
        }
    }
}

// ── Pure-Rust SHA-256 & HMAC-SHA256 (for Windows pipe tagging) ────────────────

#[cfg(any(windows, test))]
const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[cfg(any(windows, test))]
fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

#[cfg(any(windows, test))]
fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k[..32].copy_from_slice(&hashed);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Vec::with_capacity(64 + msg.len());
    let mut opad = Vec::with_capacity(64 + 32);
    for i in 0..64 {
        ipad.push(k[i] ^ 0x36);
        opad.push(k[i] ^ 0x5c);
    }
    ipad.extend_from_slice(msg);
    let inner = sha256(&ipad);
    opad.extend_from_slice(&inner);
    sha256(&opad)
}

#[cfg(any(windows, test))]
fn derive_win32_pipe_path(token: &str) -> String {
    let mac = hmac_sha256(token.as_bytes(), b"fuin-win32-pipe-v1");
    let mut hex = String::with_capacity(24);
    for b in &mac[..12] {
        hex.push_str(&format!("{:02x}", b));
    }
    format!(r"\\.\pipe\fuin-ext-{}", hex)
}

// ── Paths, POSIX Permissions & Utilities ──────────────────────────────────────

fn get_user_data_path() -> PathBuf {
    if let Ok(override_dir) = env::var("FUIN_USER_DATA_DIR") {
        if !override_dir.trim().is_empty() {
            return PathBuf::from(override_dir);
        }
    }
    let home = env::var("HOME")
        .or_else(|_| env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    let base_dir = if cfg!(target_os = "macos") {
        PathBuf::from(home).join("Library").join("Application Support")
    } else if cfg!(windows) {
        env::var("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(home).join("AppData").join("Roaming"))
    } else {
        env::var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(home).join(".config"))
    };

    let prod_dir = base_dir.join(PRODUCT_NAME);
    if prod_dir.join("fuin.ext-token").exists() {
        return prod_dir;
    }
    let dev_dir = base_dir.join(PRODUCT_NAME.to_lowercase());
    if dev_dir.join("fuin.ext-token").exists() {
        return dev_dir;
    }
    prod_dir
}

#[cfg(unix)]
extern "C" {
    fn geteuid() -> u32;
}

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0))
        .as_millis() as i64
}

fn generate_req_id() -> String {
    let mut bytes = [0u8; 8];
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut bytes).is_ok() {
            let mut s = String::with_capacity(16);
            for b in bytes {
                s.push_str(&format!("{:02x}", b));
            }
            return s;
        }
    }
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0))
        .as_nanos();
    let pid = std::process::id() as u128;
    format!("{:016x}", (ns ^ (pid << 32)) as u64)
}

fn clamp_field(val: Option<&JsonVal>, max_chars: usize) -> String {
    match val {
        Some(JsonVal::Str(s)) => s.chars().take(max_chars).collect(),
        Some(JsonVal::Num(n, is_int)) => {
            let s = if *is_int && *n >= (i64::MIN as f64) && *n < ((1u64 << 63) as f64) {
                (*n as i64).to_string()
            } else {
                n.to_string()
            };
            s.chars().take(max_chars).collect()
        }
        Some(JsonVal::Bool(b)) => (if *b { "true" } else { "false" }).to_string(),
        _ => String::new(),
    }
}

fn is_valid_token_hex(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_cred_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn sanitize_id_list(val: Option<&JsonVal>) -> Vec<JsonVal> {
    let mut out = Vec::new();
    if let Some(arr) = val.and_then(|v| v.as_arr()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                if is_valid_cred_id(s) {
                    out.push(JsonVal::Str(s.to_string()));
                    if out.len() >= 32 {
                        break;
                    }
                }
            }
        }
    }
    out
}

fn sanitize_alg_list(val: Option<&JsonVal>) -> Vec<JsonVal> {
    let mut out = Vec::new();
    if let Some(arr) = val.and_then(|v| v.as_arr()) {
        for item in arr {
            let candidate = match item {
                JsonVal::Obj(map) => map.get("alg").and_then(|v| v.as_i64_loose()),
                other => other.as_i64_loose(),
            };
            if let Some(alg) = candidate {
                out.push(JsonVal::Num(alg as f64, true));
                if out.len() >= 16 {
                    break;
                }
            }
        }
    }
    out
}

fn host_error(code: &str) -> JsonVal {
    let mut map = BTreeMap::new();
    map.insert("error".to_string(), JsonVal::Str(code.to_string()));
    map.insert(
        "hostProtocolVersion".to_string(),
        JsonVal::Num(PROTOCOL_VERSION as f64, true),
    );
    map.insert("hostOk".to_string(), JsonVal::Bool(true));
    JsonVal::Obj(map)
}

fn simple_error(code: &str) -> JsonVal {
    let mut map = BTreeMap::new();
    map.insert("error".to_string(), JsonVal::Str(code.to_string()));
    JsonVal::Obj(map)
}

fn is_allowed_type(t: &str) -> bool {
    matches!(
        t,
        "lookup"
            | "list-vault-items"
            | "reveal"
            | "open-app"
            | "check-save-candidate"
            | "save-credential"
            | "exclude-domain"
            | "copy-secure"
            | "passkey-create"
            | "passkey-get"
            | "handshake"
            | "ping"
    )
}

fn is_allowed_copy_field(f: &str) -> bool {
    matches!(
        f,
        "username" | "password" | "totp" | "cardNumber" | "cardCvv" | "secureNote"
    )
}

// ── Native Messaging stdio I/O ────────────────────────────────────────────────

fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_MSG_SIZE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too large"));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    Ok(Some(body))
}

fn write_frame<W: Write>(writer: &mut W, val: &JsonVal) -> io::Result<()> {
    let mut json = val.to_json_string().into_bytes();
    if json.len() > MAX_MSG_SIZE {
        json = host_error("response-too-large").to_json_string().into_bytes();
    }
    let len = (json.len() as u32).to_le_bytes();
    writer.write_all(&len)?;
    writer.write_all(&json)?;
    writer.flush()
}

// ── IPC Transport & Token Validation ──────────────────────────────────────────

fn validate_and_read_token(user_data: &Path) -> Result<String, &'static str> {
    let token_path = user_data.join("fuin.ext-token");
    let meta = fs::symlink_metadata(&token_path).map_err(|_| "fuin-not-installed-or-never-run")?;
    let ft = meta.file_type();
    if ft.is_symlink() || !ft.is_file() {
        return Err("token-file-invalid");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let my_uid = unsafe { geteuid() };
        if meta.uid() != my_uid {
            return Err("token-file-wrong-owner");
        }
        let mode = meta.mode() & 0o777;
        if mode != 0o600 {
            return Err("token-file-insecure-permissions");
        }
    }
    let raw = fs::read_to_string(&token_path).map_err(|_| "fuin-not-installed-or-never-run")?;
    let token = raw.trim().to_string();
    if !is_valid_token_hex(&token) {
        return Err("token-file-invalid");
    }
    Ok(token)
}

#[cfg(unix)]
fn forward_to_fuin(user_data: &Path, mut payload: BTreeMap<String, JsonVal>) -> JsonVal {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::os::unix::net::UnixStream;

    let token = match validate_and_read_token(user_data) {
        Ok(t) => t,
        Err(code) => return host_error(code),
    };

    let sock_path = user_data.join("fuin-ext.sock");
    let sock_meta = match fs::symlink_metadata(&sock_path) {
        Ok(m) => m,
        Err(_) => return host_error("fuin-not-running"),
    };
    let ft = sock_meta.file_type();
    if ft.is_symlink() || !ft.is_socket() {
        return host_error("socket-path-invalid");
    }
    let my_uid = unsafe { geteuid() };
    if sock_meta.uid() != my_uid {
        return host_error("socket-path-wrong-owner");
    }
    if (sock_meta.mode() & 0o077) != 0 {
        return host_error("socket-path-insecure-permissions");
    }

    let mut stream = match UnixStream::connect(&sock_path) {
        Ok(s) => s,
        Err(_) => return host_error("fuin-not-running"),
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(32)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let req_id = generate_req_id();
    payload.insert("id".to_string(), JsonVal::Str(req_id));
    payload.insert("token".to_string(), JsonVal::Str(token));

    let mut line = JsonVal::Obj(payload).to_json_string();
    line.push('\n');
    if stream.write_all(line.as_bytes()).is_err() || stream.flush().is_err() {
        return host_error("fuin-not-running");
    }

    let mut collected = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => return host_error("connection-closed"),
            Ok(n) => {
                if let Some(rel_nl) = chunk[..n].iter().position(|&b| b == b'\n') {
                    if collected.len() + rel_nl > MAX_MSG_SIZE {
                        return simple_error("response-too-large");
                    }
                    collected.extend_from_slice(&chunk[..rel_nl]);
                    break;
                }
                if collected.len() + n > MAX_MSG_SIZE {
                    return simple_error("response-too-large");
                }
                collected.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
                return simple_error("timeout");
            }
            Err(_) => return host_error("fuin-not-running"),
        }
    }

    match std::str::from_utf8(&collected) {
        Ok(s) => JsonParser::new(s).parse().unwrap_or_else(|_| simple_error("bad-response")),
        Err(_) => simple_error("bad-response"),
    }
}

#[cfg(windows)]
fn forward_to_fuin(user_data: &Path, mut payload: BTreeMap<String, JsonVal>) -> JsonVal {
    use std::fs::OpenOptions;
    use std::sync::mpsc;
    use std::thread;

    let token = match validate_and_read_token(user_data) {
        Ok(t) => t,
        Err(code) => return host_error(code),
    };
    let pipe_path = derive_win32_pipe_path(&token);
    let req_id = generate_req_id();
    payload.insert("id".to_string(), JsonVal::Str(req_id));
    payload.insert("token".to_string(), JsonVal::Str(token));

    let mut line = JsonVal::Obj(payload).to_json_string();
    line.push('\n');

    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut pipe = match OpenOptions::new().read(true).write(true).open(&pipe_path) {
            Ok(f) => f,
            Err(_) => {
                let _ = tx.send(host_error("fuin-not-running"));
                return;
            }
        };
        if pipe.write_all(line.as_bytes()).is_err() || pipe.flush().is_err() {
            let _ = tx.send(host_error("fuin-not-running"));
            return;
        }
        let mut collected = Vec::new();
        let mut chunk = [0u8; 4096];
        let resp = loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break host_error("connection-closed"),
                Ok(n) => {
                    if let Some(rel_nl) = chunk[..n].iter().position(|&b| b == b'\n') {
                        if collected.len() + rel_nl > MAX_MSG_SIZE {
                            break simple_error("response-too-large");
                        }
                        collected.extend_from_slice(&chunk[..rel_nl]);
                        break match std::str::from_utf8(&collected) {
                            Ok(s) => JsonParser::new(s).parse().unwrap_or_else(|_| simple_error("bad-response")),
                            Err(_) => simple_error("bad-response"),
                        };
                    }
                    if collected.len() + n > MAX_MSG_SIZE {
                        break simple_error("response-too-large");
                    }
                    collected.extend_from_slice(&chunk[..n]);
                }
                Err(_) => break host_error("fuin-not-running"),
            }
        };
        let _ = tx.send(resp);
    });

    match rx.recv_timeout(Duration::from_secs(32)) {
        Ok(val) => val,
        Err(mpsc::RecvTimeoutError::Timeout) => simple_error("timeout"),
        Err(mpsc::RecvTimeoutError::Disconnected) => host_error("fuin-not-running"),
    }
}

// ── Message Sanitization & Dispatch ───────────────────────────────────────────

fn handle_message(raw_json: &str, user_data: &Path) -> Option<JsonVal> {
    let parsed = match JsonParser::new(raw_json).parse() {
        Ok(v) => v,
        Err(_) => return None, // ignore malformed JSON matching host.js
    };
    let obj = match parsed.as_obj() {
        Some(o) => o,
        None => return Some(simple_error("bad-request")),
    };
    let msg_type = match obj.get("type").and_then(|v| v.as_str()) {
        Some(t) => t,
        None => return Some(simple_error("bad-request")),
    };
    if !is_allowed_type(msg_type) {
        return Some(simple_error("unknown-type"));
    }

    if msg_type != "handshake" && msg_type != "ping" && msg_type != "open-app" {
        if let Some(pv) = obj.get("protocolVersion") {
            let num_opt = pv.as_f64_loose();
            let matches = match num_opt {
                Some(n) => n == (PROTOCOL_VERSION as f64),
                None => false,
            };
            if !matches {
                let mut m = BTreeMap::new();
                m.insert("error".to_string(), JsonVal::Str("protocol-mismatch".to_string()));
                m.insert("hostProtocolVersion".to_string(), JsonVal::Num(PROTOCOL_VERSION as f64, true));
                m.insert("protocolVersion".to_string(), JsonVal::Num(PROTOCOL_VERSION as f64, true));
                m.insert(
                    "clientProtocolVersion".to_string(),
                    match num_opt {
                        Some(n) => JsonVal::Num(n, n.fract() == 0.0),
                        None => JsonVal::Null,
                    },
                );
                m.insert("compatible".to_string(), JsonVal::Bool(false));
                return Some(JsonVal::Obj(m));
            }
        }
    }

    let mut sanitized = BTreeMap::new();
    sanitized.insert("type".to_string(), JsonVal::Str(msg_type.to_string()));
    if let Some(n) = obj.get("protocolVersion").and_then(|v| v.as_f64_loose()) {
        sanitized.insert("protocolVersion".to_string(), JsonVal::Num(n, n.fract() == 0.0));
    }

    match msg_type {
        "lookup" => {
            sanitized.insert("domain".to_string(), JsonVal::Str(clamp_field(obj.get("domain"), 253)));
        }
        "reveal" => {
            sanitized.insert("entryId".to_string(), JsonVal::Str(clamp_field(obj.get("entryId"), 128)));
            sanitized.insert("domain".to_string(), JsonVal::Str(clamp_field(obj.get("domain"), 253)));
        }
        "copy-secure" => {
            sanitized.insert("entryId".to_string(), JsonVal::Str(clamp_field(obj.get("entryId"), 128)));
            sanitized.insert("domain".to_string(), JsonVal::Str(clamp_field(obj.get("domain"), 253)));
            let field = obj
                .get("field")
                .and_then(|v| v.as_str())
                .filter(|f| is_allowed_copy_field(f))
                .unwrap_or("password");
            sanitized.insert("field".to_string(), JsonVal::Str(field.to_string()));
        }
        "check-save-candidate" => {
            sanitized.insert("domain".to_string(), JsonVal::Str(clamp_field(obj.get("domain"), 253)));
            sanitized.insert("username".to_string(), JsonVal::Str(clamp_field(obj.get("username"), 512)));
            sanitized.insert("password".to_string(), JsonVal::Str(clamp_field(obj.get("password"), 1024)));
        }
        "save-credential" => {
            sanitized.insert("domain".to_string(), JsonVal::Str(clamp_field(obj.get("domain"), 253)));
            sanitized.insert("username".to_string(), JsonVal::Str(clamp_field(obj.get("username"), 512)));
            sanitized.insert("password".to_string(), JsonVal::Str(clamp_field(obj.get("password"), 1024)));
            if let Some(upd) = obj.get("updateEntryId") {
                let s = clamp_field(Some(upd), 128);
                if !s.is_empty() {
                    sanitized.insert("updateEntryId".to_string(), JsonVal::Str(s));
                }
            }
        }
        "exclude-domain" => {
            sanitized.insert("domain".to_string(), JsonVal::Str(clamp_field(obj.get("domain"), 253)));
        }
        "passkey-create" => {
            sanitized.insert("origin".to_string(), JsonVal::Str(clamp_field(obj.get("origin"), 256)));
            sanitized.insert("hostname".to_string(), JsonVal::Str(clamp_field(obj.get("hostname"), 253)));
            sanitized.insert("rpId".to_string(), JsonVal::Str(clamp_field(obj.get("rpId"), 253)));
            sanitized.insert("rpName".to_string(), JsonVal::Str(clamp_field(obj.get("rpName"), 128)));
            sanitized.insert("userIdB64u".to_string(), JsonVal::Str(clamp_field(obj.get("userIdB64u"), 256)));
            sanitized.insert("userName".to_string(), JsonVal::Str(clamp_field(obj.get("userName"), 256)));
            sanitized.insert(
                "userDisplayName".to_string(),
                JsonVal::Str(clamp_field(obj.get("userDisplayName"), 256)),
            );
            sanitized.insert(
                "challengeB64u".to_string(),
                JsonVal::Str(clamp_field(obj.get("challengeB64u"), 512)),
            );
            sanitized.insert(
                "pubKeyCredParams".to_string(),
                JsonVal::Arr(sanitize_alg_list(obj.get("pubKeyCredParams"))),
            );
            sanitized.insert(
                "excludeCredentials".to_string(),
                JsonVal::Arr(sanitize_id_list(obj.get("excludeCredentials"))),
            );
        }
        "passkey-get" => {
            sanitized.insert("origin".to_string(), JsonVal::Str(clamp_field(obj.get("origin"), 256)));
            sanitized.insert("hostname".to_string(), JsonVal::Str(clamp_field(obj.get("hostname"), 253)));
            sanitized.insert("rpId".to_string(), JsonVal::Str(clamp_field(obj.get("rpId"), 253)));
            sanitized.insert(
                "challengeB64u".to_string(),
                JsonVal::Str(clamp_field(obj.get("challengeB64u"), 512)),
            );
            sanitized.insert(
                "allowCredentials".to_string(),
                JsonVal::Arr(sanitize_id_list(obj.get("allowCredentials"))),
            );
        }
        "handshake" => {
            sanitized.insert(
                "clientVersion".to_string(),
                JsonVal::Str(clamp_field(obj.get("clientVersion"), 32)),
            );
            let pv = obj
                .get("protocolVersion")
                .and_then(|v| v.as_f64_loose())
                .unwrap_or(1.0);
            sanitized.insert("protocolVersion".to_string(), JsonVal::Num(pv, pv.fract() == 0.0));
            sanitized.insert(
                "hostProtocolVersion".to_string(),
                JsonVal::Num(PROTOCOL_VERSION as f64, true),
            );
        }
        "ping" => {
            sanitized.insert("timestamp".to_string(), JsonVal::Num(current_epoch_ms() as f64, true));
        }
        _ => {}
    }

    Some(forward_to_fuin(user_data, sanitized))
}

fn main() {
    let user_data = get_user_data_path();
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    loop {
        match read_frame(&mut reader) {
            Ok(Some(body)) => {
                if let Ok(raw_str) = std::str::from_utf8(&body) {
                    if let Some(resp) = handle_message(raw_str, &user_data) {
                        if write_frame(&mut writer, &resp).is_err() {
                            break;
                        }
                    }
                }
            }
            Ok(None) => break, // clean EOF
            Err(e) => {
                let _ = writeln!(io::stderr(), "{}", e);
                std::process::exit(1);
            }
        }
    }
}
