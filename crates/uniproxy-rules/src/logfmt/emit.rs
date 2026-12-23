//! Output of one log-format item: escaping, quoting, and the JSON and CBOR encodings.
//!
//! Two escaping styles exist. Rule fields (`render`) keep the header-field rule of 8.2.6: a
//! control byte becomes `%XX`. Access logs (`render_log`) use the escapes of HAProxy's log.c for
//! log values: a byte outside 32..126, `#` and `"` become `#XX`, and the header capture map
//! escapes `{|}` too. In both styles no output byte can end a line or a header line.

use std::io::Write as _;
use std::net::IpAddr;

use uniproxy_acl::sample::Sample;

use super::flags::{BIN, CBOR, ESC, HEXA, JSON, MANDATORY, QUOTE, UTF8};

const HEX: &[u8; 16] = b"0123456789ABCDEF";

/// Which escapes a value gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Style {
    /// Rule fields: `%XX` for control bytes.
    Header,
    /// Access logs: `#XX` for control, high and log-special bytes.
    Log,
}

/// Type override of an item, `%(name:type)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cast {
    Auto,
    Str,
    SInt,
    Bool,
}

/// One value to write. Unknown values say so, and each encoding prints them as it prints
/// missing data: nothing in rule fields, `-` or `""` in plain logs, `null` in JSON.
pub(crate) enum Value<'a> {
    /// A text value that is unknown.
    Missing,
    /// Text pieces, escaped. `hdr` selects the header-capture map.
    Text {
        parts: &'a [&'a [u8]],
        hdr: bool,
    },
    /// A name from the configuration, in pieces: nobody can put anything into the line with it,
    /// and `#` stays as it is.
    Name(&'a [&'a [u8]]),
    /// Fixed ASCII from the item itself (dates, termination states). Plain text does not quote
    /// it; JSON and CBOR write it as a string.
    Raw(&'a [u8]),
    /// An address. In hex form (`X`) it is raw hex in plain text.
    Ip(Option<IpAddr>),
    /// A number. `timer` selects the unknown form `-1` (and `-` otherwise). `hex` is the width
    /// of the `X` form, used only with the `X` flag; `pad` is the minimum width of the decimal.
    Num {
        value: Option<i64>,
        timer: bool,
        plus: bool,
        pad: usize,
        hex: usize,
    },
    Bool(Option<bool>),
    /// A 64-bit value in 16 hex digits (`%[ssl_fc_err,hex]`).
    Hex64(Option<u64>),
    /// The result of a sample expression; `None` when it has no value.
    Sample(Option<Sample<'a>>),
}

/// Writes one item's value (or the pieces of a composite) to `out`.
pub(crate) struct Sink<'o> {
    pub out: &'o mut Vec<u8>,
    pub style: Style,
    pub flags: u16,
    pub cast: Cast,
}

impl Sink<'_> {
    fn json(&self) -> bool {
        self.flags & JSON != 0
    }

    fn cbor(&self) -> bool {
        self.flags & CBOR != 0
    }

    fn plain(&self) -> bool {
        self.flags & (JSON | CBOR) == 0
    }

    fn quote(&self) -> bool {
        self.flags & QUOTE != 0
    }

    fn header(&self) -> bool {
        self.style == Style::Header
    }

    /// True when text is quoted (`Q`).
    pub fn quoted(&self) -> bool {
        self.quote()
    }

    /// Writes `value` in the encoding of the item.
    pub fn emit(&mut self, value: Value<'_>) {
        if self.json() {
            self.emit_json(value);
        } else if self.cbor() {
            self.emit_cbor(value);
        } else {
            self.emit_plain(value);
        }
    }

    // ---- plain text

    fn emit_plain(&mut self, value: Value<'_>) {
        match value {
            Value::Missing
            | Value::Sample(None)
            | Value::Ip(None)
            | Value::Bool(None)
            | Value::Hex64(None) => {
                self.plain_missing();
            }
            Value::Num {
                value: None,
                timer,
                plus,
                ..
            } => {
                if self.header() {
                    return;
                }
                if plus {
                    self.out.push(b'+');
                }
                self.out.extend_from_slice(if timer { b"-1" } else { b"-" });
            }
            Value::Num {
                value: Some(v),
                plus,
                pad,
                hex,
                ..
            } => {
                if plus {
                    self.out.push(b'+');
                }
                if hex > 0 && self.flags & HEXA != 0 {
                    let _ = write!(self.out, "{:0width$X}", v as u64, width = hex);
                } else if pad > 0 {
                    let _ = write!(self.out, "{v:0width$}", width = pad);
                } else {
                    let _ = write!(self.out, "{v}");
                }
            }
            Value::Text { parts, hdr } => self.plain_text(parts, self.style, hdr),
            Value::Name(parts) => self.plain_text(parts, Style::Header, false),
            Value::Raw(bytes) => self.out.extend_from_slice(bytes),
            Value::Ip(Some(ip)) => {
                if self.flags & HEXA != 0 {
                    put_hex_ip(self.out, ip);
                } else {
                    self.quoted_display(&ip);
                }
            }
            Value::Bool(Some(b)) => self.quoted_display(&u8::from(b)),
            Value::Hex64(Some(v)) => {
                let _ = write!(self.out, "{v:016X}");
            }
            Value::Sample(Some(sample)) => self.sample_plain(sample),
        }
    }

    /// The value of an unknown text: nothing in rule fields, `""` when quoted, else `-`.
    fn plain_missing(&mut self) {
        if self.header() {
            return;
        }
        if self.quote() {
            self.out.extend_from_slice(b"\"\"");
        } else {
            self.out.push(b'-');
        }
    }

    fn quoted_display(&mut self, value: &dyn std::fmt::Display) {
        let quote = self.quote();
        if quote {
            self.out.push(b'"');
        }
        let _ = write!(self.out, "{value}");
        if quote {
            self.out.push(b'"');
        }
    }

    fn sample_plain(&mut self, sample: Sample<'_>) {
        match sample {
            Sample::Str(b) | Sample::Bin(b) => {
                let bytes: &[u8] = &b;
                self.emit_plain(Value::Text {
                    parts: &[bytes],
                    hdr: false,
                });
            }
            Sample::Int(v) => self.quoted_display(&v),
            Sample::Bool(b) => self.quoted_display(&u8::from(b)),
            Sample::Ip(ip) => self.quoted_display(&ip),
        }
    }

    fn plain_text(&mut self, parts: &[&[u8]], style: Style, hdr: bool) {
        let quote = self.quote();
        if parts.iter().all(|p| p.is_empty()) && !quote {
            if self.flags & MANDATORY != 0 {
                self.out.push(b'-');
            }
            return;
        }
        if quote {
            self.out.push(b'"');
        }
        for part in parts {
            put_escaped(self.out, style, self.flags, hdr, part);
        }
        if quote {
            self.out.push(b'"');
        }
    }

    // ---- JSON

    fn emit_json(&mut self, value: Value<'_>) {
        match value {
            Value::Missing
            | Value::Sample(None)
            | Value::Ip(None)
            | Value::Bool(None)
            | Value::Hex64(None) => {
                self.out.extend_from_slice(b"null");
            }
            Value::Num {
                value: None,
                timer: false,
                ..
            } => self.out.extend_from_slice(b"null"),
            Value::Num {
                value: None,
                timer: true,
                ..
            } => self.json_int(-1),
            Value::Num {
                value: Some(v),
                hex,
                ..
            } => {
                if hex > 0 && self.flags & HEXA != 0 {
                    self.out.push(b'"');
                    let _ = write!(self.out, "{:0width$X}", v as u64, width = hex);
                    self.out.push(b'"');
                } else {
                    self.json_int(v);
                }
            }
            Value::Text { parts, .. } | Value::Name(parts) => {
                self.out.push(b'"');
                for part in parts {
                    json_piece(self.out, part, self.flags & UTF8 != 0);
                }
                self.out.push(b'"');
            }
            Value::Raw(bytes) => {
                self.out.push(b'"');
                json_piece(self.out, bytes, self.flags & UTF8 != 0);
                self.out.push(b'"');
            }
            Value::Ip(Some(ip)) => {
                self.out.push(b'"');
                if self.flags & HEXA != 0 {
                    put_hex_ip(self.out, ip);
                } else {
                    let _ = write!(self.out, "{ip}");
                }
                self.out.push(b'"');
            }
            Value::Bool(Some(b)) => match self.cast {
                Cast::Str => self
                    .out
                    .extend_from_slice(if b { b"\"1\"" } else { b"\"0\"" }),
                Cast::SInt => self.out.push(b'0' + u8::from(b)),
                _ => self
                    .out
                    .extend_from_slice(if b { b"true" } else { b"false" }),
            },
            Value::Hex64(Some(v)) => {
                self.out.push(b'"');
                let _ = write!(self.out, "{v:016X}");
                self.out.push(b'"');
            }
            Value::Sample(Some(sample)) => self.sample_json(sample),
        }
    }

    fn json_int(&mut self, v: i64) {
        match self.cast {
            Cast::Str => {
                let _ = write!(self.out, "\"{v}\"");
            }
            Cast::Bool => self
                .out
                .extend_from_slice(if v != 0 { b"true" } else { b"false" }),
            _ => {
                let _ = write!(self.out, "{v}");
            }
        }
    }

    fn sample_json(&mut self, sample: Sample<'_>) {
        match sample {
            Sample::Str(b) | Sample::Bin(b) => {
                self.out.push(b'"');
                json_piece(self.out, &b, self.flags & UTF8 != 0);
                self.out.push(b'"');
            }
            Sample::Int(v) => self.json_int(v),
            Sample::Bool(b) => match self.cast {
                Cast::Str => self
                    .out
                    .extend_from_slice(if b { b"\"1\"" } else { b"\"0\"" }),
                _ => self
                    .out
                    .extend_from_slice(if b { b"true" } else { b"false" }),
            },
            Sample::Ip(ip) => {
                self.out.push(b'"');
                let _ = write!(self.out, "{ip}");
                self.out.push(b'"');
            }
        }
    }

    // ---- CBOR

    fn emit_cbor(&mut self, value: Value<'_>) {
        match value {
            Value::Missing
            | Value::Sample(None)
            | Value::Ip(None)
            | Value::Bool(None)
            | Value::Hex64(None) => {
                self.cbor_byte(0xF6);
            }
            Value::Num {
                value: None,
                timer: false,
                ..
            } => self.cbor_byte(0xF6),
            Value::Num {
                value: None,
                timer: true,
                ..
            } => self.cbor_int(-1),
            Value::Num {
                value: Some(v),
                hex,
                ..
            } => {
                if self.cast == Cast::Bool {
                    self.cbor_byte(if v != 0 { 0xF5 } else { 0xF4 });
                } else if hex > 0 && self.flags & HEXA != 0 {
                    let s = format!("{:0width$X}", v as u64, width = hex);
                    self.cbor_text(&[s.as_bytes()]);
                } else {
                    self.cbor_int(v);
                }
            }
            Value::Text { parts, .. } | Value::Name(parts) => self.cbor_text(parts),
            Value::Raw(bytes) => self.cbor_text(&[bytes]),
            Value::Ip(Some(ip)) => {
                let s = if self.flags & HEXA != 0 {
                    let mut hex = Vec::new();
                    put_hex_ip(&mut hex, ip);
                    hex
                } else {
                    ip.to_string().into_bytes()
                };
                self.cbor_text(&[s.as_slice()]);
            }
            Value::Bool(Some(b)) => self.cbor_byte(if b { 0xF5 } else { 0xF4 }),
            Value::Hex64(Some(v)) => {
                let s = format!("{v:016X}");
                self.cbor_text(&[s.as_bytes()]);
            }
            Value::Sample(Some(sample)) => match sample {
                Sample::Str(b) | Sample::Bin(b) => {
                    let bytes: &[u8] = &b;
                    self.cbor_text(&[bytes]);
                }
                Sample::Int(v) => self.cbor_int(v),
                Sample::Bool(b) => self.cbor_byte(if b { 0xF5 } else { 0xF4 }),
                Sample::Ip(ip) => self.cbor_text(&[ip.to_string().as_bytes()]),
            },
        }
    }

    // ---- composite strings: lists and captures are assembled from these

    /// Starts a string: a quote in plain text when quoting, `"` in JSON, an indefinite CBOR text.
    pub fn str_begin(&mut self) {
        if self.json() || (self.plain() && self.quote()) {
            self.out.push(b'"');
        } else if self.cbor() {
            self.cbor_byte(0x7F);
        }
    }

    /// A piece of text inside a string, escaped for the encoding.
    pub fn str_part(&mut self, bytes: &[u8], hdr: bool) {
        if self.json() {
            json_piece(self.out, bytes, self.flags & UTF8 != 0);
        } else if self.cbor() {
            self.cbor_chunk(bytes);
        } else {
            put_escaped(self.out, self.style, self.flags, hdr, bytes);
        }
    }

    /// Structural text of the item (`{`, `|`, `?`, `-`): written as it is.
    pub fn str_lit(&mut self, bytes: &[u8]) {
        if self.cbor() {
            self.cbor_chunk(bytes);
        } else {
            self.out.extend_from_slice(bytes);
        }
    }

    /// Ends a string started with [`Sink::str_begin`].
    pub fn str_end(&mut self) {
        if self.json() || (self.plain() && self.quote()) {
            self.out.push(b'"');
        } else if self.cbor() {
            self.cbor_byte(0xFF);
        }
    }

    /// Starts a list of strings: `[` in JSON, an indefinite array in CBOR.
    pub fn list_begin(&mut self) {
        if self.json() {
            self.out.push(b'[');
        } else if self.cbor() {
            self.cbor_byte(0x9F);
        }
    }

    /// Separates two list elements.
    pub fn list_sep(&mut self) {
        if self.json() {
            self.out.extend_from_slice(b", ");
        } else if !self.cbor() {
            self.out.push(b' ');
        }
    }

    /// Ends a list started with [`Sink::list_begin`].
    pub fn list_end(&mut self) {
        if self.json() {
            self.out.push(b']');
        } else if self.cbor() {
            self.cbor_byte(0xFF);
        }
    }

    /// The value of a composite item that has nothing to show.
    pub fn nothing(&mut self) {
        if self.json() {
            self.out.extend_from_slice(b"null");
        } else if self.cbor() {
            self.cbor_byte(0xF6);
        }
    }

    /// A key of a JSON object or a CBOR map: `"name": ` or the CBOR text.
    pub fn key(&mut self, name: &[u8]) {
        if self.json() {
            self.out.push(b'"');
            json_piece(self.out, name, false);
            self.out.extend_from_slice(b"\": ");
        } else if self.cbor() {
            self.cbor_chunk_definite(name);
        }
    }

    // ---- CBOR primitives: bytes are written raw with BIN, else as two hex digits each

    fn cbor_bytes(&mut self, bytes: &[u8]) {
        if self.flags & BIN != 0 {
            self.out.extend_from_slice(bytes);
        } else {
            for &b in bytes {
                self.out.push(HEX[usize::from(b >> 4)]);
                self.out.push(HEX[usize::from(b & 15)]);
            }
        }
    }

    /// One raw byte of the CBOR framing.
    pub fn cbor_byte(&mut self, b: u8) {
        self.cbor_bytes(&[b]);
    }

    fn cbor_head(&mut self, major: u8, n: u64) {
        let m = major << 5;
        if n < 24 {
            self.cbor_byte(m | n as u8);
        } else if n <= 0xFF {
            self.cbor_byte(m | 24);
            self.cbor_bytes(&[n as u8]);
        } else if n <= 0xFFFF {
            self.cbor_byte(m | 25);
            self.cbor_bytes(&(n as u16).to_be_bytes());
        } else if n <= 0xFFFF_FFFF {
            self.cbor_byte(m | 26);
            self.cbor_bytes(&(n as u32).to_be_bytes());
        } else {
            self.cbor_byte(m | 27);
            self.cbor_bytes(&n.to_be_bytes());
        }
    }

    fn cbor_int(&mut self, v: i64) {
        if v >= 0 {
            self.cbor_head(0, v as u64);
        } else {
            self.cbor_head(1, (-1 - v) as u64);
        }
    }

    /// A definite-length text chunk.
    fn cbor_chunk_definite(&mut self, bytes: &[u8]) {
        self.cbor_head(3, bytes.len() as u64);
        self.cbor_bytes(bytes);
    }

    fn cbor_chunk(&mut self, bytes: &[u8]) {
        if !bytes.is_empty() {
            self.cbor_chunk_definite(bytes);
        }
    }

    fn cbor_text(&mut self, parts: &[&[u8]]) {
        self.cbor_byte(0x7F);
        for part in parts {
            self.cbor_chunk(part);
        }
        self.cbor_byte(0xFF);
    }
}

/// Writes literal text of the format. Control bytes are escaped in the style's way; the rest is
/// the author's text and passes unchanged.
pub(crate) fn put_literal(out: &mut Vec<u8>, style: Style, bytes: &[u8]) {
    for &b in bytes {
        let special = match style {
            Style::Header => (b < 0x20 && b != b'\t') || b == 0x7f,
            Style::Log => b < 0x20 || b == 0x7f,
        };
        if special {
            put_hex_byte(out, if style == Style::Header { b'%' } else { b'#' }, b);
        } else {
            out.push(b);
        }
    }
}

/// Writes one byte of text with its escape: `prefix` and two hex digits.
fn put_hex_byte(out: &mut Vec<u8>, prefix: u8, b: u8) {
    out.push(prefix);
    out.push(HEX[usize::from(b >> 4)]);
    out.push(HEX[usize::from(b & 15)]);
}

/// Writes `bytes` escaped for `style`. Quoting (`Q`) escapes `"` and `\` in header style;
/// `E` escapes `"`, `\` and `]` for RFC 5424 structured data.
fn put_escaped(out: &mut Vec<u8>, style: Style, flags: u16, hdr: bool, bytes: &[u8]) {
    let quote = flags & QUOTE != 0;
    let esc = flags & ESC != 0;
    for &b in bytes {
        match style {
            Style::Header => {
                if (b < 0x20 && b != b'\t') || b == 0x7f {
                    put_hex_byte(out, b'%', b);
                } else if (b == b'"' || b == b'\\') && (quote || esc) {
                    out.push(b'\\');
                    out.push(b);
                } else if b == b']' && esc {
                    out.extend_from_slice(b"\\]");
                } else {
                    out.push(b);
                }
            }
            Style::Log => {
                if !(0x20..0x7f).contains(&b)
                    || b == b'#'
                    || (hdr && matches!(b, b'{' | b'|' | b'}'))
                {
                    put_hex_byte(out, b'#', b);
                } else if b == b'"' {
                    if esc {
                        out.extend_from_slice(b"\\\"");
                    } else {
                        put_hex_byte(out, b'#', b);
                    }
                } else if esc && (b == b'\\' || b == b']') {
                    out.push(b'\\');
                    out.push(b);
                } else {
                    out.push(b);
                }
            }
        }
    }
}

/// Writes an address in hex, most significant byte first (`X`).
fn put_hex_ip(out: &mut Vec<u8>, ip: IpAddr) {
    let bytes: Vec<u8> = match ip {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    };
    for b in bytes {
        out.push(HEX[usize::from(b >> 4)]);
        out.push(HEX[usize::from(b & 15)]);
    }
}

/// Writes `bytes` as the inside of a JSON string. Control bytes, DEL and bytes above 127 are
/// escaped one byte at a time; with `utf8`, valid multi-byte sequences pass unchanged, except
/// the C1 controls U+0080..U+009F, which are escaped by code point.
pub(crate) fn json_piece(out: &mut Vec<u8>, bytes: &[u8], utf8: bool) {
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\' {
            out.push(b);
            i += 1;
            continue;
        }
        let seq = if b >= 0x80 && utf8 {
            utf8_len(&bytes[i..])
        } else {
            None
        };
        if let Some(n) = seq {
            if b == 0xC2 && (0x80..=0x9F).contains(&bytes[i + 1]) {
                out.extend_from_slice(b"\\u00");
                out.push(HEX[usize::from(bytes[i + 1] >> 4)]);
                out.push(HEX[usize::from(bytes[i + 1] & 15)]);
                i += 2;
            } else {
                out.extend_from_slice(&bytes[i..i + n]);
                i += n;
            }
            continue;
        }
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0C => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            _ => {
                out.extend_from_slice(b"\\u00");
                out.push(HEX[usize::from(b >> 4)]);
                out.push(HEX[usize::from(b & 15)]);
            }
        }
        i += 1;
    }
}

/// Length of the valid UTF-8 sequence that starts `s`, if there is one.
fn utf8_len(s: &[u8]) -> Option<usize> {
    let n = match s[0] {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return None,
    };
    (s.len() >= n && std::str::from_utf8(&s[..n]).is_ok()).then_some(n)
}
