//! JSON converters: `json`, `json_query`, and the JWT header and payload extraction.

use super::{Data, PrepEnv, Prepared, Scratch, arg_literal, bytes_of, int_out, str_out};

use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

// ---------------------------------------------------------------------------------------------
// JSON.
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decoder {
    Ascii,
    Utf8,
    Utf8S,
    Utf8P,
    Utf8PS,
}

fn decoder_of(name: &str) -> Option<Decoder> {
    Some(match name {
        "ascii" => Decoder::Ascii,
        "utf8" => Decoder::Utf8,
        "utf8s" => Decoder::Utf8S,
        "utf8p" => Decoder::Utf8P,
        "utf8ps" => Decoder::Utf8PS,
        _ => return None,
    })
}

/// Decodes one UTF-8 sequence at `i`. Returns the code point, its length and whether it was
/// overlong. `Err(())` marks a malformed sequence.
fn utf8_at(b: &[u8], i: usize) -> Result<(u32, usize, bool), ()> {
    let c0 = b[i];
    if c0 < 0x80 {
        return Ok((u32::from(c0), 1, false));
    }
    // C0 and C1 lead overlong two-byte forms; they are decoded so that the permissive decoders
    // can accept them, and the overlong check rejects them for the strict ones.
    let n = match c0 {
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return Err(()),
    };
    if i + n > b.len() {
        return Err(());
    }
    let mask = match n {
        2 => 0x1F,
        3 => 0x0F,
        _ => 0x07,
    };
    let mut cp = u32::from(c0) & mask;
    for k in 1..n {
        let c = b[i + k];
        if c & 0xC0 != 0x80 {
            return Err(());
        }
        cp = (cp << 6) | u32::from(c & 0x3F);
    }
    let overlong = match n {
        2 => cp < 0x80,
        3 => cp < 0x800,
        _ => cp < 0x1_0000,
    };
    if cp > 0x10_FFFF || (0xD800..=0xDFFF).contains(&cp) {
        return Err(());
    }
    Ok((cp, n, overlong))
}

fn json_escape(input: &[u8], dec: Decoder) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() + 8);
    let mut i = 0;
    let silent = matches!(dec, Decoder::Utf8S | Decoder::Utf8PS);
    let permissive = matches!(dec, Decoder::Utf8P | Decoder::Utf8PS);
    while i < input.len() {
        let (cp, len) = if dec == Decoder::Ascii {
            (u32::from(input[i]), 1)
        } else {
            match utf8_at(input, i) {
                Ok((cp, len, overlong)) if !overlong || permissive => (cp, len),
                Ok((_, len, _)) => {
                    // Overlong and not permitted.
                    if silent {
                        i += len;
                        continue;
                    }
                    return None;
                }
                Err(()) => {
                    if silent {
                        i += 1;
                        continue;
                    }
                    return None;
                }
            }
        };
        i += len;
        match cp {
            0x22 => out.extend_from_slice(b"\\\""),
            0x5C => out.extend_from_slice(b"\\\\"),
            0x2F => out.extend_from_slice(b"\\/"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0C => out.extend_from_slice(b"\\f"),
            0x0A => out.extend_from_slice(b"\\n"),
            0x0D => out.extend_from_slice(b"\\r"),
            0x09 => out.extend_from_slice(b"\\t"),
            0x20..=0x7E => out.push(cp as u8),
            0x00..=0xFFFF => out.extend_from_slice(format!("\\u{cp:04x}").as_bytes()),
            _ => {
                // The JSON escape syntax has four hex digits only.
                if silent {
                    continue;
                }
                return None;
            }
        }
    }
    Some(out)
}

pub(super) fn prep_json(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    if let Some(Arg::Str(name)) = args.first()
        && decoder_of(name).is_none()
    {
        return Err(format!("unknown decoder '{name}' (ascii, utf8, utf8s, utf8p, utf8ps)"));
    }
    Ok(Data::None)
}

pub(super) fn c_json<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let dec = match p.args.first() {
        Some(Arg::Str(name)) => decoder_of(name)?,
        _ => Decoder::Utf8,
    };
    str_out(json_escape(&bytes_of(s)?, dec)?)
}

/// One step of a JSONPath expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonStep {
    Key(String),
    Index(usize),
}

/// A JSONPath subset: `$`, `.name`, `['name']`, `["name"]` and `[n]`, with `\` escaping one
/// character inside names. Recursive descent, wildcards and filters are rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonPath {
    pub steps: Vec<JsonStep>,
}

impl JsonPath {
    pub fn parse(text: &str) -> Result<JsonPath, String> {
        let b = text.as_bytes();
        if b.first() != Some(&b'$') {
            return Err(format!("JSON path '{text}' must start with '$'"));
        }
        let mut steps = Vec::new();
        let mut i = 1;
        while i < b.len() {
            match b[i] {
                b'.' if b.get(i + 1) == Some(&b'.') => {
                    return Err("recursive descent ('..') is not supported".into());
                }
                b'.' => {
                    i += 1;
                    let (name, next) = read_name(b, i, b".[")?;
                    if name.is_empty() {
                        return Err(format!("empty key in JSON path '{text}'"));
                    }
                    if name == "*" {
                        return Err("wildcards are not supported".into());
                    }
                    steps.push(JsonStep::Key(name));
                    i = next;
                }
                b'[' => {
                    let close = b[i..]
                        .iter()
                        .position(|&c| c == b']')
                        .map(|p| p + i)
                        .ok_or_else(|| format!("unterminated '[' in JSON path '{text}'"))?;
                    let inner = &text[i + 1..close];
                    if let Some(q) = inner.strip_prefix('\'').or_else(|| inner.strip_prefix('"')) {
                        let q = q.strip_suffix(['\'', '"']).ok_or("unterminated quoted name")?;
                        steps.push(JsonStep::Key(q.to_owned()));
                    } else if inner == "*" {
                        return Err("wildcards are not supported".into());
                    } else {
                        let n: usize = inner
                            .parse()
                            .map_err(|_| format!("'[{inner}]' is not an array index"))?;
                        steps.push(JsonStep::Index(n));
                    }
                    i = close + 1;
                }
                other => return Err(format!("unexpected '{}' in JSON path '{text}'", other as char)),
            }
        }
        Ok(JsonPath { steps })
    }

    /// Follows the path in `root`.
    pub fn select<'v>(&self, root: &'v serde_json::Value) -> Option<&'v serde_json::Value> {
        let mut cur = root;
        for step in &self.steps {
            cur = match (step, cur) {
                (JsonStep::Key(k), serde_json::Value::Object(m)) => m.get(k)?,
                (JsonStep::Index(i), serde_json::Value::Array(a)) => a.get(*i)?,
                _ => return None,
            };
        }
        Some(cur)
    }
}

/// Reads a dotted name up to a stop byte, honouring `\` escapes.
fn read_name(b: &[u8], mut i: usize, stops: &[u8]) -> Result<(String, usize), String> {
    let mut name = Vec::new();
    while i < b.len() && !stops.contains(&b[i]) {
        if b[i] == b'\\' && i + 1 < b.len() {
            name.push(b[i + 1]);
            i += 2;
        } else {
            name.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(name)
        .map(|n| (n, i))
        .map_err(|_| "JSON path name is not UTF-8".to_string())
}

pub(super) fn prep_json_query(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let path = arg_literal(args, 0).ok_or("expects a JSON path")?;
    let int = match args.get(1) {
        None => false,
        Some(Arg::Str(t)) if t == "str" => false,
        Some(Arg::Str(t)) if t == "int" => true,
        Some(_) => return Err("output type must be 'str' or 'int'".into()),
    };
    Ok(Data::Json { path: JsonPath::parse(&path)?, int })
}

pub(super) fn prep_jwt_query(args: &[Arg], env: &PrepEnv) -> Result<Data, String> {
    if args.is_empty() { Ok(Data::None) } else { prep_json_query(args, env) }
}

/// Renders a selected JSON value for the converter's output type.
fn json_value_out(v: &serde_json::Value, int: bool) -> Option<Vec<u8>> {
    use serde_json::Value;
    match v {
        Value::Null => None,
        Value::String(s) => {
            if int {
                // Strict: the whole string must be an integer.
                s.trim().parse::<i64>().ok().map(|i| i.to_string().into_bytes())
            } else {
                Some(s.clone().into_bytes())
            }
        }
        Value::Bool(b) => Some(if *b { b"1".to_vec() } else { b"0".to_vec() }),
        Value::Number(n) => {
            if int {
                n.as_i64().map(|i| i.to_string().into_bytes())
            } else {
                Some(n.to_string().into_bytes())
            }
        }
        Value::Array(_) | Value::Object(_) => {
            if int {
                None
            } else {
                Some(v.to_string().into_bytes())
            }
        }
    }
}

/// The most bytes of a document that `json_query` reads. The tree that a parser builds takes
/// several times the bytes of the text, so a larger body is not read at all. Nesting is limited by
/// the parser itself.
const MAX_DOC: usize = 1 << 20;

/// Parses a document, if it is within [`MAX_DOC`].
fn parse_doc(bytes: &[u8]) -> Option<serde_json::Value> {
    if bytes.len() > MAX_DOC {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

pub(super) fn c_json_query<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Json { path, int } = &p.data else { return None };
    let doc = parse_doc(&bytes_of(s)?)?;
    let v = path.select(&doc)?;
    let out = json_value_out(v, *int)?;
    if *int {
        let n: i64 = std::str::from_utf8(&out).ok()?.parse().ok()?;
        int_out(n)
    } else {
        str_out(out)
    }
}

/// The decoded first (header) or second (payload) segment of a compact JWT.
fn jwt_segment(token: &[u8], index: usize) -> Option<Vec<u8>> {
    let seg = token.split(|&c| c == b'.').nth(index)?;
    // Cap before allocating the decoded buffer so an oversized segment cannot blow up memory.
    if seg.len() > MAX_DOC / 3 * 4 + 4 || seg.contains(&b'=') {
        return None;
    }
    super::jwt::canonical(seg)
}

fn jwt_query<'s>(s: Sample<'s>, p: &Prepared, index: usize) -> Option<Sample<'s>> {
    let token = bytes_of(s)?;
    let part = jwt_segment(&token, index)?;
    match &p.data {
        Data::None => str_out(part),
        Data::Json { path, int } => {
            let doc = parse_doc(&part)?;
            let v = path.select(&doc)?;
            let out = json_value_out(v, *int)?;
            if *int {
                let n: i64 = std::str::from_utf8(&out).ok()?.parse().ok()?;
                int_out(n)
            } else {
                str_out(out)
            }
        }
        _ => None,
    }
}

pub(super) fn c_jwt_header_query<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    jwt_query(s, p, 0)
}

pub(super) fn c_jwt_payload_query<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    jwt_query(s, p, 1)
}
