//! Byte and text encodings: URL, hex, base2, base64, be2dec and friends, query parameters.

use std::borrow::Cow;
use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

use super::{Data, PrepEnv, Prepared, Scratch, bytes_of, int_operand, int_out, literal_arg, str_out};

use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

pub(super) fn c_url_enc<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let mut out = Vec::with_capacity(b.len());
    for &c in b.iter() {
        if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~') {
            out.push(c);
        } else {
            out.extend_from_slice(format!("%{c:02X}").as_bytes());
        }
    }
    str_out(out)
}

pub(super) fn prep_url_dec(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    match args.first() {
        None => Ok(Data::Flag(false)),
        Some(Arg::Int(v)) => Ok(Data::Flag(*v != 0)),
        Some(_) => Err("in_form must be a literal integer".into()),
    }
}

pub(super) fn c_url_dec<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Flag(in_form) = p.data else { return None };
    let b = bytes_of(s)?;
    let mut out = Vec::with_capacity(b.len());
    let mut after_question = false;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match c {
            b'%' if i + 2 < b.len() => match (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push(h * 16 + l);
                    i += 3;
                    continue;
                }
                _ => out.push(c),
            },
            b'?' => {
                after_question = true;
                out.push(c);
            }
            b'+' if in_form || after_question => out.push(b' '),
            _ => out.push(c),
        }
        i += 1;
    }
    str_out(out)
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Binary converters.
// ---------------------------------------------------------------------------------------------

fn c_bytes<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let offset = int_operand(p, 0, c)?;
    let len = i64::try_from(b.len()).ok()?;
    if offset < 0 || offset >= len {
        return Some(Sample::Bin(Cow::Owned(Vec::new())));
    }
    let length = match p.args.get(1) {
        None => len - offset,
        Some(_) => int_operand(p, 1, c)?,
    };
    if length < 0 {
        return Some(Sample::Bin(Cow::Owned(Vec::new())));
    }
    let start = usize::try_from(offset).ok()?;
    let end = usize::try_from(offset.saturating_add(length).min(len)).ok()?;
    Some(Sample::Bin(match b {
        Cow::Borrowed(x) => Cow::Borrowed(&x[start..end]),
        Cow::Owned(v) => Cow::Owned(v[start..end].to_vec()),
    }))
}

pub(super) fn c_bytes_entry<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    c_bytes(s, p, c)
}

/// The text of one group of big- or little-endian bytes, with `sep` between groups.
fn chunked_numbers(bytes: &[u8], sep: &str, chunk: usize, truncate: bool, big: bool) -> Option<String> {
    if chunk == 0 || chunk > 8 {
        return None;
    }
    let mut out = String::new();
    let full = bytes.len() / chunk * chunk;
    let body = if truncate { &bytes[..full] } else { bytes };
    for (i, group) in body.chunks(chunk).enumerate() {
        if truncate && group.len() < chunk {
            break;
        }
        if i > 0 {
            out.push_str(sep);
        }
        let mut v: u64 = 0;
        if big {
            for &b in group {
                v = (v << 8) | u64::from(b);
            }
        } else {
            for &b in group.iter().rev() {
                v = (v << 8) | u64::from(b);
            }
        }
        write!(out, "{v}").ok()?;
    }
    Some(out)
}

/// Two capital digits, as HAProxy writes them: rules compare the text with fingerprints that were
/// copied from its logs.
fn push_hex(out: &mut String, byte: u8) {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    out.push(char::from(DIGITS[usize::from(byte >> 4)]));
    out.push(char::from(DIGITS[usize::from(byte & 15)]));
}

fn chunked_hex(bytes: &[u8], sep: &str, chunk: usize, truncate: bool) -> Option<String> {
    if chunk == 0 {
        return None;
    }
    let mut out = String::new();
    let full = bytes.len() / chunk * chunk;
    let body = if truncate { &bytes[..full] } else { bytes };
    for (i, group) in body.chunks(chunk).enumerate() {
        if truncate && group.len() < chunk {
            break;
        }
        if i > 0 {
            out.push_str(sep);
        }
        for &b in group {
            push_hex(&mut out, b);
        }
    }
    Some(out)
}

pub(super) fn c_be2dec<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    be_le_dec(s, p, c, true)
}

pub(super) fn c_le2dec<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    be_le_dec(s, p, c, false)
}

fn be_le_dec<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, big: bool) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let sep = literal_arg(p, 0)?;
    let chunk = usize::try_from(int_operand(p, 1, c)?).ok()?;
    let truncate = match p.args.get(2) {
        Some(_) => int_operand(p, 2, c)? != 0,
        None => false,
    };
    str_out(chunked_numbers(&b, &sep, chunk, truncate, big)?.into_bytes())
}

pub(super) fn c_be2hex<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let (sep, chunk, truncate) = match p.args.len() {
        0 => (String::new(), usize::MAX, false),
        _ => {
            let sep = literal_arg(p, 0)?;
            let chunk = match p.args.get(1) {
                Some(_) => usize::try_from(int_operand(p, 1, c)?).ok()?,
                None => usize::MAX,
            };
            let truncate = match p.args.get(2) {
                Some(_) => int_operand(p, 2, c)? != 0,
                None => false,
            };
            (sep, chunk, truncate)
        }
    };
    // Without a separator the chunks are only seen when the last one is to be cut off.
    let chunk = if sep.is_empty() && !truncate { usize::MAX } else { chunk };
    str_out(chunked_hex(&b, &sep, chunk, truncate)?.into_bytes())
}

pub(super) fn c_be_sort<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let size = usize::try_from(int_operand(p, 0, c)?).ok()?;
    if !matches!(size, 1 | 2 | 4 | 8) || b.len() % size != 0 {
        return None;
    }
    let mut groups: Vec<&[u8]> = b.chunks(size).collect();
    groups.sort_unstable();
    Some(Sample::Bin(Cow::Owned(groups.concat())))
}

pub(super) fn c_base2<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let mut out = String::with_capacity(b.len() * 8);
    for &byte in b.iter() {
        for bit in (0..8).rev() {
            out.push(if byte >> bit & 1 == 1 { '1' } else { '0' });
        }
    }
    str_out(out.into_bytes())
}

pub(super) fn c_hex<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let mut out = String::with_capacity(b.len() * 2);
    for &byte in b.iter() {
        push_hex(&mut out, byte);
    }
    str_out(out.into_bytes())
}

pub(super) fn c_hex2i<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    if b.is_empty() {
        return None;
    }
    let mut v: i64 = 0;
    for &c in b.iter() {
        v = v.checked_mul(16)?.checked_add(i64::from(hex_val(c)?))?;
    }
    int_out(v)
}

pub(super) fn c_base64<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    str_out(STANDARD.encode(bytes_of(s)?).into_bytes())
}

/// Standard base64 decoding as `base64dec` in src/base64.c does it, which differs from RFC 4648
/// decoders in a few ways: the input length must be a multiple of 4 (empty is fine), padding
/// may occur in several quanta, and the unused bits of the last character are ignored.
pub(super) fn b64_std_decode(input: &[u8]) -> Option<Vec<u8>> {
    if input.is_empty() {
        return Some(Vec::new());
    }
    if !input.len().is_multiple_of(4) {
        return None;
    }
    // The value of a character, with 64 for '=' (B64PADV).
    fn value(c: u8) -> Option<u8> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => 64,
            _ => return None,
        })
    }
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let mut t = [0u8; 4];
    let (mut i, mut pad) = (0usize, 0usize);
    for &c in input {
        let b = value(c)?;
        // Padding is continuous and sits at the end of a quantum, never at its first two places.
        if if b == 64 { i < 2 } else { pad > 0 } {
            return None;
        }
        if b == 64 {
            pad += 1;
        }
        t[i] = b;
        i += 1;
        if i == 4 {
            let quad = [
                (t[0] << 2).wrapping_add(t[1] >> 4),
                (t[1] << 4).wrapping_add(t[2] >> 2),
                (t[2] << 6).wrapping_add(t[3]),
            ];
            out.extend_from_slice(&quad[..3 - pad]);
            i = 0;
            pad = 0;
        }
    }
    Some(out)
}

/// base64url decoding as `base64urldec` in src/base64.c does it: unpadded input is accepted (a
/// length of 1 mod 4 is not), and '=' is not padding but decodes as 63, the value of '_'.
pub(super) fn b64_url_decode(input: &[u8]) -> Option<Vec<u8>> {
    let pad = match input.len() % 4 {
        0 => 0,
        2 => 2,
        3 => 1,
        _ => return None,
    };
    fn value(c: u8) -> Option<u8> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' | b'=' => 63,
            _ => return None,
        })
    }
    let mut vals = input.iter().map(|&c| value(c)).collect::<Option<Vec<u8>>>()?;
    // The implied padding: values that read as 64 and drop out of the output.
    vals.extend(std::iter::repeat_n(64u8, pad));
    let mut out = Vec::with_capacity(vals.len() / 4 * 3);
    for q in vals.as_chunks::<4>().0 {
        out.push((q[0] << 2).wrapping_add(q[1] >> 4));
        out.push((q[1] << 4).wrapping_add(q[2] >> 2));
        out.push((q[2] << 6).wrapping_add(q[3]));
    }
    out.truncate(out.len() - pad);
    Some(out)
}

pub(super) fn c_b64dec<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let v = b64_std_decode(&bytes_of(s)?)?;
    Some(Sample::Bin(Cow::Owned(v)))
}

/// base64url without padding, as RFC 7515 writes the segments of a token.
pub(super) fn b64_url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// base64url without padding (`a2base64url` in src/base64.c writes no '=').
pub(super) fn c_ub64enc<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    str_out(URL_SAFE_NO_PAD.encode(bytes_of(s)?).into_bytes())
}

pub(super) fn c_ub64dec<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let v = b64_url_decode(&bytes_of(s)?)?;
    Some(Sample::Bin(Cow::Owned(v)))
}

// ---------------------------------------------------------------------------------------------
// Query strings and parameters.
// ---------------------------------------------------------------------------------------------

pub(super) fn prep_param(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let delim = match args.get(1) {
        None => b'&',
        Some(Arg::Int(v)) => u8::try_from(*v).map_err(|_| "delimiter out of range")?,
        Some(Arg::Str(s)) => {
            if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                if hex.len() != 2 {
                    return Err("hex delimiter must be 0xHH".into());
                }
                u8::from_str_radix(hex, 16).map_err(|_| "hex delimiter must be 0xHH")?
            } else if s.len() == 1 {
                s.as_bytes()[0]
            } else {
                return Err(format!("delimiter '{s}' must be one character or 0xHH"));
            }
        }
        Some(Arg::Net(..)) => return Err("delimiter must be a string".into()),
    };
    Ok(Data::Byte(delim))
}

pub(super) fn c_param<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Byte(delim) = p.data else { return None };
    let text = bytes_of(s)?;
    let name = literal_arg(p, 0)?;
    for seg in text.split(|&c| c == delim) {
        let (key, value) = match seg.iter().position(|&c| c == b'=') {
            Some(i) => (&seg[..i], &seg[i + 1..]),
            None => (seg, &seg[seg.len()..]),
        };
        if key == name.as_bytes() {
            return str_out(value.to_vec());
        }
    }
    None
}
