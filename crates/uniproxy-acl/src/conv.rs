//! Converters (configuration.txt 7.3.1).
//!
//! A converter is a [`ConvDef`] in [`TABLE`]. Configuration is checked once by [`prepare`],
//! which validates the arguments against the converter's signature and runs its `prep` hook
//! (regex compilation, map loading, JSON path parsing, ...). The result is a [`Prepared`] that
//! [`ConvFn`] receives on every evaluation.
//!
//! Argument signature letters (`ConvDef::sig`, one per argument position):
//! - `i`: an integer, or a variable name (`txn.x`) read at evaluation time.
//! - `v`: a variable name only.
//! - `s`: a literal string (an integer literal is accepted and taken as its decimal text).
//! - `S`: a variable name when the text has the form of one, otherwise a literal string.
//!
//! Converters that build a new string allocate it. Pure integer converters do not.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Local, NaiveDate, TimeZone, Utc};
use chrono::format::{Item, StrftimeItems};
use regex::bytes::Regex;
use ring::{digest, hmac};

use crate::cast::cast;
use crate::ctx::Ctx;
use crate::fetch::ArgSpec;
use crate::pattern::{IpPat, Trie, find_delimited};
use crate::sample::{Arg, Kind, Sample};

mod crypto;
mod fix;
mod net;
mod proto;

/// Reusable buffer for converters that build bytes. Currently unused by the built-in
/// converters, which return owned buffers; kept so the evaluation signature is stable.
#[derive(Debug, Default)]
pub struct Scratch {
    pub buf: Vec<u8>,
}

/// Configuration-time state of one converter invocation.
#[derive(Debug, Clone)]
pub struct Prepared {
    pub args: Vec<Arg>,
    pub data: Data,
    /// The output type, which can depend on arguments (`json_query(...,int)`).
    pub out: Kind,
}

/// What a converter keeps from configuration time.
#[derive(Debug, Clone)]
pub enum Data {
    None,
    Flag(bool),
    Byte(u8),
    /// Set of bytes, for `ltrim` and `rtrim`.
    Set(Box<[bool; 256]>),
    Subst { re: Regex, repl: String, global: bool },
    Map { table: Arc<MapTable>, out: MapOut },
    Json { path: JsonPath, int: bool },
    Digest(&'static digest::Algorithm),
    Hmac { alg: &'static hmac::Algorithm, key: Option<Arc<[u8]>> },
    Languages(Vec<Vec<u8>>),
    IpMask { v4: Option<u32>, v6: Option<u128> },
    /// `tr`: a 256-entry table (output byte per input byte, or keep flag with `delete`).
    Table { delete: bool, table: Box<[u8; 256]> },
    /// `has_ctl`: the mask of control characters to look for (bit `c` for 0x00-0x1F, bit 32 for DEL).
    Mask(u64),
    /// `aes_gcm_dec`: the AEAD parameters, see [`crypto`].
    Aead(Box<crypto::AeadSpec>),
    /// `protobuf` and `ungrpc`: the field path and type, see [`proto`].
    Proto(Box<proto::ProtoSpec>),
    /// `jwt_verify_secret`: the algorithm and the secret, see [`crypto`].
    Jwt(Box<crypto::JwtSpec>),
}

/// Where the configuration-time environment comes from: the directory that relative file names
/// (`map(...)`) are resolved against.
#[derive(Debug, Clone, Copy, Default)]
pub struct PrepEnv<'a> {
    pub base_dir: Option<&'a Path>,
}

pub type PrepFn = fn(&[Arg], &PrepEnv) -> Result<Data, String>;

/// Evaluation: takes the input sample, the prepared state, the context (for variables) and the
/// scratch buffer, and returns the output sample (or `None` for a missing value).
pub type ConvFn = for<'s> fn(Sample<'s>, &Prepared, &dyn Ctx, &mut Scratch) -> Option<Sample<'s>>;

pub struct ConvDef {
    pub name: &'static str,
    pub args: ArgSpec,
    pub sig: &'static str,
    pub input: &'static [Kind],
    pub out: Kind,
    pub prep: Option<PrepFn>,
    pub f: ConvFn,
}

/// Finds a converter by its exact name (`map_str_int`, `lower`, ...).
pub fn lookup(name: &str) -> Option<&'static ConvDef> {
    TABLE
        .iter()
        .chain(MAP_TABLE.iter())
        .find(|d| d.name == name)
}

/// Checks the argument count and types of `def` and runs its preparation.
pub fn prepare(def: &'static ConvDef, args: &[Arg], env: &PrepEnv) -> Result<Prepared, String> {
    match def.args {
        ArgSpec::None if !args.is_empty() => {
            return Err(format!("converter '{}' takes no arguments", def.name));
        }
        ArgSpec::Some { min, max } if args.len() < usize::from(min) || args.len() > usize::from(max) => {
            return Err(format!(
                "converter '{}' expects {} argument(s), got {}",
                def.name,
                arity_text(min, max),
                args.len()
            ));
        }
        _ => {}
    }
    let sig = def.sig.as_bytes();
    for (i, a) in args.iter().enumerate() {
        let letter = sig.get(i).copied().unwrap_or(b'S');
        match (letter, a) {
            (b'i', Arg::Int(_)) | (b'S', _) | (b's', Arg::Str(_)) | (b's', Arg::Int(_)) => {}
            (b's', Arg::Net(..)) => return Err(format!("'{}' argument {} is not a string", def.name, i + 1)),
            (b'i', Arg::Str(s)) if is_var_name(s) => {}
            // An empty variable argument is allowed (`add_item(",",,"(x)")`): nothing is added.
            (b'v', Arg::Str(s)) if s.is_empty() || is_var_name(s) => {}
            (b'i', _) => {
                return Err(format!(
                    "'{}' argument {} must be an integer or a variable name",
                    def.name,
                    i + 1
                ));
            }
            (b'v', _) => {
                return Err(format!("'{}' argument {} must be a variable name (scope.name)", def.name, i + 1));
            }
            _ => {}
        }
    }
    let data = if def.name.starts_with("map") {
        prep_map_named(def.name, args, env).map_err(|e| format!("converter '{}': {e}", def.name))?
    } else {
        match def.prep {
            Some(p) => p(args, env).map_err(|e| format!("converter '{}': {e}", def.name))?,
            None => Data::None,
        }
    };
    let out = match &data {
        Data::Json { int: true, .. } => Kind::Int,
        Data::Proto(spec) => proto::output_kind(spec),
        _ => def.out,
    };
    Ok(Prepared { args: args.to_vec(), data, out })
}

fn arity_text(min: u8, max: u8) -> String {
    if min == max {
        min.to_string()
    } else {
        format!("{min} to {max}")
    }
}

/// Whether `s` names a variable: a known scope, a dot, then an identifier (2.8).
pub fn is_var_name(s: &str) -> bool {
    let Some((scope, name)) = s.split_once('.') else {
        return false;
    };
    matches!(scope, "proc" | "sess" | "txn" | "req" | "res")
        && !name.is_empty()
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}

// ---------------------------------------------------------------------------------------------
// Helpers shared by converter bodies.
// ---------------------------------------------------------------------------------------------

/// The literal argument at `idx` as a string (an integer literal in decimal).
fn arg_literal(args: &[Arg], idx: usize) -> Option<String> {
    match args.get(idx)? {
        Arg::Int(v) => Some(v.to_string()),
        Arg::Str(s) => Some(s.clone()),
        Arg::Net(..) => None,
    }
}

/// The bytes of a sample, casting to string when needed (binary casts truncate at NUL).
fn bytes_of(s: Sample<'_>) -> Option<Cow<'_, [u8]>> {
    match s {
        Sample::Str(c) | Sample::Bin(c) => Some(c),
        other => match cast(other, Kind::Str) {
            Some(Sample::Str(c)) => Some(c),
            _ => None,
        },
    }
}

fn int_of(s: Sample<'_>) -> Option<i64> {
    match cast(s, Kind::Int) {
        Some(Sample::Int(v)) => Some(v),
        _ => None,
    }
}

/// An integer operand: a literal, or the value of a variable in the context.
fn int_operand(p: &Prepared, idx: usize, ctx: &dyn Ctx) -> Option<i64> {
    match p.args.get(idx)? {
        Arg::Int(v) => Some(*v),
        Arg::Str(name) => int_of(ctx.var(name)?),
        Arg::Net(..) => None,
    }
}

/// A string operand: a literal (decimal for an integer literal) or a variable's bytes.
fn bytes_operand<'c>(p: &Prepared, idx: usize, ctx: &'c dyn Ctx) -> Option<Cow<'c, [u8]>> {
    match p.args.get(idx)? {
        Arg::Int(v) => Some(Cow::Owned(v.to_string().into_bytes())),
        Arg::Str(name) if is_var_name(name) => bytes_of(ctx.var(name)?),
        Arg::Str(name) => Some(Cow::Owned(name.as_bytes().to_vec())),
        Arg::Net(..) => None,
    }
}

/// The literal string argument at `idx` (configuration-time only).
fn literal_arg(p: &Prepared, idx: usize) -> Option<String> {
    match p.args.get(idx)? {
        Arg::Int(v) => Some(v.to_string()),
        Arg::Str(s) => Some(s.clone()),
        Arg::Net(..) => None,
    }
}

fn str_out(v: Vec<u8>) -> Option<Sample<'static>> {
    Some(Sample::Str(Cow::Owned(v)))
}

fn int_out(v: i64) -> Option<Sample<'static>> {
    Some(Sample::Int(v))
}

// ---------------------------------------------------------------------------------------------
// Integer converters.
// ---------------------------------------------------------------------------------------------

fn c_add<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(int_of(s)?.wrapping_add(int_operand(p, 0, c)?))
}

fn c_sub<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(int_of(s)?.wrapping_sub(int_operand(p, 0, c)?))
}

fn c_mul<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(int_of(s)?.wrapping_mul(int_operand(p, 0, c)?))
}

fn c_div<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let v = int_of(s)?;
    let d = int_operand(p, 0, c)?;
    // Division by zero yields the largest value, as documented.
    int_out(if d == 0 { i64::MAX } else { v.wrapping_div(d) })
}

fn c_mod<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let v = int_of(s)?;
    let d = int_operand(p, 0, c)?;
    int_out(if d == 0 { 0 } else { v.wrapping_rem(d) })
}

fn c_and<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(int_of(s)? & int_operand(p, 0, c)?)
}

fn c_or<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(int_of(s)? | int_operand(p, 0, c)?)
}

fn c_xor<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(int_of(s)? ^ int_operand(p, 0, c)?)
}

fn c_neg<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(int_of(s)?.wrapping_neg())
}

fn c_cpl<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(!int_of(s)?)
}

fn c_htonl<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let v = int_of(s)?;
    int_out(i64::from((v as u32).swap_bytes()))
}

fn bool_out(b: bool) -> Option<Sample<'static>> {
    Some(Sample::Bool(b))
}

fn c_bool<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    bool_out(int_of(s)? != 0)
}

fn c_odd<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    bool_out(int_of(s)? & 1 == 1)
}

fn c_even<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    bool_out(int_of(s)? & 1 == 0)
}

fn c_not<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    bool_out(int_of(s)? == 0)
}

// ---------------------------------------------------------------------------------------------
// String converters.
// ---------------------------------------------------------------------------------------------

fn c_lower<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    str_out(bytes_of(s)?.to_ascii_lowercase())
}

fn c_upper<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    str_out(bytes_of(s)?.to_ascii_uppercase())
}

fn c_length<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(i64::try_from(bytes_of(s)?.len()).ok()?)
}

fn c_reverse<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let mut v = bytes_of(s)?.into_owned();
    v.reverse();
    str_out(v)
}

fn c_reverse_dom<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let text = b.strip_suffix(b".").unwrap_or(&b);
    if text.is_empty() {
        return None;
    }
    let labels: Vec<&[u8]> = text.split(|&c| c == b'.').collect();
    if labels.iter().any(|l| l.is_empty()) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len());
    for (i, label) in labels.iter().rev().enumerate() {
        if i > 0 {
            out.push(b'.');
        }
        out.extend_from_slice(label);
    }
    str_out(out)
}

fn c_cut_crlf<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let cut = b.iter().position(|&c| c == b'\r' || c == b'\n').unwrap_or(b.len());
    Some(Sample::Str(match b {
        Cow::Borrowed(x) => Cow::Borrowed(&x[..cut]),
        Cow::Owned(mut v) => {
            v.truncate(cut);
            Cow::Owned(v)
        }
    }))
}

fn prep_char_set(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let chars = arg_literal(args, 0).ok_or("expects a string of characters")?;
    let mut set = Box::new([false; 256]);
    for &b in chars.as_bytes() {
        set[usize::from(b)] = true;
    }
    Ok(Data::Set(set))
}

fn c_ltrim<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Set(set) = &p.data else { return None };
    let b = bytes_of(s)?;
    let start = b.iter().position(|&c| !set[usize::from(c)]).unwrap_or(b.len());
    Some(Sample::Str(match b {
        Cow::Borrowed(x) => Cow::Borrowed(&x[start..]),
        Cow::Owned(v) => Cow::Owned(v[start..].to_vec()),
    }))
}

fn c_rtrim<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Set(set) = &p.data else { return None };
    let b = bytes_of(s)?;
    let end = b.iter().rposition(|&c| !set[usize::from(c)]).map_or(0, |i| i + 1);
    Some(Sample::Str(match b {
        Cow::Borrowed(x) => Cow::Borrowed(&x[..end]),
        Cow::Owned(mut v) => {
            v.truncate(end);
            Cow::Owned(v)
        }
    }))
}

/// `concat([start[,var[,end]]])`: `start` and `end` are literals, `var` is read from the
/// context and skipped when unset.
fn c_concat<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let mut out = bytes_of(s)?.into_owned();
    if let Some(start) = literal_arg(p, 0) {
        out.extend_from_slice(start.as_bytes());
    }
    if let Some(v) = var_bytes(p, 1, c) {
        out.extend_from_slice(&v);
    }
    if let Some(end) = literal_arg(p, 2) {
        out.extend_from_slice(end.as_bytes());
    }
    str_out(out)
}

/// The bytes of the variable named by argument `idx`, or `None` when it is not set.
fn var_bytes<'c>(p: &Prepared, idx: usize, c: &'c dyn Ctx) -> Option<Cow<'c, [u8]>> {
    match p.args.get(idx)? {
        Arg::Str(name) => bytes_of(c.var(name)?),
        _ => None,
    }
}

fn c_add_item<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let input = bytes_of(s)?;
    let delim = literal_arg(p, 0)?;
    let var = if p.args.len() >= 2 { var_bytes(p, 1, c) } else { None };
    let suff = if p.args.len() >= 3 { literal_arg(p, 2)?.into_bytes() } else { Vec::new() };
    let var = var.unwrap_or(Cow::Borrowed(&[]));
    let mut out = input.to_vec();
    // The delimiter goes between the existing sample and the new fields only when both sides
    // have something to add (7.3.1, add_item).
    if !input.is_empty() && (!var.is_empty() || !suff.is_empty()) {
        out.extend_from_slice(delim.as_bytes());
    }
    out.extend_from_slice(&var);
    out.extend_from_slice(&suff);
    str_out(out)
}

fn prep_add_item(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    if args.len() == 1 {
        return Err("needs a variable or a suffix after the delimiter".into());
    }
    Ok(Data::None)
}

fn c_strcmp<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let left = bytes_of(s)?;
    let right = var_bytes(p, 0, c)?;
    // C-string semantics: both sides end at their first NUL.
    let cut = |b: &[u8]| b.iter().position(|&x| x == 0).unwrap_or(b.len());
    let ord = left[..cut(&left)].cmp(&right[..cut(&right)]);
    int_out(match ord {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    })
}

fn c_secure_memcmp<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let left = bytes_of(s)?;
    let right = var_bytes(p, 0, c)?;
    if left.len() != right.len() {
        return bool_out(false);
    }
    // No early exit: the time depends on the length only.
    let diff = left.iter().zip(right.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b));
    bool_out(diff == 0)
}

fn c_url_enc<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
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

fn prep_url_dec(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    match args.first() {
        None => Ok(Data::Flag(false)),
        Some(Arg::Int(v)) => Ok(Data::Flag(*v != 0)),
        Some(_) => Err("in_form must be a literal integer".into()),
    }
}

fn c_url_dec<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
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

fn c_bytes_entry<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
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
        for b in group {
            write!(out, "{b:02x}").ok()?;
        }
    }
    Some(out)
}

fn c_be2dec<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    be_le_dec(s, p, c, true)
}

fn c_le2dec<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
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

fn c_be2hex<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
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
    let chunk = chunk.min(b.len().max(1));
    str_out(chunked_hex(&b, &sep, chunk, truncate)?.into_bytes())
}

fn c_be_sort<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let size = usize::try_from(int_operand(p, 0, c)?).ok()?;
    if !matches!(size, 1 | 2 | 4 | 8) || b.len() % size != 0 {
        return None;
    }
    let mut groups: Vec<&[u8]> = b.chunks(size).collect();
    groups.sort_unstable();
    Some(Sample::Bin(Cow::Owned(groups.concat())))
}

fn c_base2<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let mut out = String::with_capacity(b.len() * 8);
    for &byte in b.iter() {
        for bit in (0..8).rev() {
            out.push(if byte >> bit & 1 == 1 { '1' } else { '0' });
        }
    }
    str_out(out.into_bytes())
}

fn c_hex<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let mut out = String::with_capacity(b.len() * 2);
    for byte in b.iter() {
        let _ = write!(out, "{byte:02x}");
    }
    str_out(out.into_bytes())
}

fn c_hex2i<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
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

fn c_base64<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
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
        if pad > 0 && (b != 64 || i < 2) {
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

fn c_b64dec<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let v = b64_std_decode(&bytes_of(s)?)?;
    Some(Sample::Bin(Cow::Owned(v)))
}

/// base64url without padding (`a2base64url` in src/base64.c writes no '=').
fn c_ub64enc<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    str_out(URL_SAFE_NO_PAD.encode(bytes_of(s)?).into_bytes())
}

/// The reject rules of the HTTP hardening keywords (src/http.c, http_hardening_kws), with their
/// flag bits (include/haproxy/http-t.h). `HTTP_HRD_ALL_REJECT` is the union of these bits.
const HDNG_REJECT: [(u32, &str); 11] = [
    (0x0001, "reject-duplicate-host-header"),
    (0x0002, "reject-lowercase-method"),
    (0x0004, "reject-underscore-in-header-name"),
    (0x0008, "reject-underscore-in-trailer-name"),
    (0x0200, "reject-header-trailer-folding"),
    (0x0400, "reject-ctl-in-header-trailer"),
    (0x0800, "reject-content-length-with-te"),
    (0x1000, "reject-content-length-leading-zero"),
    (0x2000, "reject-duplicate-content-length"),
    (0x4000, "reject-forbidden-payload"),
    (0x8000, "reject-out-of-range-status"),
];

/// `hdng_rej_name`: the name of the lowest reject rule in the hardening flags given as an integer
/// (sample.c's `sample_conv_hdng_rej_name`). No reject rule, no value.
fn c_hdng_rej_name<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    // The flags are a 32-bit mask of the integer.
    let mask = (int_of(s)? as u32) & HDNG_REJECT.iter().fold(0, |m, (bit, _)| m | bit);
    let lowest = mask.isolate_lowest_one();
    let (_, name) = HDNG_REJECT.iter().find(|(bit, _)| *bit == lowest)?;
    Some(Sample::Str(Cow::Borrowed(name.as_bytes())))
}

/// `nbsrv`: the usable servers of the backend named by the input. The count comes from the
/// context's `nbsrv(<backend>)` counter, which is absent when there is no such backend.
fn c_nbsrv<'s>(s: Sample<'s>, _: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let name = bytes_of(s)?;
    let name = std::str::from_utf8(&name).ok()?;
    int_out(c.counter("nbsrv", Some(name))?)
}

fn c_ub64dec<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let v = b64_url_decode(&bytes_of(s)?)?;
    Some(Sample::Bin(Cow::Owned(v)))
}

// ---------------------------------------------------------------------------------------------
// Field extraction.
// ---------------------------------------------------------------------------------------------

/// Byte ranges of the fields of `text` split on any of `delims`. With `skip_empty`, empty
/// fields are dropped (word); otherwise they are kept (field).
fn fields(text: &[u8], delims: &[u8], skip_empty: bool) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut start = 0;
    for (i, c) in text.iter().enumerate() {
        if delims.contains(c) {
            if !skip_empty || i > start {
                out.push((start, i));
            }
            start = i + 1;
        }
    }
    if !skip_empty || text.len() > start {
        out.push((start, text.len()));
    }
    out
}

/// Selects `count` fields starting at 1-based `index` (positive) or counting back from the last
/// field (negative: `-1` is the last), returning the byte span from the first to the last
/// selected field, delimiters included. `count` 0 means "all remaining".
fn select_fields(text: &[u8], index: i64, delims: &[u8], count: i64, skip_empty: bool) -> Option<Vec<u8>> {
    let toks = fields(text, delims, skip_empty);
    let n = i64::try_from(toks.len()).ok()?;
    if index == 0 || n == 0 {
        return None;
    }
    let (first, last) = if index > 0 {
        if index > n {
            return None;
        }
        let first = index - 1;
        let last = if count == 0 { n - 1 } else { (first + count - 1).min(n - 1) };
        (first, last)
    } else {
        // Negative indexes count back from the end; the range runs back towards the start.
        let pos = n + index;
        if pos < 0 {
            return None;
        }
        let first = if count == 0 { 0 } else { (pos - count + 1).max(0) };
        (first, pos)
    };
    let (start, _) = toks[usize::try_from(first).ok()?];
    let (_, end) = toks[usize::try_from(last).ok()?];
    Some(text[start..end].to_vec())
}

fn prep_field(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    match args.first() {
        Some(Arg::Int(0)) => Err("index must not be zero".into()),
        _ => Ok(Data::None),
    }
}

fn field_args(p: &Prepared, c: &dyn Ctx) -> Option<(i64, Vec<u8>, i64)> {
    let index = int_operand(p, 0, c)?;
    let delims = literal_arg(p, 1)?.into_bytes();
    let count = if p.args.len() >= 3 { int_operand(p, 2, c)? } else { 1 };
    Some((index, delims, count))
}

fn c_field<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let text = bytes_of(s)?;
    let (index, delims, count) = field_args(p, c)?;
    str_out(select_fields(&text, index, &delims, count, false)?)
}

fn c_word<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let text = bytes_of(s)?;
    let (index, delims, count) = field_args(p, c)?;
    str_out(select_fields(&text, index, &delims, count, true)?)
}

// ---------------------------------------------------------------------------------------------
// Regex substitution.
// ---------------------------------------------------------------------------------------------

/// Rewrites a sed-like replacement (`\1`, `\0`) into `regex` syntax (`${1}`), escaping `$`.
fn translate_subst(subst: &str) -> String {
    let mut out = String::with_capacity(subst.len() + 4);
    let mut chars = subst.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '$' => out.push_str("$$"),
            '\\' => match chars.peek() {
                Some(d) if d.is_ascii_digit() => {
                    let mut n = String::new();
                    while let Some(d) = chars.peek().copied().filter(|d| d.is_ascii_digit()) {
                        n.push(d);
                        chars.next();
                    }
                    let _ = write!(out, "${{{n}}}");
                }
                Some('\\') => {
                    chars.next();
                    out.push('\\');
                }
                _ => out.push('\\'),
            },
            other => out.push(other),
        }
    }
    out
}

fn prep_regsub(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let pattern = arg_literal(args, 0).ok_or("expects a regex")?;
    let subst = arg_literal(args, 1).ok_or("expects a substitution string")?;
    let flags = arg_literal(args, 2).unwrap_or_default();
    let mut global = false;
    let mut icase = false;
    for f in flags.chars() {
        match f {
            'g' => global = true,
            'i' => icase = true,
            other => return Err(format!("unknown regsub flag '{other}'")),
        }
    }
    let re = regex::bytes::RegexBuilder::new(&pattern)
        .case_insensitive(icase)
        .build()
        .map_err(|e| format!("invalid regex '{pattern}': {e}"))?;
    Ok(Data::Subst { re, repl: translate_subst(&subst), global })
}

fn c_regsub<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Subst { re, repl, global } = &p.data else { return None };
    let text = bytes_of(s)?;
    let out = if *global {
        re.replace_all(&text, repl.as_bytes())
    } else {
        re.replace(&text, repl.as_bytes())
    };
    str_out(out.into_owned())
}

// ---------------------------------------------------------------------------------------------
// Query strings and parameters.
// ---------------------------------------------------------------------------------------------

fn prep_param(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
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

fn c_param<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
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

// ---------------------------------------------------------------------------------------------
// Host headers.
// ---------------------------------------------------------------------------------------------

/// Splits a Host header value into (host, port). Brackets are kept on IPv6 literals.
fn split_host(v: &[u8]) -> (&[u8], Option<&[u8]>) {
    if v.first() == Some(&b'[') {
        if let Some(close) = v.iter().position(|&c| c == b']') {
            let host = &v[..=close];
            return match v.get(close + 1) {
                Some(b':') => (host, Some(&v[close + 2..])),
                _ => (host, None),
            };
        }
        return (v, None);
    }
    let colons = v.iter().filter(|&&c| c == b':').count();
    match colons {
        1 => {
            let i = v.iter().position(|&c| c == b':').unwrap_or(0);
            (&v[..i], Some(&v[i + 1..]))
        }
        _ => (v, None),
    }
}

fn c_host_only<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let (host, _) = split_host(&b);
    str_out(host.to_ascii_lowercase())
}

fn c_port_only<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let (_, port) = split_host(&b);
    match port {
        None => int_out(0),
        Some(p) => {
            let v: u16 = std::str::from_utf8(p).ok()?.parse().ok()?;
            int_out(i64::from(v))
        }
    }
}

// ---------------------------------------------------------------------------------------------
// IP masks.
// ---------------------------------------------------------------------------------------------

/// A mask given in CIDR form (`24`) or as an address (`255.255.255.0`, `ffff:ffff::`).
fn parse_mask_v4(arg: &Arg) -> Option<u32> {
    match arg {
        Arg::Int(p) => {
            let p = u32::try_from(*p).ok().filter(|p| *p <= 32)?;
            Some(u32::MAX.checked_shl(32 - p).unwrap_or(0))
        }
        Arg::Str(s) => s.parse::<std::net::Ipv4Addr>().ok().map(u32::from),
        Arg::Net(..) => None,
    }
}

fn parse_mask_v6(arg: &Arg) -> Option<u128> {
    match arg {
        Arg::Int(p) => {
            let p = u32::try_from(*p).ok().filter(|p| *p <= 128)?;
            Some(u128::MAX.checked_shl(128 - p).unwrap_or(0))
        }
        Arg::Str(s) => s.parse::<std::net::Ipv6Addr>().ok().map(u128::from),
        Arg::Net(..) => None,
    }
}

fn prep_ipmask(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let v4 = match args.first() {
        Some(a) => Some(parse_mask_v4(a).ok_or("mask4 must be a dotted mask or a prefix 0-32")?),
        None => None,
    };
    let v6 = match args.get(1) {
        Some(a) => Some(parse_mask_v6(a).ok_or("mask6 must be a quadruplet or a prefix 0-128")?),
        None => None,
    };
    Ok(Data::IpMask { v4, v6 })
}

fn c_ipmask<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::IpMask { v4, v6 } = p.data else { return None };
    match cast(s, Kind::Ip)? {
        Sample::Ip(std::net::IpAddr::V4(a)) => {
            let m = v4?;
            Some(Sample::Ip(std::net::IpAddr::V4((u32::from(a) & m).into())))
        }
        Sample::Ip(std::net::IpAddr::V6(a)) => {
            let m = v6?;
            Some(Sample::Ip(std::net::IpAddr::V6((u128::from(a) & m).into())))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Time.
// ---------------------------------------------------------------------------------------------

/// Expands `%N` (fraction of a second, width-limited with `%3N`, `%6N`, default 9) and returns
/// the chrono-compatible format.
fn expand_fraction(fmt: &str, nanos: u32) -> String {
    let mut out = String::with_capacity(fmt.len() + 9);
    let mut it = fmt.chars().peekable();
    while let Some(ch) = it.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        match it.peek().copied() {
            Some('%') => {
                it.next();
                out.push_str("%%");
            }
            Some(d) if d.is_ascii_digit() || d == 'N' => {
                let mut width = String::new();
                while let Some(d) = it.peek().copied().filter(char::is_ascii_digit) {
                    width.push(d);
                    it.next();
                }
                if it.peek() == Some(&'N') {
                    it.next();
                    let w: usize = width.parse().unwrap_or(9).clamp(1, 9);
                    let digits = format!("{nanos:09}");
                    out.push_str(&digits[..w]);
                } else {
                    out.push('%');
                    out.push_str(&width);
                }
            }
            _ => out.push('%'),
        }
    }
    out
}

/// Whether `fmt` is a format chrono can render.
fn valid_format(fmt: &str) -> bool {
    !StrftimeItems::new(fmt).any(|i| matches!(i, Item::Error))
}

fn render_time<Tz: TimeZone>(dt: DateTime<Tz>, fmt: &str, nanos: u32) -> Option<Sample<'static>>
where
    Tz::Offset: std::fmt::Display,
{
    let expanded = expand_fraction(fmt, nanos);
    if !valid_format(&expanded) {
        return None;
    }
    let mut out = String::new();
    write!(out, "{}", dt.format(&expanded)).ok()?;
    str_out(out.into_bytes())
}

/// Splits an input count in `unit` (1 for seconds, 1000 for ms, 1e6 for us) into seconds and
/// the nanoseconds part.
fn split_units(total: i64, per_second: i64) -> (i64, u32) {
    let secs = total.div_euclid(per_second);
    let rem = total.rem_euclid(per_second);
    let nanos = rem * (1_000_000_000 / per_second);
    (secs, u32::try_from(nanos).unwrap_or(0))
}

fn time_conv<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, per_second: i64, local: bool) -> Option<Sample<'s>> {
    let v = int_of(s)?;
    let fmt = literal_arg(p, 0)?;
    let offset = match p.args.get(1) {
        Some(_) => int_operand(p, 1, c)?,
        None => 0,
    };
    let (secs, nanos) = split_units(v.checked_add(offset)?, per_second);
    if local {
        let dt = Local.timestamp_opt(secs, nanos).single()?;
        render_time(dt, &fmt, nanos)
    } else {
        let dt = Utc.timestamp_opt(secs, nanos).single()?;
        render_time(dt, &fmt, nanos)
    }
}

fn prep_time(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    match args.first() {
        Some(Arg::Str(f)) => {
            let expanded = expand_fraction(f, 0);
            if valid_format(&expanded) {
                Ok(Data::None)
            } else {
                Err(format!("invalid strftime format '{f}'"))
            }
        }
        _ => Err("expects a strftime format string".into()),
    }
}

fn c_utime<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    time_conv(s, p, c, 1, false)
}
fn c_ltime<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    time_conv(s, p, c, 1, true)
}
fn c_ms_utime<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    time_conv(s, p, c, 1_000, false)
}
fn c_ms_ltime<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    time_conv(s, p, c, 1_000, true)
}
fn c_us_utime<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    time_conv(s, p, c, 1_000_000, false)
}
fn c_us_ltime<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    time_conv(s, p, c, 1_000_000, true)
}

fn c_http_date<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let v = int_of(s)?;
    let offset = match p.args.first() {
        Some(_) => int_operand(p, 0, c)?,
        None => 0,
    };
    let per_second = match p.args.get(1) {
        None => 1,
        Some(_) => match literal_arg(p, 1)?.as_str() {
            "s" => 1,
            "ms" => 1_000,
            "us" => 1_000_000,
            _ => return None,
        },
    };
    let (secs, nanos) = split_units(v.checked_add(offset)?, per_second);
    let dt = Utc.timestamp_opt(secs, nanos).single()?;
    render_time(dt, "%a, %d %b %Y %H:%M:%S GMT", 0)
}

fn prep_http_date(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    if let Some(Arg::Str(u)) = args.get(1)
        && !matches!(u.as_str(), "s" | "ms" | "us")
    {
        return Err(format!("unit '{u}' must be s, ms or us"));
    }
    Ok(Data::None)
}

const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];

/// Parses the three HTTP date formats (IMF-fixdate, RFC 850, asctime) to a Unix timestamp.
fn parse_http_date(text: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(text).ok()?;
    let mut month: Option<u32> = None;
    let mut numbers: Vec<i64> = Vec::new();
    let mut time: Option<(u32, u32, u32)> = None;
    for tok in text.split(|c: char| c.is_ascii_whitespace() || c == ',' || c == '-') {
        if tok.is_empty() {
            continue;
        }
        if tok.contains(':') {
            let parts: Vec<u32> = tok.split(':').map(|p| p.parse().ok()).collect::<Option<_>>()?;
            if parts.len() != 3 {
                return None;
            }
            time = Some((parts[0], parts[1], parts[2]));
        } else if tok.bytes().all(|c| c.is_ascii_digit()) {
            numbers.push(tok.parse().ok()?);
        } else if tok.len() >= 3 && tok.bytes().all(|c| c.is_ascii_alphabetic()) {
            let lower = tok[..3].to_ascii_lowercase();
            if let Some(i) = MONTHS.iter().position(|m| *m == lower) {
                month = Some(u32::try_from(i + 1).ok()?);
            }
            // Other alphabetic tokens (weekday names, GMT) carry no information here.
        }
    }
    let month = month?;
    let (day, year) = match numbers.as_slice() {
        [d, y, ..] => (*d, *y),
        _ => return None,
    };
    let year = match year {
        y if (70..100).contains(&y) => y + 1900,
        y if y < 100 => y + 2000,
        y => y,
    };
    let (h, mi, s) = time?;
    let date = NaiveDate::from_ymd_opt(i32::try_from(year).ok()?, month, u32::try_from(day).ok()?)?;
    Some(date.and_hms_opt(h, mi, s)?.and_utc().timestamp())
}

fn c_date<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(parse_http_date(&bytes_of(s)?)?)
}

fn c_iif<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let truthy = match s {
        Sample::Bool(b) => b,
        other => matches!(cast(other, Kind::Bool), Some(Sample::Bool(true))),
    };
    let arg = if truthy { 0 } else { 1 };
    str_out(literal_arg(p, arg)?.into_bytes())
}

fn prep_language(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let list = match args.first() {
        Some(Arg::Str(s)) => s.clone(),
        Some(Arg::Int(v)) => v.to_string(),
        _ => return Err("expects a semicolon-separated list of languages".into()),
    };
    Ok(Data::Languages(list.split(';').map(|l| l.as_bytes().to_vec()).collect()))
}

/// Picks the best language of an `Accept-Language` value among the configured list (7.3.1).
fn c_language<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Languages(list) = &p.data else { return None };
    let header = bytes_of(s)?;
    let mut best: Option<(f32, &[u8])> = None;
    for item in header.split(|&c| c == b',') {
        let item = item.trim_ascii();
        if item.is_empty() {
            continue;
        }
        let (lang, q) = match item.iter().position(|&c| c == b';') {
            Some(i) => {
                let params = std::str::from_utf8(&item[i + 1..]).ok()?.trim();
                let q = params
                    .strip_prefix("q=")
                    .and_then(|v| v.parse::<f32>().ok())
                    .unwrap_or(1.0);
                (item[..i].trim_ascii(), q)
            }
            None => (item, 1.0),
        };
        if q <= 0.0 {
            continue;
        }
        // A variant such as "fr-CH" matches the list only as written, or else by its base.
        let base = lang.split(|&c| c == b'-').next().unwrap_or(lang);
        let hit = list
            .iter()
            .find(|l| l.as_slice() == lang)
            .or_else(|| list.iter().find(|l| l.as_slice() == base));
        if let Some(h) = hit
            && best.is_none_or(|(bq, _)| q > bq)
        {
            best = Some((q, h.as_slice()));
        }
    }
    match best {
        Some((_, l)) => str_out(l.to_vec()),
        // No language matched: the optional default argument, if any.
        None => str_out(arg_literal(&p.args, 1)?.into_bytes()),
    }
}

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

fn prep_json(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    if let Some(Arg::Str(name)) = args.first()
        && decoder_of(name).is_none()
    {
        return Err(format!("unknown decoder '{name}' (ascii, utf8, utf8s, utf8p, utf8ps)"));
    }
    Ok(Data::None)
}

fn c_json<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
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

fn prep_json_query(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let path = arg_literal(args, 0).ok_or("expects a JSON path")?;
    let int = match args.get(1) {
        None => false,
        Some(Arg::Str(t)) if t == "str" => false,
        Some(Arg::Str(t)) if t == "int" => true,
        Some(_) => return Err("output type must be 'str' or 'int'".into()),
    };
    Ok(Data::Json { path: JsonPath::parse(&path)?, int })
}

fn prep_jwt_query(args: &[Arg], env: &PrepEnv) -> Result<Data, String> {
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

fn c_json_query<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Json { path, int } = &p.data else { return None };
    let doc: serde_json::Value = serde_json::from_slice(&bytes_of(s)?).ok()?;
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
    b64_url_decode(seg)
}

fn jwt_query<'s>(s: Sample<'s>, p: &Prepared, index: usize) -> Option<Sample<'s>> {
    let token = bytes_of(s)?;
    let part = jwt_segment(&token, index)?;
    match &p.data {
        Data::None => str_out(part),
        Data::Json { path, int } => {
            let doc: serde_json::Value = serde_json::from_slice(&part).ok()?;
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

fn c_jwt_header_query<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    jwt_query(s, p, 0)
}

fn c_jwt_payload_query<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    jwt_query(s, p, 1)
}

// ---------------------------------------------------------------------------------------------
// Digests, HMAC and non-cryptographic hashes.
// ---------------------------------------------------------------------------------------------

/// Maps an OpenSSL-style digest name to a `ring` algorithm. Only the algorithms `ring` provides
/// are accepted; others fail at configuration time.
fn digest_alg(name: &str) -> Result<&'static digest::Algorithm, String> {
    match name.to_ascii_lowercase().as_str() {
        "sha1" => Ok(&digest::SHA1_FOR_LEGACY_USE_ONLY),
        "sha256" => Ok(&digest::SHA256),
        "sha384" => Ok(&digest::SHA384),
        "sha512" => Ok(&digest::SHA512),
        other => Err(format!("digest '{other}' is not available (sha1, sha256, sha384, sha512)")),
    }
}

fn hmac_alg(name: &str) -> Result<&'static hmac::Algorithm, String> {
    match name.to_ascii_lowercase().as_str() {
        "sha1" => Ok(&hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY),
        "sha256" => Ok(&hmac::HMAC_SHA256),
        "sha384" => Ok(&hmac::HMAC_SHA384),
        "sha512" => Ok(&hmac::HMAC_SHA512),
        other => Err(format!("HMAC algorithm '{other}' is not available")),
    }
}

fn prep_digest(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let name = arg_literal(args, 0).ok_or("expects an algorithm name")?;
    Ok(Data::Digest(digest_alg(&name)?))
}

fn prep_sha2(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let alg = match args.first() {
        None | Some(Arg::Int(256)) => &digest::SHA256,
        Some(Arg::Int(384)) => &digest::SHA384,
        Some(Arg::Int(512)) => &digest::SHA512,
        Some(Arg::Int(224)) => return Err("SHA-224 is not available".into()),
        Some(_) => return Err("bits must be 256, 384 or 512".into()),
    };
    Ok(Data::Digest(alg))
}

fn c_digest<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Digest(alg) = p.data else { return None };
    let d = digest::digest(alg, &bytes_of(s)?);
    Some(Sample::Bin(Cow::Owned(d.as_ref().to_vec())))
}

fn prep_hmac(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let alg_name = arg_literal(args, 0).ok_or("expects an algorithm name")?;
    let alg = hmac_alg(&alg_name)?;
    // A literal key must be base64; a variable key is decoded at evaluation time.
    let key = match args.get(1) {
        Some(Arg::Str(k)) if !is_var_name(k) => Some(Arc::from(
            b64_std_decode(k.as_bytes()).ok_or("key must be base64 encoded")?,
        )),
        Some(Arg::Int(v)) => Some(Arc::from(
            b64_std_decode(v.to_string().as_bytes()).ok_or("key must be base64 encoded")?,
        )),
        Some(_) => None,
        None => return Err("expects a key".into()),
    };
    Ok(Data::Hmac { alg, key })
}

fn c_hmac<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Hmac { alg, key } = &p.data else { return None };
    let key_bytes: Vec<u8> = match key {
        Some(k) => k.to_vec(),
        None => {
            let raw = bytes_operand(p, 1, c)?;
            b64_std_decode(raw.as_ref())?
        }
    };
    let k = hmac::Key::new(**alg, &key_bytes);
    let tag = hmac::sign(&k, &bytes_of(s)?);
    Some(Sample::Bin(Cow::Owned(tag.as_ref().to_vec())))
}

fn c_sha1<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let d = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &bytes_of(s)?);
    Some(Sample::Bin(Cow::Owned(d.as_ref().to_vec())))
}

fn c_sha2<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Digest(alg) = p.data else { return None };
    let d = digest::digest(alg, &bytes_of(s)?);
    Some(Sample::Bin(Cow::Owned(d.as_ref().to_vec())))
}

/// The optional `avalanche` argument of the hashes: a literal integer, and any non-zero value
/// applies [`full_hash`] to the result (sample.c, `if (arg_p->data.sint)`).
fn prep_avalanche(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    match args.first() {
        None => Ok(Data::Flag(false)),
        Some(Arg::Int(v)) => Ok(Data::Flag(*v != 0)),
        Some(_) => Err("the avalanche argument must be an integer".into()),
    }
}

/// HAProxy's `__full_hash` (include/haproxy/intops.h): Bob Jenkins' integer avalanche, then a
/// multiplication by 3/4 of 2^32 (3221225473) to spread the result over the whole range.
fn full_hash(a: u32) -> u32 {
    let mut a = a.wrapping_add(0x7ed5_5d16).wrapping_add(a << 12);
    a = (a ^ 0xc761_c23c) ^ (a >> 19);
    a = a.wrapping_add(0x1656_67b1).wrapping_add(a << 5);
    a = a.wrapping_add(0xd3a2_646c) ^ (a << 9);
    a = a.wrapping_add(0xfd70_46c5).wrapping_add(a << 3);
    a = (a ^ 0xb55a_4f09) ^ (a >> 16);
    a.wrapping_mul(3_221_225_473)
}

/// The output of a 32-bit hash, avalanched when the converter was configured with a non-zero
/// argument.
fn hash_out(p: &Prepared, h: u32) -> Option<Sample<'static>> {
    let avalanche = matches!(p.data, Data::Flag(true));
    int_out(i64::from(if avalanche { full_hash(h) } else { h }))
}

fn wt6(data: &[u8]) -> u32 {
    let mut h0: u32 = 0xa53c_965a;
    let mut h1: u32 = 0x5ca6_953a;
    let mut step0: u32 = 6;
    let mut step1: u32 = 18;
    for &t in data {
        let t = u32::from(t);
        h0 = !(h0 ^ t);
        h1 = !(h1.wrapping_add(t));
        // `(x << n) | (x >> (32 - n))` is a rotation; rotate_left also gives the right answer for
        // n = 0, where the C expression shifts by 32 (undefined, and h1 on the targets HAProxy
        // runs on).
        let t = h1.rotate_left(step0);
        h1 = h0.rotate_left(step1);
        h0 = t;
        let t = ((h0 >> 16) ^ h1) & 0xffff;
        step0 = t & 0x1f;
        step1 = t >> 11;
    }
    h0 ^ h1
}

fn c_wt6<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    hash_out(p, wt6(&bytes_of(s)?))
}

const fn crc_table(poly: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 1 { (c >> 1) ^ poly } else { c >> 1 };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC32_TABLE: [u32; 256] = crc_table(0xEDB8_8320);
static CRC32C_TABLE: [u32; 256] = crc_table(0x82F6_3B78);

fn crc_with(table: &[u32; 256], data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = table[usize::try_from((c ^ u32::from(b)) & 0xFF).unwrap_or(0)] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

fn djb2(data: &[u8]) -> u32 {
    data.iter()
        .fold(5381u32, |h, &c| h.wrapping_mul(33).wrapping_add(u32::from(c)))
}

fn sdbm(data: &[u8]) -> u32 {
    data.iter().fold(0u32, |h, &c| {
        u32::from(c)
            .wrapping_add(h << 6)
            .wrapping_add(h << 16)
            .wrapping_sub(h)
    })
}

const XXH32_P1: u32 = 0x9E37_79B1;
const XXH32_P2: u32 = 0x85EB_CA77;
const XXH32_P3: u32 = 0xC2B2_AE3D;
const XXH32_P4: u32 = 0x27D4_EB2F;
const XXH32_P5: u32 = 0x1656_67B1;

fn xxh32_round(acc: u32, lane: u32) -> u32 {
    acc.wrapping_add(lane.wrapping_mul(XXH32_P2))
        .rotate_left(13)
        .wrapping_mul(XXH32_P1)
}

fn read_u32_le(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

/// XXH32, the 32-bit XXHash of the public specification.
fn xxh32(data: &[u8], seed: u32) -> u32 {
    let len = data.len();
    let mut i = 0usize;
    let mut h = if len >= 16 {
        let mut v1 = seed.wrapping_add(XXH32_P1).wrapping_add(XXH32_P2);
        let mut v2 = seed.wrapping_add(XXH32_P2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(XXH32_P1);
        while i + 16 <= len {
            v1 = xxh32_round(v1, read_u32_le(data, i));
            v2 = xxh32_round(v2, read_u32_le(data, i + 4));
            v3 = xxh32_round(v3, read_u32_le(data, i + 8));
            v4 = xxh32_round(v4, read_u32_le(data, i + 12));
            i += 16;
        }
        v1.rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18))
    } else {
        seed.wrapping_add(XXH32_P5)
    };
    h = h.wrapping_add(len as u32);
    while i + 4 <= len {
        h = h.wrapping_add(read_u32_le(data, i).wrapping_mul(XXH32_P3));
        h = h.rotate_left(17).wrapping_mul(XXH32_P4);
        i += 4;
    }
    while i < len {
        h = h.wrapping_add(u32::from(data[i]).wrapping_mul(XXH32_P5));
        h = h.rotate_left(11).wrapping_mul(XXH32_P1);
        i += 1;
    }
    h ^= h >> 15;
    h = h.wrapping_mul(XXH32_P2);
    h ^= h >> 13;
    h = h.wrapping_mul(XXH32_P3);
    h ^= h >> 16;
    h
}

const XXH64_P1: u64 = 0x9E37_79B1_85EB_CA87;
const XXH64_P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const XXH64_P3: u64 = 0x1656_67B1_9E37_79F9;
const XXH64_P4: u64 = 0x85EB_CA77_C2B2_AE63;
const XXH64_P5: u64 = 0x27D4_EB2F_1656_67C5;

fn xxh64_round(acc: u64, lane: u64) -> u64 {
    acc.wrapping_add(lane.wrapping_mul(XXH64_P2))
        .rotate_left(31)
        .wrapping_mul(XXH64_P1)
}

fn xxh64_merge(acc: u64, v: u64) -> u64 {
    (acc ^ xxh64_round(0, v)).wrapping_mul(XXH64_P1).wrapping_add(XXH64_P4)
}

fn read_u64_le(b: &[u8], i: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[i..i + 8]);
    u64::from_le_bytes(a)
}

/// XXH64, the 64-bit XXHash of the public specification.
fn xxh64(data: &[u8], seed: u64) -> u64 {
    let len = data.len();
    let mut i = 0usize;
    let mut h = if len >= 32 {
        let mut v1 = seed.wrapping_add(XXH64_P1).wrapping_add(XXH64_P2);
        let mut v2 = seed.wrapping_add(XXH64_P2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(XXH64_P1);
        while i + 32 <= len {
            v1 = xxh64_round(v1, read_u64_le(data, i));
            v2 = xxh64_round(v2, read_u64_le(data, i + 8));
            v3 = xxh64_round(v3, read_u64_le(data, i + 16));
            v4 = xxh64_round(v4, read_u64_le(data, i + 24));
            i += 32;
        }
        let mut h = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        h = xxh64_merge(h, v1);
        h = xxh64_merge(h, v2);
        h = xxh64_merge(h, v3);
        xxh64_merge(h, v4)
    } else {
        seed.wrapping_add(XXH64_P5)
    };
    h = h.wrapping_add(len as u64);
    while i + 8 <= len {
        h ^= xxh64_round(0, read_u64_le(data, i));
        h = h.rotate_left(27).wrapping_mul(XXH64_P1).wrapping_add(XXH64_P4);
        i += 8;
    }
    if i + 4 <= len {
        h ^= u64::from(read_u32_le(data, i)).wrapping_mul(XXH64_P1);
        h = h.rotate_left(23).wrapping_mul(XXH64_P2).wrapping_add(XXH64_P3);
        i += 4;
    }
    while i < len {
        h ^= u64::from(data[i]).wrapping_mul(XXH64_P5);
        h = h.rotate_left(11).wrapping_mul(XXH64_P1);
        i += 1;
    }
    h ^= h >> 33;
    h = h.wrapping_mul(XXH64_P2);
    h ^= h >> 29;
    h = h.wrapping_mul(XXH64_P3);
    h ^= h >> 32;
    h
}

fn c_djb2<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    hash_out(p, djb2(&bytes_of(s)?))
}

fn c_sdbm<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    hash_out(p, sdbm(&bytes_of(s)?))
}

fn c_crc32<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    hash_out(p, crc_with(&CRC32_TABLE, &bytes_of(s)?))
}

fn c_crc32c<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    hash_out(p, crc_with(&CRC32C_TABLE, &bytes_of(s)?))
}

fn c_xxh32<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    // Truncated like the C cast of the signed argument (sample.c stores it as an unsigned int).
    let seed = match p.args.first() {
        Some(_) => int_operand(p, 0, c)? as u32,
        None => 0,
    };
    int_out(i64::from(xxh32(&bytes_of(s)?, seed)))
}

fn c_xxh64<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let seed = match p.args.first() {
        Some(_) => int_operand(p, 0, c)? as u64,
        None => 0,
    };
    // Signed 64-bit output, as documented.
    int_out(xxh64(&bytes_of(s)?, seed) as i64)
}

/// XXH3 64-bit with seed (the `xxhash-rust` crate, checked against the C reference in the tests).
fn c_xxh3<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let seed = match p.args.first() {
        Some(_) => int_operand(p, 0, c)? as u64,
        None => 0,
    };
    int_out(xxhash_rust::xxh3::xxh3_64_with_seed(&bytes_of(s)?, seed) as i64)
}

// ---------------------------------------------------------------------------------------------
// Maps (7.3.1 map_*).
// ---------------------------------------------------------------------------------------------

/// The matching method of a map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapKind {
    Str,
    Beg,
    End,
    Sub,
    Dir,
    Dom,
    Reg,
    Int,
    Ip,
}

/// What a map lookup returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapOut {
    Str,
    Int,
    Ip,
    Key,
}

/// A loaded map. Entries keep file order; indexes give the fast paths.
#[derive(Debug, Clone)]
pub struct MapTable {
    kind: MapKind,
    keys: Vec<Vec<u8>>,
    values: Vec<Vec<u8>>,
    exact: HashMap<Vec<u8>, usize>,
    affix: Trie<usize>,
    ints: HashMap<i64, usize>,
    ips: Vec<(IpPat, usize)>,
    regs: Vec<(Regex, usize)>,
}

impl MapTable {
    /// Parses map file text: one `key value` per line, `#` comments, blank lines ignored.
    /// The key is the first word; the value is the rest, without trailing blanks.
    pub fn parse(text: &str, kind: MapKind) -> Result<MapTable, String> {
        let mut keys = Vec::new();
        let mut values = Vec::new();
        for (lineno, raw) in text.split('\n').enumerate() {
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            if line.starts_with('#') {
                continue;
            }
            let line = line.trim_start_matches([' ', '\t']);
            if line.is_empty() {
                continue;
            }
            let (key, rest) = match line.find([' ', '\t']) {
                Some(i) => (&line[..i], line[i..].trim_start_matches([' ', '\t'])),
                None => (line, ""),
            };
            let value = rest.trim_end_matches([' ', '\t']);
            let key = match kind {
                MapKind::Dom => key.trim_matches(|c| matches!(c, '.' | ':' | '/' | '?')),
                _ => key,
            };
            if key.is_empty() {
                return Err(format!("line {}: empty key", lineno + 1));
            }
            keys.push(key.as_bytes().to_vec());
            values.push(value.as_bytes().to_vec());
        }
        let mut table = MapTable {
            kind,
            keys: Vec::new(),
            values: Vec::new(),
            exact: HashMap::new(),
            affix: Trie::new(false),
            ints: HashMap::new(),
            ips: Vec::new(),
            regs: Vec::new(),
        };
        for (idx, key) in keys.iter().enumerate() {
            match kind {
                MapKind::Str => {
                    table.exact.entry(key.clone()).or_insert(idx);
                }
                MapKind::Beg => table.affix.insert(key, idx),
                MapKind::End => {
                    let rev: Vec<u8> = key.iter().rev().copied().collect();
                    table.affix.insert(&rev, idx);
                }
                MapKind::Int => {
                    let text = std::str::from_utf8(key).map_err(|_| "non-UTF-8 integer key")?;
                    let v: i64 = text
                        .parse()
                        .map_err(|_| format!("'{text}' is not an integer key"))?;
                    table.ints.entry(v).or_insert(idx);
                }
                MapKind::Ip => {
                    let text = std::str::from_utf8(key).map_err(|_| "non-UTF-8 IP key")?;
                    table.ips.push((IpPat::parse(text)?, idx));
                }
                MapKind::Reg => {
                    let text = std::str::from_utf8(key).map_err(|_| "non-UTF-8 regex key")?;
                    let re = Regex::new(text).map_err(|e| format!("invalid regex '{text}': {e}"))?;
                    table.regs.push((re, idx));
                }
                MapKind::Sub | MapKind::Dir | MapKind::Dom => {}
            }
        }
        table.keys = keys;
        table.values = values;
        Ok(table)
    }

    /// Index of the entry that `text` selects, following each kind's rule (first in file order,
    /// or most specific for prefix, suffix and IP keys).
    fn lookup_text(&self, text: &[u8]) -> Option<usize> {
        match self.kind {
            MapKind::Str => self.exact.get(text).copied(),
            MapKind::Beg => self.affix.longest(text.iter().copied()).copied(),
            MapKind::End => self.affix.longest(text.iter().rev().copied()).copied(),
            MapKind::Sub => self.keys.iter().position(|k| {
                !k.is_empty() && k.len() <= text.len() && text.windows(k.len()).any(|w| w == k.as_slice())
            }),
            MapKind::Dir => self
                .keys
                .iter()
                .position(|k| find_delimited(text, k, false, |c| c == b'/')),
            MapKind::Dom => self.keys.iter().position(|k| {
                find_delimited(text, k, false, |c| matches!(c, b'.' | b':' | b'/' | b'?'))
            }),
            MapKind::Reg => {
                self.regs.iter().find(|(re, _)| re.is_match(text)).map(|(_, i)| *i)
            }
            MapKind::Int | MapKind::Ip => None,
        }
    }

    fn lookup_int(&self, v: i64) -> Option<usize> {
        self.ints.get(&v).copied()
    }

    fn lookup_ip(&self, ip: std::net::IpAddr) -> Option<usize> {
        // The most specific network wins; among equal prefixes, the first in file order.
        let mut best: Option<(u8, usize)> = None;
        for (pat, idx) in &self.ips {
            if pat.contains(ip) {
                let spec = pat.specificity();
                if best.is_none_or(|(b, _)| spec > b) {
                    best = Some((spec, *idx));
                }
            }
        }
        best.map(|(_, i)| i)
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

fn map_file_path(name: &str, env: &PrepEnv) -> Result<(PathBuf, bool), String> {
    let (optional, rest) = if let Some(r) = name.strip_prefix("opt@") {
        (true, r)
    } else {
        (false, name.strip_prefix("file@").unwrap_or(name))
    };
    let path = Path::new(rest);
    let full = match env.base_dir {
        Some(base) if path.is_relative() => base.join(path),
        _ => path.to_path_buf(),
    };
    Ok((full, optional))
}

/// Loads a map (or pattern list) file, resolving the name against the configuration directory.
/// An optional file (`opt@`) that does not exist gives an empty map.
pub fn load_map_file(name: &str, kind: MapKind, env: &PrepEnv) -> Result<MapTable, String> {
    let (path, optional) = map_file_path(name, env)?;
    match std::fs::read_to_string(&path) {
        Ok(text) => MapTable::parse(&text, kind).map_err(|e| format!("{}: {e}", path.display())),
        Err(_) if optional => MapTable::parse("", kind),
        Err(e) => Err(format!("cannot read map '{}': {e}", path.display())),
    }
}

/// The matching method and output type of a map converter name: `map` is `map_str`, `map_<m>`
/// outputs strings, and `map_<m>_<o>` outputs `o` (`str`, `int`, `ip` or `key`).
fn map_spec(name: &str) -> Option<(MapKind, MapOut)> {
    let rest = name.strip_prefix("map")?;
    let rest = if rest.is_empty() { "str" } else { rest.strip_prefix('_')? };
    let (kind_s, out_s) = match rest.split_once('_') {
        Some((k, o)) => (k, o),
        None => (rest, "str"),
    };
    let kind = match kind_s {
        "str" => MapKind::Str,
        "beg" => MapKind::Beg,
        "end" => MapKind::End,
        "sub" => MapKind::Sub,
        "dir" => MapKind::Dir,
        "dom" => MapKind::Dom,
        "reg" => MapKind::Reg,
        "int" => MapKind::Int,
        "ip" => MapKind::Ip,
        _ => return None,
    };
    let out = match out_s {
        "str" => MapOut::Str,
        "int" => MapOut::Int,
        "ip" => MapOut::Ip,
        "key" => MapOut::Key,
        _ => return None,
    };
    Some((kind, out))
}

/// Preparation of every map converter: the file name is argument 1, the default is argument 2.
fn prep_map_named(name: &str, args: &[Arg], env: &PrepEnv) -> Result<Data, String> {
    let (kind, out) = map_spec(name).ok_or_else(|| format!("unknown map converter '{name}'"))?;
    let file = match args.first() {
        Some(Arg::Str(n)) => n.clone(),
        _ => return Err("expects a map file name".into()),
    };
    let table = load_map_file(&file, kind, env)?;
    Ok(Data::Map { table: Arc::new(table), out })
}

fn c_map<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Map { table, out } = &p.data else { return None };
    let found = match table.kind {
        MapKind::Int => {
            let v = int_of(s)?;
            table.lookup_int(v)
        }
        MapKind::Ip => match cast(s, Kind::Ip)? {
            Sample::Ip(ip) => table.lookup_ip(ip),
            _ => None,
        },
        _ => table.lookup_text(&bytes_of(s)?),
    };
    match found {
        Some(i) => map_result(table, i, *out),
        None => default_result(p, *out),
    }
}

fn map_result(table: &MapTable, idx: usize, out: MapOut) -> Option<Sample<'static>> {
    match out {
        MapOut::Key => str_out(table.keys[idx].clone()),
        MapOut::Str => str_out(table.values[idx].clone()),
        MapOut::Int => int_out(std::str::from_utf8(&table.values[idx]).ok()?.parse().ok()?),
        MapOut::Ip => Some(Sample::Ip(std::str::from_utf8(&table.values[idx]).ok()?.parse().ok()?)),
    }
}

/// The default value, given as argument 2, converted to the output type. Without a default the
/// lookup fails.
fn default_result(p: &Prepared, out: MapOut) -> Option<Sample<'static>> {
    let d = match p.args.get(1)? {
        Arg::Int(v) => v.to_string(),
        Arg::Str(s) => s.clone(),
        Arg::Net(..) => return None,
    };
    match out {
        MapOut::Str | MapOut::Key => str_out(d.into_bytes()),
        MapOut::Int => int_out(d.parse().ok()?),
        MapOut::Ip => Some(Sample::Ip(d.parse().ok()?)),
    }
}

// ---------------------------------------------------------------------------------------------
// tr (sample.c, tr_set_next / sample_conv_tr_check / sample_conv_tr) and has_ctl.
// ---------------------------------------------------------------------------------------------

/// A `tr` character class: the C library predicate, applied to ASCII characters.
type TrClass = fn(u8) -> bool;

/// The character classes of `tr`, ASCII only, as the C library's predicates in the C locale.
const TR_CLASSES: [(&str, TrClass); 12] = [
    ("alnum", |c| c.is_ascii_alphanumeric()),
    ("alpha", |c| c.is_ascii_alphabetic()),
    ("blank", |c| c == b' ' || c == b'\t'),
    ("cntrl", |c| c.is_ascii_control()),
    ("digit", |c| c.is_ascii_digit()),
    ("graph", |c| c.is_ascii_graphic()),
    ("lower", |c| c.is_ascii_lowercase()),
    ("print", |c| (0x20..=0x7e).contains(&c)),
    ("punct", |c| c.is_ascii_punctuation()),
    ("space", |c| matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')),
    ("upper", |c| c.is_ascii_uppercase()),
    ("xdigit", |c| c.is_ascii_hexdigit()),
];

/// Reads one possibly escaped character at `*pos`: `\NNN` (octal, up to 3 digits), `\a \b \f \n
/// \r \t \v`, and a backslash before any other character stands for that character.
fn tr_read_char(set: &[u8], pos: &mut usize) -> u8 {
    let mut c = set[*pos];
    *pos += 1;
    if c == b'\\' && *pos < set.len() {
        c = set[*pos];
        *pos += 1;
        if (b'0'..=b'7').contains(&c) {
            let mut v = u32::from(c - b'0');
            let mut digits = 1;
            while digits < 3 && *pos < set.len() && (b'0'..=b'7').contains(&set[*pos]) {
                let next = v * 8 + u32::from(set[*pos] - b'0');
                if next > 255 {
                    break;
                }
                v = next;
                *pos += 1;
                digits += 1;
            }
            return v as u8;
        }
        c = match c {
            b'a' => 0x07,
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 0x0b,
            other => other,
        };
    }
    c
}

/// The characters of a `tr` set in the order they are walked: ranges (`a-z`) and classes
/// (`[:alpha:]`, ascending) are expanded, and a repeated character appears repeatedly.
fn tr_expand(set: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(set.len());
    let mut pos = 0;
    while pos < set.len() {
        if set.len() - pos >= 4 && set[pos] == b'[' && set[pos + 1] == b':' {
            let close = (pos + 2..set.len().saturating_sub(1)).find(|&p| set[p] == b':' && set[p + 1] == b']');
            if let Some(p) = close {
                let name = &set[pos + 2..p];
                let (_, pred) = TR_CLASSES
                    .iter()
                    .find(|(n, _)| n.as_bytes() == name)
                    .ok_or_else(|| {
                        format!("unknown character class '{}'", String::from_utf8_lossy(&set[pos..p + 2]))
                    })?;
                out.extend((0u8..0x80).filter(|&c| pred(c)));
                pos = p + 2;
                continue;
            }
        }
        let start = pos;
        let c = tr_read_char(set, &mut pos);
        if set.len() - pos >= 2 && set[pos] == b'-' {
            pos += 1;
            let last = tr_read_char(set, &mut pos);
            if last < c {
                return Err(format!(
                    "range '{}' is in reverse order",
                    String::from_utf8_lossy(&set[start..pos])
                ));
            }
            out.extend(c..=last);
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

/// `tr([-flags,]set1[,set2])`: flags `d` (delete set1) and `c` (complement set1), then the sets.
/// Each character of set1 maps to the character at the same position in set2, whose last
/// character repeats; a character listed twice takes its last mapping.
fn prep_tr(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let texts: Vec<String> = (0..args.len()).filter_map(|i| arg_literal(args, i)).collect();
    let mut delete = false;
    let mut complement = false;
    let mut first = 0;
    if let Some(flags) = texts.first().filter(|t| t.len() > 1 && t.starts_with('-')) {
        for ch in flags[1..].chars() {
            match ch {
                'd' => delete = true,
                'c' => complement = true,
                other => {
                    return Err(format!(
                        "invalid flag '{other}' in '{flags}', only 'c' and 'd' are supported \
                         (a set starting with '-' must be written '\\-...')"
                    ));
                }
            }
        }
        first = 1;
    } else if texts.len() == 3 {
        return Err("too many sets, flags must start with '-' (e.g. '-d')".into());
    }
    let set1 = match texts.get(first) {
        Some(t) => tr_expand(t.as_bytes())?,
        None => Vec::new(),
    };
    let set2 = match texts.get(first + 1) {
        Some(t) if !t.is_empty() => Some(tr_expand(t.as_bytes())?),
        _ => None,
    };
    let mut in_set1 = [false; 256];
    for &c in &set1 {
        in_set1[usize::from(c)] = true;
    }
    let mut table = Box::new([0u8; 256]);
    if delete {
        if set2.is_some() {
            return Err("a replacement set is not supported with flag 'd'".into());
        }
        // 1 keeps the character, 0 deletes it.
        for c in 0..256 {
            table[c] = u8::from(!(in_set1[c] ^ complement));
        }
        return Ok(Data::Table { delete: true, table });
    }
    let Some(replacement) = set2.filter(|r| !r.is_empty()) else {
        return Err("a non-empty replacement set is required without flag 'd'".into());
    };
    for (c, slot) in table.iter_mut().enumerate() {
        *slot = c as u8;
    }
    let walk: Vec<u8> = if complement {
        (0u8..=255).filter(|&c| !in_set1[usize::from(c)]).collect()
    } else {
        set1
    };
    for (i, &c) in walk.iter().enumerate() {
        table[usize::from(c)] = replacement[i.min(replacement.len() - 1)];
    }
    Ok(Data::Table { delete: false, table })
}

fn c_tr<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Table { delete, table } = &p.data else { return None };
    // The input arrives as binary (the declared input type), so the output is binary.
    let input = bytes_of(s)?;
    let out: Vec<u8> = if *delete {
        input.iter().copied().filter(|&c| table[usize::from(c)] != 0).collect()
    } else {
        input.iter().map(|&c| table[usize::from(c)]).collect()
    };
    Some(Sample::Bin(Cow::Owned(out)))
}

/// `has_ctl([mask])`: the mask is a decimal or `0x` hex number of 33 bits, or `any` or `http`.
fn prep_has_ctl(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    const ALL_BUT_TAB: u64 = 0x1_FFFF_FDFF;
    const ANY: u64 = 0x1_FFFF_FFFF;
    const HTTP: u64 = 0x2401;
    let text = arg_literal(args, 0).unwrap_or_default();
    let mask = match text.as_str() {
        "" => ALL_BUT_TAB,
        "any" => ANY,
        "http" => HTTP,
        t => {
            let (digits, radix) = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                (h, 16)
            } else if t.len() > 1 && t.starts_with('0') {
                (&t[1..], 8)
            } else {
                (t, 10)
            };
            let v = u64::from_str_radix(digits, radix).map_err(|_| {
                format!("cannot parse value '{t}'; expecting an integer value (decimal or hex with '0x' prefix)")
            })?;
            if v & !ANY != 0 {
                return Err(format!("unsupported excess bits in argument value {t}"));
            }
            v
        }
    };
    Ok(Data::Mask(mask))
}

fn c_has_ctl<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Mask(mask) = p.data else { return None };
    let found = bytes_of(s)?.iter().any(|&c| {
        (c < 0x20 && mask & (1u64 << c) != 0) || (c == 0x7f && mask & (1u64 << 32) != 0)
    });
    bool_out(found)
}

// ---------------------------------------------------------------------------------------------
// Table.
// ---------------------------------------------------------------------------------------------

const fn some(min: u8, max: u8) -> ArgSpec {
    ArgSpec::Some { min, max }
}

macro_rules! map_defs {
    ($( ($name:literal, $input:expr, $out:expr) ),* $(,)?) => {
        &[ $( ConvDef {
            name: $name,
            args: some(1, 2),
            sig: "sS",
            input: $input,
            out: $out,
            prep: None,
            f: c_map,
        } ),* ]
    };
}

const STR_IN: &[Kind] = &[Kind::Str];
const INT_IN: &[Kind] = &[Kind::Int];
const IP_IN: &[Kind] = &[Kind::Ip];
const BIN_IN: &[Kind] = &[Kind::Bin];
const BOOL_IN: &[Kind] = &[Kind::Bool];
const INT_OUT_IN: &[Kind] = &[Kind::Int];

/// Converters implemented here. `NOT_IMPLEMENTED` lists the rest of section 7.3.1.
pub static TABLE: &[ConvDef] = &[
    ConvDef { name: "add", args: some(1, 1), sig: "i", input: INT_IN, out: Kind::Int, prep: None, f: c_add },
    ConvDef { name: "sub", args: some(1, 1), sig: "i", input: INT_IN, out: Kind::Int, prep: None, f: c_sub },
    ConvDef { name: "mul", args: some(1, 1), sig: "i", input: INT_IN, out: Kind::Int, prep: None, f: c_mul },
    ConvDef { name: "div", args: some(1, 1), sig: "i", input: INT_IN, out: Kind::Int, prep: None, f: c_div },
    ConvDef { name: "mod", args: some(1, 1), sig: "i", input: INT_IN, out: Kind::Int, prep: None, f: c_mod },
    ConvDef { name: "and", args: some(1, 1), sig: "i", input: INT_IN, out: Kind::Int, prep: None, f: c_and },
    ConvDef { name: "or", args: some(1, 1), sig: "i", input: INT_IN, out: Kind::Int, prep: None, f: c_or },
    ConvDef { name: "xor", args: some(1, 1), sig: "i", input: INT_IN, out: Kind::Int, prep: None, f: c_xor },
    ConvDef { name: "neg", args: ArgSpec::None, sig: "", input: INT_IN, out: Kind::Int, prep: None, f: c_neg },
    ConvDef { name: "cpl", args: ArgSpec::None, sig: "", input: INT_IN, out: Kind::Int, prep: None, f: c_cpl },
    ConvDef { name: "htonl", args: ArgSpec::None, sig: "", input: INT_IN, out: Kind::Int, prep: None, f: c_htonl },
    ConvDef { name: "bool", args: ArgSpec::None, sig: "", input: INT_IN, out: Kind::Bool, prep: None, f: c_bool },
    ConvDef { name: "odd", args: ArgSpec::None, sig: "", input: INT_IN, out: Kind::Bool, prep: None, f: c_odd },
    ConvDef { name: "even", args: ArgSpec::None, sig: "", input: INT_IN, out: Kind::Bool, prep: None, f: c_even },
    ConvDef { name: "not", args: ArgSpec::None, sig: "", input: INT_IN, out: Kind::Bool, prep: None, f: c_not },
    ConvDef { name: "lower", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Str, prep: None, f: c_lower },
    ConvDef { name: "upper", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Str, prep: None, f: c_upper },
    ConvDef { name: "length", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Int, prep: None, f: c_length },
    ConvDef { name: "reverse", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Str, prep: None, f: c_reverse },
    ConvDef { name: "reverse_dom", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Str, prep: None, f: c_reverse_dom },
    ConvDef { name: "cut_crlf", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Str, prep: None, f: c_cut_crlf },
    ConvDef { name: "ltrim", args: some(1, 1), sig: "s", input: STR_IN, out: Kind::Str, prep: Some(prep_char_set), f: c_ltrim },
    ConvDef { name: "rtrim", args: some(1, 1), sig: "s", input: STR_IN, out: Kind::Str, prep: Some(prep_char_set), f: c_rtrim },
    ConvDef { name: "concat", args: some(0, 3), sig: "svs", input: STR_IN, out: Kind::Str, prep: None, f: c_concat },
    ConvDef { name: "add_item", args: some(1, 3), sig: "svs", input: STR_IN, out: Kind::Str, prep: Some(prep_add_item), f: c_add_item },
    ConvDef { name: "strcmp", args: some(1, 1), sig: "v", input: STR_IN, out: Kind::Int, prep: None, f: c_strcmp },
    ConvDef { name: "secure_memcmp", args: some(1, 1), sig: "v", input: STR_IN, out: Kind::Bool, prep: None, f: c_secure_memcmp },
    ConvDef { name: "url_enc", args: some(0, 1), sig: "s", input: STR_IN, out: Kind::Str, prep: None, f: c_url_enc },
    ConvDef { name: "url_dec", args: some(0, 1), sig: "i", input: STR_IN, out: Kind::Str, prep: Some(prep_url_dec), f: c_url_dec },
    ConvDef { name: "bytes", args: some(1, 2), sig: "ii", input: BIN_IN, out: Kind::Bin, prep: None, f: c_bytes_entry },
    ConvDef { name: "be2dec", args: some(2, 3), sig: "sii", input: BIN_IN, out: Kind::Str, prep: None, f: c_be2dec },
    ConvDef { name: "le2dec", args: some(2, 3), sig: "sii", input: BIN_IN, out: Kind::Str, prep: None, f: c_le2dec },
    ConvDef { name: "be2hex", args: some(0, 3), sig: "sii", input: BIN_IN, out: Kind::Str, prep: None, f: c_be2hex },
    ConvDef { name: "be_sort", args: some(1, 1), sig: "i", input: BIN_IN, out: Kind::Bin, prep: None, f: c_be_sort },
    ConvDef { name: "base2", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Str, prep: None, f: c_base2 },
    ConvDef { name: "hex", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Str, prep: None, f: c_hex },
    ConvDef { name: "hex2i", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: c_hex2i },
    ConvDef { name: "base64", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Str, prep: None, f: c_base64 },
    ConvDef { name: "b64dec", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Bin, prep: None, f: c_b64dec },
    ConvDef { name: "ub64enc", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Str, prep: None, f: c_ub64enc },
    ConvDef { name: "hdng_rej_name", args: ArgSpec::None, sig: "", input: INT_IN, out: Kind::Str, prep: None, f: c_hdng_rej_name },
    ConvDef { name: "nbsrv", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Int, prep: None, f: c_nbsrv },
    ConvDef { name: "ub64dec", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Bin, prep: None, f: c_ub64dec },
    ConvDef { name: "field", args: some(2, 3), sig: "isi", input: STR_IN, out: Kind::Str, prep: Some(prep_field), f: c_field },
    ConvDef { name: "word", args: some(2, 3), sig: "isi", input: STR_IN, out: Kind::Str, prep: Some(prep_field), f: c_word },
    ConvDef { name: "regsub", args: some(2, 3), sig: "sss", input: STR_IN, out: Kind::Str, prep: Some(prep_regsub), f: c_regsub },
    ConvDef { name: "param", args: some(1, 2), sig: "ss", input: STR_IN, out: Kind::Str, prep: Some(prep_param), f: c_param },
    ConvDef { name: "host_only", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Str, prep: None, f: c_host_only },
    ConvDef { name: "port_only", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Int, prep: None, f: c_port_only },
    ConvDef { name: "ipmask", args: some(1, 2), sig: "ss", input: IP_IN, out: Kind::Ip, prep: Some(prep_ipmask), f: c_ipmask },
    ConvDef { name: "utime", args: some(1, 2), sig: "si", input: INT_IN, out: Kind::Str, prep: Some(prep_time), f: c_utime },
    ConvDef { name: "ltime", args: some(1, 2), sig: "si", input: INT_IN, out: Kind::Str, prep: Some(prep_time), f: c_ltime },
    ConvDef { name: "ms_utime", args: some(1, 2), sig: "si", input: INT_IN, out: Kind::Str, prep: Some(prep_time), f: c_ms_utime },
    ConvDef { name: "ms_ltime", args: some(1, 2), sig: "si", input: INT_IN, out: Kind::Str, prep: Some(prep_time), f: c_ms_ltime },
    ConvDef { name: "us_utime", args: some(1, 2), sig: "si", input: INT_IN, out: Kind::Str, prep: Some(prep_time), f: c_us_utime },
    ConvDef { name: "us_ltime", args: some(1, 2), sig: "si", input: INT_IN, out: Kind::Str, prep: Some(prep_time), f: c_us_ltime },
    ConvDef { name: "http_date", args: some(0, 2), sig: "is", input: INT_IN, out: Kind::Str, prep: Some(prep_http_date), f: c_http_date },
    ConvDef { name: "date", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Int, prep: None, f: c_date },
    ConvDef { name: "iif", args: some(2, 2), sig: "ss", input: BOOL_IN, out: Kind::Str, prep: None, f: c_iif },
    ConvDef { name: "language", args: some(1, 2), sig: "ss", input: STR_IN, out: Kind::Str, prep: Some(prep_language), f: c_language },
    ConvDef { name: "json", args: some(0, 1), sig: "s", input: STR_IN, out: Kind::Str, prep: Some(prep_json), f: c_json },
    ConvDef { name: "json_query", args: some(1, 2), sig: "ss", input: STR_IN, out: Kind::Str, prep: Some(prep_json_query), f: c_json_query },
    ConvDef { name: "jwt_header_query", args: some(0, 2), sig: "ss", input: STR_IN, out: Kind::Str, prep: Some(prep_jwt_query), f: c_jwt_header_query },
    ConvDef { name: "jwt_payload_query", args: some(0, 2), sig: "ss", input: STR_IN, out: Kind::Str, prep: Some(prep_jwt_query), f: c_jwt_payload_query },
    ConvDef { name: "digest", args: some(1, 1), sig: "s", input: BIN_IN, out: Kind::Bin, prep: Some(prep_digest), f: c_digest },
    ConvDef { name: "hmac", args: some(2, 2), sig: "sS", input: BIN_IN, out: Kind::Bin, prep: Some(prep_hmac), f: c_hmac },
    ConvDef { name: "sha1", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Bin, prep: None, f: c_sha1 },
    ConvDef { name: "sha2", args: some(0, 1), sig: "i", input: BIN_IN, out: Kind::Bin, prep: Some(prep_sha2), f: c_sha2 },
    ConvDef { name: "djb2", args: some(0, 1), sig: "i", input: BIN_IN, out: Kind::Int, prep: Some(prep_avalanche), f: c_djb2 },
    ConvDef { name: "sdbm", args: some(0, 1), sig: "i", input: BIN_IN, out: Kind::Int, prep: Some(prep_avalanche), f: c_sdbm },
    ConvDef { name: "crc32", args: some(0, 1), sig: "i", input: BIN_IN, out: Kind::Int, prep: Some(prep_avalanche), f: c_crc32 },
    ConvDef { name: "crc32c", args: some(0, 1), sig: "i", input: BIN_IN, out: Kind::Int, prep: Some(prep_avalanche), f: c_crc32c },
    ConvDef { name: "xxh32", args: some(0, 1), sig: "i", input: BIN_IN, out: Kind::Int, prep: None, f: c_xxh32 },
    ConvDef { name: "xxh64", args: some(0, 1), sig: "i", input: BIN_IN, out: Kind::Int, prep: None, f: c_xxh64 },
    ConvDef { name: "xxh3", args: some(0, 1), sig: "i", input: BIN_IN, out: Kind::Int, prep: None, f: c_xxh3 },
    ConvDef { name: "wt6", args: some(0, 1), sig: "i", input: BIN_IN, out: Kind::Int, prep: Some(prep_avalanche), f: c_wt6 },
    ConvDef { name: "tr", args: some(1, 3), sig: "sss", input: BIN_IN, out: Kind::Bin, prep: Some(prep_tr), f: c_tr },
    ConvDef { name: "has_ctl", args: some(0, 1), sig: "s", input: BIN_IN, out: Kind::Bool, prep: Some(prep_has_ctl), f: c_has_ctl },
    ConvDef { name: "eth.data", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Bin, prep: None, f: net::c_eth_data },
    ConvDef { name: "eth.dst", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Bin, prep: None, f: net::c_eth_dst },
    ConvDef { name: "eth.hdr", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Bin, prep: None, f: net::c_eth_hdr },
    ConvDef { name: "eth.proto", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_eth_proto },
    ConvDef { name: "eth.src", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Bin, prep: None, f: net::c_eth_src },
    ConvDef { name: "eth.vlan", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_eth_vlan },
    ConvDef { name: "ip.data", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Bin, prep: None, f: net::c_ip_data },
    ConvDef { name: "ip.df", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_ip_df },
    ConvDef { name: "ip.dst", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Ip, prep: None, f: net::c_ip_dst },
    ConvDef { name: "ip.hdr", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Bin, prep: None, f: net::c_ip_hdr },
    ConvDef { name: "ip.proto", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_ip_proto },
    ConvDef { name: "ip.src", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Ip, prep: None, f: net::c_ip_src },
    ConvDef { name: "ip.tos", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_ip_tos },
    ConvDef { name: "ip.ttl", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_ip_ttl },
    ConvDef { name: "ip.ver", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_ip_ver },
    ConvDef { name: "tcp.dst", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_dst },
    ConvDef { name: "tcp.flags", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_flags },
    ConvDef { name: "tcp.options.mss", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_opt_mss },
    ConvDef { name: "tcp.options.sack", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_opt_sack },
    ConvDef { name: "tcp.options.tsopt", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_opt_tsopt },
    ConvDef { name: "tcp.options.tsval", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_opt_tsval },
    ConvDef { name: "tcp.options.wscale", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_opt_wscale },
    ConvDef { name: "tcp.options.wsopt", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_opt_wsopt },
    ConvDef { name: "tcp.options_list", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Bin, prep: None, f: net::c_tcp_options_list },
    ConvDef { name: "tcp.seq", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_seq },
    ConvDef { name: "tcp.src", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_src },
    ConvDef { name: "tcp.win", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_win },
    ConvDef { name: "ip.fp", args: some(0, 1), sig: "i", input: BIN_IN, out: Kind::Bin, prep: Some(net::prep_ip_fp), f: net::c_ip_fp },
    ConvDef { name: "fix_is_valid", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Bool, prep: None, f: fix::c_fix_is_valid },
    ConvDef { name: "fix_tag_value", args: some(1, 1), sig: "s", input: BIN_IN, out: Kind::Bin, prep: Some(fix::prep_fix_tag_value), f: fix::c_fix_tag_value },
    ConvDef { name: "jwt_verify_secret", args: some(2, 2), sig: "SS", input: STR_IN, out: Kind::Int, prep: Some(crypto::prep_jwt_verify_secret), f: crypto::c_jwt_verify_secret },
    ConvDef { name: "protobuf", args: some(1, 2), sig: "ss", input: BIN_IN, out: Kind::Bin, prep: Some(proto::prep_protobuf), f: proto::c_protobuf },
    ConvDef { name: "ungrpc", args: some(1, 2), sig: "ss", input: BIN_IN, out: Kind::Bin, prep: Some(proto::prep_ungrpc), f: proto::c_ungrpc },
    ConvDef {
        name: "aes_gcm_dec",
        args: some(4, 5),
        sig: "iSSSS",
        input: BIN_IN,
        out: Kind::Bin,
        prep: Some(crypto::prep_aes_gcm_dec),
        f: crypto::c_aes_gcm_dec,
    },
];

/// The map converters, one per matching method and output type (7.3.1, map_*), plus `map`
/// (an alias for `map_str`). Their preparation is by name, see [`prep_map_named`].
pub static MAP_TABLE: &[ConvDef] = map_defs![
    ("map", STR_IN, Kind::Str),
    ("map_str", STR_IN, Kind::Str),
    ("map_str_int", STR_IN, Kind::Int),
    ("map_str_ip", STR_IN, Kind::Ip),
    ("map_str_key", STR_IN, Kind::Str),
    ("map_beg", STR_IN, Kind::Str),
    ("map_beg_int", STR_IN, Kind::Int),
    ("map_beg_ip", STR_IN, Kind::Ip),
    ("map_beg_key", STR_IN, Kind::Str),
    ("map_sub", STR_IN, Kind::Str),
    ("map_sub_int", STR_IN, Kind::Int),
    ("map_sub_ip", STR_IN, Kind::Ip),
    ("map_sub_key", STR_IN, Kind::Str),
    ("map_dir", STR_IN, Kind::Str),
    ("map_dir_int", STR_IN, Kind::Int),
    ("map_dir_ip", STR_IN, Kind::Ip),
    ("map_dir_key", STR_IN, Kind::Str),
    ("map_dom", STR_IN, Kind::Str),
    ("map_dom_int", STR_IN, Kind::Int),
    ("map_dom_ip", STR_IN, Kind::Ip),
    ("map_dom_key", STR_IN, Kind::Str),
    ("map_end", STR_IN, Kind::Str),
    ("map_end_int", STR_IN, Kind::Int),
    ("map_end_ip", STR_IN, Kind::Ip),
    ("map_end_key", STR_IN, Kind::Str),
    ("map_reg", STR_IN, Kind::Str),
    ("map_reg_int", STR_IN, Kind::Int),
    ("map_reg_ip", STR_IN, Kind::Ip),
    ("map_reg_key", STR_IN, Kind::Str),
    ("map_int", INT_OUT_IN, Kind::Str),
    ("map_int_int", INT_OUT_IN, Kind::Int),
    ("map_int_ip", INT_OUT_IN, Kind::Ip),
    ("map_int_key", INT_OUT_IN, Kind::Str),
    ("map_ip", IP_IN, Kind::Str),
    ("map_ip_int", IP_IN, Kind::Int),
    ("map_ip_ip", IP_IN, Kind::Ip),
    ("map_ip_key", IP_IN, Kind::Str),
];

/// Section 7.3.1 converters that are not implemented, as `name:reason` (one word each).
/// Generated from the keyword table of configuration.txt (lines 22312-22498), minus the names
/// in `TABLE` and `MAP_TABLE`. The parity script reads this list.
pub static NOT_IMPLEMENTED: &[&str] = &[
    "51d.single:vendor-db",
    "aes_cbc_dec:ring-cbc",
    "aes_cbc_enc:ring-cbc",
    "aes_gcm_enc:var-write",
    "capture-req:capture",
    "capture-res:capture",
    "curve2name:openssl",
    "da-csv-conv:vendor-db",
    "debug:debug-sink",
    "fe_exists:runtime-state",
    "in_table:stick-table",
    "jwt_decrypt_cert:jwe",
    "jwt_decrypt_jwk:jwe",
    "jwt_decrypt_secret:jwe",
    "jwt_verify:crt-store",
    "jwt_verify_cert:crt-store",
    "map_match:acl-match",
    "map_match_output:acl-match",
    "mqtt_field_value:mqtt-parser",
    "mqtt_is_valid:mqtt-parser",
    "ocsp_check_err_str:openssl",
    "rfc7239_field:rfc7239-parser",
    "rfc7239_is_valid:rfc7239-parser",
    "rfc7239_n2nn:rfc7239-parser",
    "rfc7239_n2np:rfc7239-parser",
    "rfc7239_nn:rfc7239-parser",
    "rfc7239_np:rfc7239-parser",
    "set-var:var-write",
    "srv_is_up:runtime-state",
    "srv_queue:runtime-state",
    "table_bytes_in_rate:stick-table",
    "table_bytes_out_rate:stick-table",
    "table_clr_gpc:stick-table",
    "table_clr_gpc0:stick-table",
    "table_clr_gpc1:stick-table",
    "table_conn_cnt:stick-table",
    "table_conn_cur:stick-table",
    "table_conn_rate:stick-table",
    "table_expire:stick-table",
    "table_glitch_cnt:stick-table",
    "table_glitch_rate:stick-table",
    "table_gpc:stick-table",
    "table_gpc0:stick-table",
    "table_gpc0_rate:stick-table",
    "table_gpc1:stick-table",
    "table_gpc1_rate:stick-table",
    "table_gpc_rate:stick-table",
    "table_gpt:stick-table",
    "table_gpt0:stick-table",
    "table_http_err_cnt:stick-table",
    "table_http_err_rate:stick-table",
    "table_http_fail_cnt:stick-table",
    "table_http_fail_rate:stick-table",
    "table_http_req_cnt:stick-table",
    "table_http_req_rate:stick-table",
    "table_idle:stick-table",
    "table_inc_gpc:stick-table",
    "table_inc_gpc0:stick-table",
    "table_inc_gpc1:stick-table",
    "table_kbytes_in:stick-table",
    "table_kbytes_out:stick-table",
    "table_server_id:stick-table",
    "table_sess_cnt:stick-table",
    "table_sess_rate:stick-table",
    "table_trackers:stick-table",
    "unset-var:var-write",
    "when:acl-condition",
    "x509_v_err_str:openssl",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn var_names() {
        assert!(is_var_name("txn.x"));
        assert!(is_var_name("req.score1"));
        assert!(!is_var_name("example.com"));
        assert!(!is_var_name("txn."));
    }

    #[test]
    fn xxh_empty_vectors() {
        assert_eq!(xxh32(b"", 0), 0x02CC_5D05);
        assert_eq!(xxh64(b"", 0), 0xEF46_DB37_51D8_E999);
    }
}
