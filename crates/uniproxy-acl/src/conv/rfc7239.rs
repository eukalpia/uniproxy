//! RFC 7239 converters (configuration.txt 7.3.1, rfc7239_*): they read a `Forwarded` header value
//! and build or take apart the `for` and `by` nodes. The behaviour follows http_ext.c. The
//! grammar is in [`super::rfc7239_parse`].

use std::borrow::Cow;
use std::net::IpAddr;

use super::rfc7239_parse::{self as parse, Name, Port};
use super::{ConvDef, Data, PrepEnv, Prepared, Scratch, bytes_of};
use crate::ctx::Ctx;
use crate::fetch::ArgSpec;
use crate::sample::{Arg, Kind, Sample};

const STR_IN: &[Kind] = &[Kind::Str];
/// The converters that build a node take any type, as HAProxy's SMP_T_ANY does.
const ANY_IN: &[Kind] = &[Kind::Ip, Kind::Int, Kind::Bool, Kind::Str, Kind::Bin];

/// The `rfc7239_field` argument, stored in `Data::Byte`.
const FIELD_PROTO: u8 = 0;
const FIELD_HOST: u8 = 1;
const FIELD_FOR: u8 = 2;
const FIELD_BY: u8 = 3;

const fn one() -> ArgSpec {
    ArgSpec::Some { min: 1, max: 1 }
}

pub static TABLE: &[ConvDef] = &[
    ConvDef { name: "rfc7239_is_valid", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Bool, prep: None, f: c_is_valid },
    ConvDef { name: "rfc7239_field", args: one(), sig: "s", input: STR_IN, out: Kind::Str, prep: Some(prep_field), f: c_field },
    // The nodename is an address (IP sample), `unknown` or `_obfs` (string samples).
    ConvDef { name: "rfc7239_n2nn", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Ip, prep: None, f: c_n2nn },
    // The nodeport is a number, or `_obfs` (a string sample).
    ConvDef { name: "rfc7239_n2np", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Int, prep: None, f: c_n2np },
    ConvDef { name: "rfc7239_nn", args: ArgSpec::None, sig: "", input: ANY_IN, out: Kind::Str, prep: None, f: c_nn },
    ConvDef { name: "rfc7239_np", args: ArgSpec::None, sig: "", input: ANY_IN, out: Kind::Str, prep: None, f: c_np },
];

/// `rfc7239_field(proto|host|for|by)`. Any other name is a configuration error here; HAProxy
/// accepts it and never finds a value.
fn prep_field(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let name = match args.first() {
        Some(Arg::Str(s)) => s.clone(),
        Some(Arg::Int(v)) => v.to_string(),
        _ => String::new(),
    };
    let code = match name.as_str() {
        "proto" => FIELD_PROTO,
        "host" => FIELD_HOST,
        "for" => FIELD_FOR,
        "by" => FIELD_BY,
        _ => return Err(format!("unknown field '{name}': expected proto, host, for or by")),
    };
    Ok(Data::Byte(code))
}

fn c_is_valid<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let raw = bytes_of(s)?;
    let valid = parse::parse(&raw).is_some_and(|h| h.any());
    Some(Sample::Bool(valid))
}

fn c_field<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Byte(field) = &p.data else { return None };
    let raw = bytes_of(s)?;
    let h = parse::parse(&raw)?;
    let out: &[u8] = match *field {
        FIELD_PROTO => {
            if h.https? {
                b"https"
            } else {
                b"http"
            }
        }
        FIELD_HOST => h.host?,
        FIELD_FOR => h.for_?.raw,
        _ => h.by?.raw,
    };
    Some(Sample::Str(Cow::Owned(out.to_vec())))
}

/// The node in the input, read as HAProxy reads it for these converters: quoted, and the rest
/// of the input after it is not checked.
fn node_of(raw: &[u8]) -> Option<parse::Node<'_>> {
    let mut rest = raw;
    parse::node(&mut rest, true)
}

fn c_n2nn<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let raw = bytes_of(s)?;
    let n = node_of(&raw)?;
    match n.name {
        Name::Ip(ip) => Some(Sample::Ip(ip)),
        Name::Unknown => str_out(b"unknown"),
        Name::Obfs(o) => obfs_out(o),
    }
}

fn c_n2np<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let raw = bytes_of(s)?;
    let n = node_of(&raw)?;
    match n.port {
        Port::Absent => None,
        Port::Number(v) => Some(Sample::Int(i64::from(v))),
        Port::Obfs(o) => obfs_out(o),
    }
}

/// `rfc7239_nn`: an address as its node name, an empty string as `unknown`, a string that is
/// a valid obfuscated identifier as `_` followed by it. Other types go through their text.
fn c_nn<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let text = match &s {
        Sample::Ip(IpAddr::V4(a)) => return str_out(a.to_string()),
        Sample::Ip(IpAddr::V6(a)) => return str_out(format!("[{a}]")),
        _ => raw_text(&s)?,
    };
    if text.is_empty() {
        return str_out("unknown");
    }
    if !all_obfs(&text) {
        return None;
    }
    obfs_out(&text)
}

/// `rfc7239_np`: an integer as its 32-bit unsigned decimal, a string as `_` followed by it.
fn c_np<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    if let Sample::Int(v) = s {
        // HAProxy prints the value as an unsigned int, so the low 32 bits.
        return str_out((v as u32).to_string());
    }
    let text = raw_text(&s)?;
    if text.is_empty() || !all_obfs(&text) {
        return None;
    }
    obfs_out(&text)
}

/// The bytes a sample has as text, without the NUL cut of the implicit cast: HAProxy does not
/// cut a binary sample either, so a NUL makes the obfuscated check fail.
fn raw_text<'a>(s: &'a Sample<'_>) -> Option<Cow<'a, [u8]>> {
    match s {
        Sample::Bool(b) => Some(Cow::Owned(if *b { b"1".to_vec() } else { b"0".to_vec() })),
        Sample::Int(i) => Some(Cow::Owned(i.to_string().into_bytes())),
        Sample::Ip(ip) => Some(Cow::Owned(ip.to_string().into_bytes())),
        Sample::Str(c) | Sample::Bin(c) => Some(Cow::Borrowed(&c[..])),
    }
}

/// Whether `text` is a non-empty obfuscated identifier.
fn all_obfs(text: &[u8]) -> bool {
    !text.is_empty() && text.iter().all(|&c| parse::is_obfs_char(c))
}

fn str_out(v: impl Into<Vec<u8>>) -> Option<Sample<'static>> {
    Some(Sample::Str(Cow::Owned(v.into())))
}

/// `_` followed by an obfuscated identifier.
fn obfs_out(o: &[u8]) -> Option<Sample<'static>> {
    let mut v = Vec::with_capacity(o.len() + 1);
    v.push(b'_');
    v.extend_from_slice(o);
    str_out(v)
}
