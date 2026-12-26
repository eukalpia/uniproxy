//! Map converters (`map_*`, 7.3.1): the matching method and the output type are in the name.

use std::sync::Arc;

use super::{Data, MAX_RESULT, PrepEnv, Prepared, Scratch, bytes_of, int_out, str_out};
use regex::bytes::Regex;

use crate::ctx::Ctx;
use crate::lists::{Columns, Entry, List, Probe, Way};
use crate::pattern::{Method, probe};
use crate::sample::{Arg, Sample};

/// A map converter that is ready for use.
#[derive(Debug)]
pub struct Lookup {
    list: Arc<List>,
    way: usize,
    method: Method,
    out: Out,
    /// `map_regm`: the value is copied with `\0` to `\9` replaced by the groups of the match.
    regm: bool,
}

/// What a map lookup returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Out {
    Str,
    Int,
    Ip,
    Key,
}

/// The matching method, output type and `regm` flag of a map converter name: `map` is `map_str`,
/// `map_<m>` outputs strings, and `map_<m>_<o>` outputs `o` (`str`, `int`, `ip` or `key`).
/// `map_regm` is the regex match whose value takes the groups of the match.
fn spec(name: &str) -> Option<(Method, Out, bool)> {
    let rest = name.strip_prefix("map")?;
    let rest = if rest.is_empty() { "str" } else { rest.strip_prefix('_')? };
    if rest == "regm" {
        return Some((Method::Reg, Out::Str, true));
    }
    let (method, out) = rest.split_once('_').unwrap_or((rest, "str"));
    let method = match method {
        "found" | "bool" | "bin" | "len" => return None,
        m => Method::from_name(m)?,
    };
    let out = match out {
        "str" => Out::Str,
        "int" => Out::Int,
        "ip" => Out::Ip,
        "key" => Out::Key,
        _ => return None,
    };
    Some((method, out, false))
}

/// Preparation of every map converter: the file name is argument 1, the default is argument 2.
pub(super) fn prep_map_named(name: &str, args: &[Arg], env: &PrepEnv) -> Result<Data, String> {
    let (method, out, regm) = spec(name).ok_or_else(|| format!("unknown map converter '{name}'"))?;
    let Some(Arg::Str(file)) = args.first() else { return Err("expects a map file name".into()) };
    let list = env.list(file, Columns::KeyAndValue)?;
    let way = list.way(Way { method, icase: false, op: None })?;
    Ok(Data::Map(Arc::new(Lookup { list, way, method, out, regm })))
}

pub(super) fn c_map<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Map(map) = &p.data else { return None };
    if map.regm {
        let text = bytes_of(s)?;
        let found = map.list.find_regex(map.way, &text, |e, re| expand(&e.value, &text, re));
        return found.unwrap_or_else(|| default(p, map.out));
    }
    let find = |probe: Probe<'_>| map.list.find(map.way, probe, |e| result(e, map.out));
    let found = match map.method {
        Method::Int | Method::Ip => probe(map.method, s, find)?,
        _ => find(Probe::Text(&bytes_of(s)?)),
    };
    // An entry whose value is not of the output type is no reason for the default.
    found.unwrap_or_else(|| default(p, map.out))
}

/// The value of a `map_regm` entry with `\0` to `\9` replaced by the groups of the match, `\xHH` by
/// the byte, and `\` before anything else dropped, as HAProxy's `exp_replace` does. A value that
/// ends in the middle of one gives nothing, and neither does one that becomes too long.
fn expand(value: &[u8], text: &[u8], re: &Regex) -> Option<Sample<'static>> {
    let caps = re.captures(text)?;
    let mut out = Vec::with_capacity(value.len());
    let mut value = value.iter().copied();
    while let Some(c) = value.next() {
        if c != b'\\' {
            out.push(c);
            continue;
        }
        match value.next()? {
            d @ b'0'..=b'9' => {
                if let Some(m) = caps.get(usize::from(d - b'0')) {
                    out.extend_from_slice(m.as_bytes());
                }
                if out.len() > MAX_RESULT {
                    return None;
                }
            }
            b'x' => {
                let mut digit = || char::from(value.next()?).to_digit(16);
                out.push((digit()? * 16 + digit()?) as u8);
            }
            other => out.push(other),
        }
    }
    str_out(out)
}

fn result(e: &Entry, out: Out) -> Option<Sample<'static>> {
    let value = || std::str::from_utf8(&e.value).ok();
    match out {
        Out::Key => str_out(e.key.to_vec()),
        Out::Str => str_out(e.value.to_vec()),
        Out::Int => int_out(value()?.parse().ok()?),
        Out::Ip => Some(Sample::Ip(value()?.parse().ok()?)),
    }
}

/// The default value, given as argument 2, converted to the output type. Without a default the
/// lookup fails.
fn default(p: &Prepared, out: Out) -> Option<Sample<'static>> {
    let d = match p.args.get(1)? {
        Arg::Int(v) => v.to_string(),
        Arg::Str(s) => s.clone(),
        Arg::Net(..) => return None,
    };
    match out {
        Out::Str | Out::Key => str_out(d.into_bytes()),
        Out::Int => int_out(d.parse().ok()?),
        Out::Ip => Some(Sample::Ip(d.parse().ok()?)),
    }
}
