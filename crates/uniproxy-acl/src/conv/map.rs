//! Map converters (`map_*`, 7.3.1): the matching method and the output type are in the name.

use std::sync::Arc;

use super::{Data, PrepEnv, Prepared, Scratch, bytes_of, int_out, str_out};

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
}

/// What a map lookup returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Out {
    Str,
    Int,
    Ip,
    Key,
}

/// The matching method and output type of a map converter name: `map` is `map_str`, `map_<m>`
/// outputs strings, and `map_<m>_<o>` outputs `o` (`str`, `int`, `ip` or `key`).
fn spec(name: &str) -> Option<(Method, Out)> {
    let rest = name.strip_prefix("map")?;
    let rest = if rest.is_empty() { "str" } else { rest.strip_prefix('_')? };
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
    Some((method, out))
}

/// Preparation of every map converter: the file name is argument 1, the default is argument 2.
pub(super) fn prep_map_named(name: &str, args: &[Arg], env: &PrepEnv) -> Result<Data, String> {
    let (method, out) = spec(name).ok_or_else(|| format!("unknown map converter '{name}'"))?;
    let Some(Arg::Str(file)) = args.first() else { return Err("expects a map file name".into()) };
    let list = env.list(file, Columns::KeyAndValue)?;
    let way = list.way(Way { method, icase: false, op: None })?;
    Ok(Data::Map(Arc::new(Lookup { list, way, method, out })))
}

pub(super) fn c_map<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Map(map) = &p.data else { return None };
    let find = |probe: Probe<'_>| map.list.find(map.way, probe, |e| result(e, map.out));
    let found = match map.method {
        Method::Int | Method::Ip => probe(map.method, s, find)?,
        _ => find(Probe::Text(&bytes_of(s)?)),
    };
    // An entry whose value is not of the output type is no reason for the default.
    found.unwrap_or_else(|| default(p, map.out))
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
