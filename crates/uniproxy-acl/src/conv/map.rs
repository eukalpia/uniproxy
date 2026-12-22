//! Map converters (`map_*`): file loading, lookup by matching method and output type.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use regex::bytes::Regex;

use super::{Data, PrepEnv, Prepared, Scratch, bytes_of, int_of, int_out, str_out};

use crate::cast::cast;
use crate::ctx::Ctx;
use crate::pattern::{IpPat, Trie, find_delimited};
use crate::sample::{Arg, Kind, Sample};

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
pub(super) fn prep_map_named(name: &str, args: &[Arg], env: &PrepEnv) -> Result<Data, String> {
    let (kind, out) = map_spec(name).ok_or_else(|| format!("unknown map converter '{name}'"))?;
    let file = match args.first() {
        Some(Arg::Str(n)) => n.clone(),
        _ => return Err("expects a map file name".into()),
    };
    let table = load_map_file(&file, kind, env)?;
    Ok(Data::Map { table: Arc::new(table), out })
}

pub(super) fn c_map<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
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
