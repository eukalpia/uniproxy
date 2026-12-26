//! How the entry for a value is found, for each matching method. An index is changed one entry
//! at a time: a rule may do so for every request.
//!
//! The number of entries does not matter to the methods `str`, `bin`, `int`, `ip`, `beg` and
//! `end`. The others look at the entries one after another, as HAProxy does.

use std::collections::HashMap;
use std::net::IpAddr;

use regex::bytes::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};

use crate::pattern::{IntOp, IntRange, IpPat, Method, find_delimited, parse_hex_block, parse_int_pattern};

/// Where an entry is, and its age: the oldest one counts when a key is there twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct At {
    pub seq: u64,
    pub slot: u32,
}

/// The entries of one key, the oldest first. Nearly always it is one.
#[derive(Debug, Clone)]
pub(super) enum Slots {
    One(At),
    Many(Vec<At>),
}

impl Slots {
    pub(super) fn all(&self) -> &[At] {
        match self {
            Slots::One(at) => std::slice::from_ref(at),
            Slots::Many(v) => v,
        }
    }

    fn first(&self) -> Option<At> {
        self.all().first().copied()
    }

    fn push(&mut self, at: At) {
        match self {
            Slots::One(one) => *self = Slots::Many(vec![*one, at]),
            Slots::Many(v) => v.push(at),
        }
    }
}

/// Entries by key.
#[derive(Debug)]
pub(super) struct Table<K>(HashMap<K, Slots>);

impl<K> Default for Table<K> {
    fn default() -> Self {
        Table(HashMap::new())
    }
}

impl<K: std::hash::Hash + Eq> Table<K> {
    pub(super) fn add(&mut self, key: K, at: At) {
        match self.0.entry(key) {
            std::collections::hash_map::Entry::Occupied(mut e) => e.get_mut().push(at),
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(Slots::One(at));
            }
        }
    }

    pub(super) fn get<Q: std::hash::Hash + Eq + ?Sized>(&self, key: &Q) -> Option<&Slots>
    where
        K: std::borrow::Borrow<Q>,
    {
        self.0.get(key)
    }

    pub(super) fn remove<Q: std::hash::Hash + Eq + ?Sized>(&mut self, key: &Q, at: At)
    where
        K: std::borrow::Borrow<Q>,
    {
        let empty = match self.0.get_mut(key) {
            Some(Slots::One(one)) => *one == at,
            Some(Slots::Many(v)) => {
                v.retain(|a| *a != at);
                v.is_empty()
            }
            None => false,
        };
        if empty {
            self.0.remove(key);
        }
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Tables for keys of different lengths, the longest first: the most specific entry wins.
#[derive(Debug)]
pub(super) struct ByLength<K>(Vec<(usize, Table<K>)>);

impl<K: std::hash::Hash + Eq> ByLength<K> {
    fn add(&mut self, len: usize, key: K, at: At) {
        let i = match self.0.binary_search_by(|(l, _)| len.cmp(l)) {
            Ok(i) => i,
            Err(i) => {
                self.0.insert(i, (len, Table::default()));
                i
            }
        };
        self.0[i].1.add(key, at);
    }

    fn remove<Q: std::hash::Hash + Eq + ?Sized>(&mut self, len: usize, key: &Q, at: At)
    where
        K: std::borrow::Borrow<Q>,
    {
        if let Ok(i) = self.0.binary_search_by(|(l, _)| len.cmp(l)) {
            self.0[i].1.remove(key, at);
            if self.0[i].1.is_empty() {
                self.0.remove(i);
            }
        }
    }
}

/// One way in which a list is matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Way {
    pub method: Method,
    /// `-i`.
    pub icase: bool,
    /// `gt`, `le` and so on, in front of the patterns.
    pub op: Option<IntOp>,
}

/// What is looked for.
#[derive(Debug, Clone, Copy)]
pub enum Probe<'a> {
    Text(&'a [u8]),
    Int(i64),
    Ip(IpAddr),
}

/// A key as an index needs it. Made before the list is locked: a key that is no pattern is
/// found then, and compiling a regex takes time.
#[derive(Debug)]
pub(super) enum Parsed {
    /// The key as it is.
    Same,
    Bytes(Box<[u8]>),
    Range(IntRange),
    Net(IpPat),
    Regex(Regex),
}

fn text(key: &[u8]) -> Result<&str, String> {
    std::str::from_utf8(key).map_err(|_| format!("'{}' is not valid UTF-8", key.escape_ascii()))
}

fn fold(key: &[u8]) -> Box<[u8]> {
    key.to_ascii_lowercase().into_boxed_slice()
}

/// Calls `f` with the text in lower case.
fn folded<R>(text: &[u8], f: impl FnOnce(&[u8]) -> R) -> R {
    let mut buf = [0u8; 256];
    match buf.get_mut(..text.len()) {
        Some(b) => {
            b.copy_from_slice(text);
            b.make_ascii_lowercase();
            f(b)
        }
        None => f(&text.to_ascii_lowercase()),
    }
}

impl Way {
    /// Whether the number of entries does not matter for finding one.
    pub fn is_indexed(self) -> bool {
        !matches!(self.method, Method::Sub | Method::Dir | Method::Dom | Method::Reg)
    }

    pub(super) fn parse(self, key: &[u8]) -> Result<Parsed, String> {
        if self.op.is_some() && !matches!(self.method, Method::Int | Method::Len) {
            return Err("an operator is only valid with -m int or len".into());
        }
        Ok(match self.method {
            Method::Found | Method::Bool => Parsed::Same,
            Method::Str if !self.icase => Parsed::Same,
            Method::Int | Method::Len => Parsed::Range(parse_int_pattern(text(key)?, self.op)?),
            Method::Ip => Parsed::Net(IpPat::parse(text(key)?)?),
            Method::Bin => Parsed::Bytes(parse_hex_block(text(key)?)?.into()),
            Method::Reg => {
                let source = text(key)?;
                let regex = RegexBuilder::new(source).case_insensitive(self.icase).build();
                Parsed::Regex(regex.map_err(|e| format!("invalid regex '{source}': {e}"))?)
            }
            Method::Str | Method::Beg | Method::End | Method::Sub | Method::Dir | Method::Dom => {
                let delimiter = |c: &u8| matches!(c, b'.' | b':' | b'/' | b'?');
                let key = match self.method {
                    // The delimiters around a domain are ignored (7.1.3).
                    Method::Dom => {
                        let start = key.iter().position(|c| !delimiter(c)).unwrap_or(key.len());
                        let end = key.iter().rposition(|c| !delimiter(c)).map_or(start, |i| i + 1);
                        &key[start..end]
                    }
                    _ => key,
                };
                Parsed::Bytes(if self.icase { fold(key) } else { key.into() })
            }
        })
    }

    pub(super) fn index(self) -> Index {
        let fold = self.icase;
        match self.method {
            Method::Found | Method::Bool => Index::Exact,
            Method::Str if !fold => Index::Exact,
            Method::Str => Index::Folded(Table::default()),
            Method::Bin => Index::Bytes(Table::default()),
            Method::Int | Method::Len => Index::Ints { single: Table::default(), ranges: Vec::new() },
            Method::Ip => Index::Nets { v4: ByLength(Vec::new()), v6: ByLength(Vec::new()) },
            Method::Beg => Index::Affix { keys: ByLength(Vec::new()), end: false, fold },
            Method::End => Index::Affix { keys: ByLength(Vec::new()), end: true, fold },
            Method::Sub | Method::Dir | Method::Dom => Index::Scan { method: self.method, keys: Vec::new(), fold },
            Method::Reg => Index::Regex { keys: Vec::new(), together: None, fold },
        }
    }
}

#[derive(Debug)]
pub(super) enum Index {
    /// The key itself: the table that every list has answers.
    Exact,
    Folded(Table<Box<[u8]>>),
    Bytes(Table<Box<[u8]>>),
    Ints { single: Table<i64>, ranges: Vec<(At, IntRange)> },
    Nets { v4: ByLength<u128>, v6: ByLength<u128> },
    Affix { keys: ByLength<Box<[u8]>>, end: bool, fold: bool },
    Scan { method: Method, keys: Vec<(At, Box<[u8]>)>, fold: bool },
    /// `together`: all of them in one automaton, for a list that is as it was loaded.
    Regex { keys: Vec<(At, Regex)>, together: Option<RegexSet>, fold: bool },
}

/// Drops `at` from entries that are in the order of their age.
fn drop_at<T>(entries: &mut Vec<(At, T)>, at: At) {
    if let Ok(i) = entries.binary_search_by_key(&at.seq, |(a, _)| a.seq) {
        entries.remove(i);
    }
}

impl Index {
    pub(super) fn add(&mut self, key: Parsed, at: At) {
        match (self, key) {
            (Index::Folded(t) | Index::Bytes(t), Parsed::Bytes(b)) => t.add(b, at),
            (Index::Ints { single, ranges }, Parsed::Range(r)) => match r.single() {
                Some(v) => single.add(v, at),
                None => ranges.push((at, r)),
            },
            (Index::Nets { v4, v6 }, Parsed::Net(n)) => {
                let table = if n.is_v4() { v4 } else { v6 };
                table.add(usize::from(n.specificity()), n.bits(), at);
            }
            (Index::Affix { keys, .. }, Parsed::Bytes(b)) => keys.add(b.len(), b, at),
            (Index::Scan { keys, .. }, Parsed::Bytes(b)) => keys.push((at, b)),
            (Index::Regex { keys, together, .. }, Parsed::Regex(r)) => {
                *together = None;
                keys.push((at, r));
            }
            _ => {}
        }
    }

    /// `key` is what the entry was added with.
    pub(super) fn remove(&mut self, way: Way, key: &[u8], at: At) {
        match self {
            Index::Exact => {}
            Index::Scan { keys, .. } => drop_at(keys, at),
            Index::Regex { keys, together, .. } => {
                *together = None;
                drop_at(keys, at);
            }
            _ => match (self, way.parse(key)) {
                (Index::Folded(t) | Index::Bytes(t), Ok(Parsed::Bytes(b))) => t.remove(&*b, at),
                (Index::Ints { single, ranges }, Ok(Parsed::Range(r))) => match r.single() {
                    Some(v) => single.remove(&v, at),
                    None => drop_at(ranges, at),
                },
                (Index::Nets { v4, v6 }, Ok(Parsed::Net(n))) => {
                    let table = if n.is_v4() { v4 } else { v6 };
                    table.remove(usize::from(n.specificity()), &n.bits(), at);
                }
                (Index::Affix { keys, .. }, Ok(Parsed::Bytes(b))) => keys.remove(b.len(), &*b, at),
                _ => {}
            },
        }
    }

    /// How many regular expressions the index holds.
    pub(super) fn regexes(&self) -> usize {
        match self {
            Index::Regex { keys, .. } => keys.len(),
            _ => 0,
        }
    }

    /// To be called when a list has been loaded.
    pub(super) fn loaded(&mut self) {
        if let Index::Regex { keys, together, fold } = self
            && keys.len() > 1
        {
            // Too large for one automaton: they are tried one after another.
            *together = RegexSetBuilder::new(keys.iter().map(|(_, r)| r.as_str())).case_insensitive(*fold).build().ok();
        }
    }

    /// The entry for `probe`: the most specific one for `beg`, `end` and `ip`, else the oldest.
    /// `exact` has the keys as they are.
    pub(super) fn find(&self, probe: Probe<'_>, exact: &Table<std::sync::Arc<[u8]>>) -> Option<At> {
        match (self, probe) {
            (Index::Exact, Probe::Text(t)) => exact.get(t)?.first(),
            (Index::Folded(table), Probe::Text(t)) => folded(t, |t| table.get(t)?.first()),
            (Index::Bytes(table), Probe::Text(t)) => table.get(t)?.first(),
            (Index::Ints { single, ranges }, Probe::Int(v)) => {
                let one = single.get(&v).and_then(Slots::first);
                let range = ranges.iter().find(|(_, r)| r.contains(v)).map(|(at, _)| *at);
                one.into_iter().chain(range).min_by_key(|at| at.seq)
            }
            (Index::Nets { v4, v6 }, Probe::Ip(ip)) => {
                let (as_v4, as_v6) = IpPat::forms(ip);
                let find = |tables: &ByLength<u128>, bits: u128| {
                    tables.0.iter().find_map(|(len, t)| {
                        let net = bits & IpPat::mask(*len as u8);
                        t.get(&net).and_then(Slots::first).map(|at| (*len, at))
                    })
                };
                let four = as_v4.and_then(|bits| find(v4, bits)).map(|(len, at)| {
                    // For 6to4 (`2002:IPV4::`), an IPv4 /p constrains 16 + p bits, not 96 + p.
                    let effective = if IpPat::is_6to4(ip) { len.saturating_sub(80) } else { len };
                    (effective, at)
                });
                let six = as_v6.and_then(|bits| find(v6, bits));
                four.into_iter().chain(six).max_by_key(|(len, at)| (*len, std::cmp::Reverse(at.seq))).map(|(_, at)| at)
            }
            (Index::Affix { keys, end, fold }, Probe::Text(t)) => {
                let find = |t: &[u8]| {
                    keys.0.iter().filter(|(len, _)| *len <= t.len()).find_map(|(len, table)| {
                        let part = if *end { &t[t.len() - len..] } else { &t[..*len] };
                        table.get(part)?.first()
                    })
                };
                if *fold { folded(t, find) } else { find(t) }
            }
            (Index::Scan { method, keys, fold }, Probe::Text(t)) => {
                let find = |t: &[u8]| {
                    let hit = |key: &[u8]| match method {
                        Method::Dir => find_delimited(t, key, false, |c| c == b'/'),
                        Method::Dom => find_delimited(t, key, false, |c| matches!(c, b'.' | b':' | b'/' | b'?')),
                        _ => memchr::memmem::find(t, key).is_some(),
                    };
                    keys.iter().find(|(_, k)| hit(k)).map(|(at, _)| *at)
                };
                if *fold { folded(t, find) } else { find(t) }
            }
            (Index::Regex { .. }, Probe::Text(t)) => self.regex_hit(t).map(|(at, _)| at),
            _ => None,
        }
    }

    /// The first regex of a regex index that matches `t`, with its entry.
    pub(super) fn regex_hit(&self, t: &[u8]) -> Option<(At, &Regex)> {
        let Index::Regex { keys, together, .. } = self else { return None };
        let i = match together {
            Some(set) => set.matches(t).iter().next()?,
            None => keys.iter().position(|(_, r)| r.is_match(t))?,
        };
        keys.get(i).map(|(at, r)| (*at, r))
    }
}
