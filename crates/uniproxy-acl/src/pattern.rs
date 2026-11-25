//! Pattern lists and matching methods (configuration.txt 7.1, flags of section 7.2 `acl` lines).
//!
//! A [`PatternSet`] is built once from the patterns of one `acl` line (or one `-f` file) and then
//! answers [`PatternSet::matches`] for every request. Matching never allocates for string
//! samples; only samples that must be converted to text (an int sample under `-m str`, say)
//! build a new buffer.
//!
//! Regexes use the `regex` crate, which runs in time linear in the input (no backtracking, so
//! `(a+)+$` cannot blow up). That is a deliberate difference from HAProxy's PCRE: patterns
//! that need look-around or backreferences are rejected at configuration time.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use regex::bytes::{RegexSet, RegexSetBuilder};

use crate::cast::cast;
use crate::sample::{Kind, Sample};

/// A matching method (`-m`). See 7.1 for the compatibility matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Found,
    Bool,
    Int,
    Ip,
    Bin,
    Len,
    Str,
    Sub,
    Reg,
    Beg,
    End,
    Dir,
    Dom,
}

impl Method {
    /// The name used after `-m`.
    pub fn from_name(name: &str) -> Option<Method> {
        Some(match name {
            "found" => Method::Found,
            "bool" => Method::Bool,
            "int" => Method::Int,
            "ip" => Method::Ip,
            "bin" => Method::Bin,
            "len" => Method::Len,
            "str" => Method::Str,
            "sub" => Method::Sub,
            "reg" => Method::Reg,
            "beg" => Method::Beg,
            "end" => Method::End,
            "dir" => Method::Dir,
            "dom" => Method::Dom,
            _ => return None,
        })
    }

    /// The default method for a sample type (the angle-bracketed cells of the 7.1 table).
    /// Binary samples have none and need `-m`.
    pub fn default_for(kind: Kind) -> Option<Method> {
        match kind {
            Kind::Bool => Some(Method::Bool),
            Kind::Int => Some(Method::Int),
            Kind::Ip => Some(Method::Ip),
            Kind::Str => Some(Method::Str),
            Kind::Bin => None,
        }
    }

    /// Whether the 7.1 compatibility table allows this method on a sample of `kind`.
    pub fn accepts(self, kind: Kind) -> bool {
        use Kind::*;
        match self {
            Method::Found | Method::Len => true,
            Method::Bool => matches!(kind, Bool | Int | Str),
            Method::Int => matches!(kind, Bool | Int | Ip | Str),
            Method::Ip => matches!(kind, Ip | Str | Bin),
            Method::Bin => matches!(kind, Str | Bin),
            Method::Str | Method::Sub | Method::Reg | Method::Beg | Method::End | Method::Dir
            | Method::Dom => true,
        }
    }
}

/// Integer comparison operators (7.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntOp {
    Eq,
    Ge,
    Gt,
    Le,
    Lt,
}

impl IntOp {
    pub fn from_name(name: &str) -> Option<IntOp> {
        Some(match name {
            "eq" => IntOp::Eq,
            "ge" => IntOp::Ge,
            "gt" => IntOp::Gt,
            "le" => IntOp::Le,
            "lt" => IntOp::Lt,
            _ => return None,
        })
    }
}

/// An inclusive integer range. Bounds are `i128` so that `gt i64::MAX` is representable as empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntRange {
    pub lo: i128,
    pub hi: i128,
}

impl IntRange {
    fn contains(self, v: i64) -> bool {
        let v = i128::from(v);
        self.lo <= v && v <= self.hi
    }
}

const I64_MIN: i128 = i64::MIN as i128;
const I64_MAX: i128 = i64::MAX as i128;

/// Parses one integer bound. `a.b` is the two-integer form of 7.1.2, encoded as HAProxy's
/// `pat_parse_dotted_ver` does: `(a << 16) + b` (so `3:3.1` covers 0x30000 through 0x30001,
/// the values `req.ssl_ver` returns for SSL 3.0 and TLS 1.0).
pub fn parse_int_bound(text: &str) -> Result<i128, String> {
    if let Some((major, minor)) = text.split_once('.') {
        let a: u8 = major
            .parse()
            .map_err(|_| format!("'{text}' is not a valid version number"))?;
        let b: u8 = minor
            .parse()
            .map_err(|_| format!("'{text}' is not a valid version number"))?;
        return Ok((i128::from(a) << 16) + i128::from(b));
    }
    text.parse::<i64>()
        .map(i128::from)
        .map_err(|_| format!("'{text}' is not an integer"))
}

/// Parses an integer pattern: `N`, `N:M`, `:M`, `N:`, or a single value with an operator.
///
/// When a bound is written as a decimal (`3.1`), a bare integer bound next to it is read as a
/// decimal too, so `3:3.1` means 3.0 through 3.1. This is the only reading under which the
/// documented SSL example (`req.ssl_ver 3:3.1`) selects SSLv3.
pub fn parse_int_pattern(text: &str, op: Option<IntOp>) -> Result<IntRange, String> {
    if let Some(op) = op {
        if text.contains(':') {
            return Err(format!("operator takes a single value, not the range '{text}'"));
        }
        let v = parse_int_bound(text)?;
        return Ok(match op {
            IntOp::Eq => IntRange { lo: v, hi: v },
            IntOp::Ge => IntRange { lo: v, hi: I64_MAX },
            IntOp::Gt => IntRange { lo: v + 1, hi: I64_MAX },
            IntOp::Le => IntRange { lo: I64_MIN, hi: v },
            IntOp::Lt => IntRange { lo: I64_MIN, hi: v - 1 },
        });
    }
    let decimal = text.contains('.');
    // A bare bound in a decimal range is major.0.
    let bound = |t: &str| -> Result<i128, String> {
        if decimal && !t.is_empty() && !t.contains('.') {
            Ok(parse_int_bound(t)? << 16)
        } else {
            parse_int_bound(t)
        }
    };
    match text.split_once(':') {
        None => {
            let v = parse_int_bound(text)?;
            Ok(IntRange { lo: v, hi: v })
        }
        Some((lo, hi)) => {
            let lo = if lo.is_empty() { I64_MIN } else { bound(lo)? };
            let hi = if hi.is_empty() { I64_MAX } else { bound(hi)? };
            if lo > hi {
                return Err(format!("empty integer range '{text}'"));
            }
            Ok(IntRange { lo, hi })
        }
    }
}

/// An IPv4 or IPv6 network. IPv4 addresses are kept in the low 32 bits of a 128-bit value
/// with `prefix` counted over the whole 128 bits (`96 + mask`), so one comparison serves both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpPat {
    bits: u128,
    prefix: u8,
    v4: bool,
}

fn mask128(prefix: u8) -> u128 {
    if prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(prefix)) }
}

/// The IPv4 address embedded in an IPv6 address, for the 2002:IPV4::, ::IPV4 and ::ffff:IPV4
/// forms of 7.1.6.
fn embedded_v4(a: u128) -> Option<u32> {
    if (a >> 112) == 0x2002 {
        Some(((a >> 80) & 0xffff_ffff) as u32)
    } else if (a >> 32) == 0 || (a >> 32) == 0xffff {
        Some(a as u32)
    } else {
        None
    }
}

impl IpPat {
    /// Parses `address[/mask]`. IPv4 may be abbreviated (`10.12/8` is `10.12.0.0/8`). Host names
    /// are never resolved; a name is an error.
    pub fn parse(text: &str) -> Result<IpPat, String> {
        let (addr, mask) = match text.split_once('/') {
            Some((a, m)) => (a, Some(m)),
            None => (text, None),
        };
        if addr.contains(':') {
            let ip: std::net::Ipv6Addr = addr
                .parse()
                .map_err(|_| format!("'{text}' is not an IPv6 address"))?;
            let prefix = parse_prefix(mask, 128)?;
            return Ok(IpPat {
                bits: u128::from(ip) & mask128(prefix),
                prefix,
                v4: false,
            });
        }
        let parts: Vec<&str> = addr.split('.').collect();
        let looks_numeric = parts.iter().all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()));
        if !looks_numeric || parts.len() > 4 {
            return Err(format!("'{text}' is not an IP address (host names are not resolved)"));
        }
        let mut octets = [0u8; 4];
        for (slot, part) in octets.iter_mut().zip(&parts) {
            *slot = part
                .parse()
                .map_err(|_| format!("'{text}' has an octet out of range"))?;
        }
        let prefix = parse_prefix(mask, 32)?;
        let raw = u32::from_be_bytes(octets);
        let net = raw & (u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0));
        Ok(IpPat {
            bits: u128::from(net),
            prefix: 96 + prefix,
            v4: true,
        })
    }

    /// Prefix length over the 128-bit representation: larger means more specific.
    pub fn specificity(&self) -> u8 {
        self.prefix
    }

    /// Whether `ip` falls inside this network, applying the IPv4/IPv6 mixing rules of 7.1.6.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.v4, ip) {
            (true, IpAddr::V4(a)) => {
                let s = u128::from(u32::from(a));
                (s ^ self.bits) & mask128(self.prefix) == 0
            }
            (true, IpAddr::V6(a)) => match embedded_v4(u128::from(a)) {
                Some(e) => {
                    let s = u128::from(e);
                    (s ^ self.bits) & mask128(self.prefix) == 0
                }
                None => false,
            },
            (false, IpAddr::V6(a)) => (u128::from(a) ^ self.bits) & mask128(self.prefix) == 0,
            (false, IpAddr::V4(a)) => {
                let mapped = (0xffffu128 << 32) | u128::from(u32::from(a));
                (mapped ^ self.bits) & mask128(self.prefix) == 0
            }
        }
    }
}

fn parse_prefix(mask: Option<&str>, max: u8) -> Result<u8, String> {
    match mask {
        None => Ok(max),
        Some(m) => {
            let p: u8 = m
                .parse()
                .map_err(|_| format!("'/{m}' is not a valid prefix length"))?;
            if p > max {
                return Err(format!("prefix length {p} exceeds {max}"));
            }
            Ok(p)
        }
    }
}

/// Decodes a hex block (`-m bin` patterns, 7.1.5).
pub fn parse_hex_block(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) {
        return Err(format!("binary pattern '{text}' has an odd number of hex digits"));
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let hi = hex_digit(pair[0]);
            let lo = hex_digit(pair[1]);
            match (hi, lo) {
                (Some(h), Some(l)) => Ok(h * 16 + l),
                _ => Err(format!("binary pattern '{text}' is not hexadecimal")),
            }
        })
        .collect()
}

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// ASCII-only case folding, as HAProxy's `-i` does.
#[inline]
fn fold(c: u8) -> u8 {
    c.to_ascii_lowercase()
}

/// FNV-1a over the ASCII-folded bytes: a hash that needs no allocation for folded lookups.
fn fnv1a_folded(text: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &c in text {
        h ^= u64::from(fold(c));
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Prefix/suffix trie over bytes, with an optional value per key. Lookups walk the text once.
#[derive(Debug, Clone)]
pub struct Trie<V> {
    nodes: Vec<TrieNode<V>>,
    fold: bool,
}

#[derive(Debug, Clone)]
struct TrieNode<V> {
    value: Option<V>,
    /// Children sorted by byte, so lookup is a binary search.
    children: Vec<(u8, u32)>,
}

impl<V> Trie<V> {
    /// An empty trie. With `fold` set, keys and lookups are compared ASCII-case-insensitively.
    pub fn new(fold: bool) -> Self {
        Trie {
            nodes: vec![TrieNode { value: None, children: Vec::new() }],
            fold,
        }
    }

    /// Inserts `key`. The first value stored for a key wins, which is the first-occurrence rule
    /// used for maps.
    pub fn insert(&mut self, key: &[u8], value: V) {
        let mut node = 0usize;
        for &raw in key {
            let c = if self.fold { fold(raw) } else { raw };
            let next = match self.nodes[node].children.binary_search_by_key(&c, |&(b, _)| b) {
                Ok(i) => self.nodes[node].children[i].1 as usize,
                Err(i) => {
                    let idx = self.nodes.len();
                    self.nodes.push(TrieNode { value: None, children: Vec::new() });
                    self.nodes[node].children.insert(i, (c, idx as u32));
                    idx
                }
            };
            node = next;
        }
        if self.nodes[node].value.is_none() {
            self.nodes[node].value = Some(value);
        }
    }

    /// The value of the longest stored key that is a prefix of `text`, if any.
    pub fn longest<I: Iterator<Item = u8>>(&self, text: I) -> Option<&V> {
        let mut node = 0usize;
        let mut best = self.nodes[0].value.as_ref();
        for raw in text {
            let c = if self.fold { fold(raw) } else { raw };
            match self.nodes[node].children.binary_search_by_key(&c, |&(b, _)| b) {
                Ok(i) => node = self.nodes[node].children[i].1 as usize,
                Err(_) => break,
            }
            if let Some(v) = self.nodes[node].value.as_ref() {
                best = Some(v);
            }
        }
        best
    }
}

/// Anchored string matcher for `beg` (prefix) and `end` (suffix). Short lists are scanned
/// linearly; past [`TRIE_THRESHOLD`] entries a trie answers in O(length of text).
#[derive(Debug, Clone, Default)]
struct Affix {
    linear_sens: Vec<Box<[u8]>>,
    linear_insens: Vec<Box<[u8]>>,
    trie_sens: Option<Trie<()>>,
    trie_insens: Option<Trie<()>>,
    reverse: bool,
}

/// Lists with more entries than this use a trie for prefix and suffix matching.
pub const TRIE_THRESHOLD: usize = 16;

impl Affix {
    fn build(items: Vec<(Vec<u8>, bool)>, reverse: bool) -> Affix {
        let mut out = Affix { reverse, ..Affix::default() };
        let sens: Vec<Vec<u8>> = items.iter().filter(|i| !i.1).map(|i| i.0.clone()).collect();
        let insens: Vec<Vec<u8>> = items.iter().filter(|i| i.1).map(|i| i.0.clone()).collect();
        if sens.len() > TRIE_THRESHOLD {
            let mut t = Trie::new(false);
            for p in &sens {
                push_reversed_if(&mut t, p, reverse, ());
            }
            out.trie_sens = Some(t);
        } else {
            out.linear_sens = sens.into_iter().map(Vec::into_boxed_slice).collect();
        }
        if insens.len() > TRIE_THRESHOLD {
            let mut t = Trie::new(true);
            for p in &insens {
                push_reversed_if(&mut t, p, reverse, ());
            }
            out.trie_insens = Some(t);
        } else {
            out.linear_insens = insens.into_iter().map(Vec::into_boxed_slice).collect();
        }
        out
    }

    fn is_empty(&self) -> bool {
        self.linear_sens.is_empty()
            && self.linear_insens.is_empty()
            && self.trie_sens.is_none()
            && self.trie_insens.is_none()
    }

    fn matches(&self, text: &[u8]) -> bool {
        if self.is_empty() {
            return false;
        }
        let anchored = |p: &[u8], icase: bool| -> bool {
            if p.len() > text.len() {
                return false;
            }
            let seg = if self.reverse {
                &text[text.len() - p.len()..]
            } else {
                &text[..p.len()]
            };
            if icase { seg.eq_ignore_ascii_case(p) } else { seg == p }
        };
        if self.linear_sens.iter().any(|p| anchored(p, false))
            || self.linear_insens.iter().any(|p| anchored(p, true))
        {
            return true;
        }
        let hit_sens = self.trie_sens.as_ref().is_some_and(|t| self.walk(t, text).is_some());
        let hit_insens = self.trie_insens.as_ref().is_some_and(|t| self.walk(t, text).is_some());
        hit_sens || hit_insens
    }

    fn walk<'t>(&self, t: &'t Trie<()>, text: &[u8]) -> Option<&'t ()> {
        if self.reverse {
            t.longest(text.iter().rev().copied())
        } else {
            t.longest(text.iter().copied())
        }
    }
}

/// Inserts `p` into `t`, reversed when `reverse` is set (for suffix matching).
fn push_reversed_if<V>(t: &mut Trie<V>, p: &[u8], reverse: bool, v: V) {
    if reverse {
        let rev: Vec<u8> = p.iter().rev().copied().collect();
        t.insert(&rev, v);
    } else {
        t.insert(p, v);
    }
}

/// Exact string matcher. Case-sensitive keys sit in a hash set; `-i` keys sit in a map from
/// the folded hash, so a folded lookup needs no allocation.
#[derive(Debug, Clone, Default)]
struct Exact {
    sens: HashSet<Box<[u8]>>,
    insens: HashMap<u64, Vec<Box<[u8]>>>,
}

impl Exact {
    fn insert(&mut self, p: &[u8], icase: bool) {
        if icase {
            let bucket = self.insens.entry(fnv1a_folded(p)).or_default();
            if !bucket.iter().any(|b| b.eq_ignore_ascii_case(p)) {
                bucket.push(p.into());
            }
        } else {
            self.sens.insert(p.into());
        }
    }

    fn matches(&self, text: &[u8]) -> bool {
        if self.sens.contains(text) {
            return true;
        }
        if self.insens.is_empty() {
            return false;
        }
        self.insens
            .get(&fnv1a_folded(text))
            .is_some_and(|b| b.iter().any(|p| p.eq_ignore_ascii_case(text)))
    }
}

/// A substring-like pattern with its case flag: used by `sub`, `dir` and `dom`.
#[derive(Debug, Clone)]
struct Item {
    bytes: Box<[u8]>,
    icase: bool,
}

fn eq_flag(a: &[u8], b: &[u8], icase: bool) -> bool {
    if icase { a.eq_ignore_ascii_case(b) } else { a == b }
}

/// Whether `pat` occurs in `text` on delimiter boundaries. A boundary is the start or end of
/// the text, a delimiter next to the match, or a delimiter at the pattern's own edge (so the
/// pattern `/png/logo` starts on a boundary by its own leading slash).
pub(crate) fn find_delimited(text: &[u8], pat: &[u8], icase: bool, is_delim: impl Fn(u8) -> bool) -> bool {
    if pat.is_empty() || pat.len() > text.len() {
        return false;
    }
    let pat_starts_delim = is_delim(pat[0]);
    let pat_ends_delim = is_delim(pat[pat.len() - 1]);
    (0..=text.len() - pat.len()).any(|i| {
        let end = i + pat.len();
        let left_ok = i == 0 || pat_starts_delim || is_delim(text[i - 1]);
        let right_ok = end == text.len() || pat_ends_delim || is_delim(text[end]);
        left_ok && right_ok && eq_flag(&text[i..end], pat, icase)
    })
}

fn contains_flag(text: &[u8], pat: &[u8], icase: bool) -> bool {
    if pat.is_empty() {
        return true;
    }
    if pat.len() > text.len() {
        return false;
    }
    text.windows(pat.len()).any(|w| eq_flag(w, pat, icase))
}

/// Accumulates the patterns of one list, then freezes them into a [`PatternSet`].
#[derive(Debug, Clone)]
pub struct PatternSetBuilder {
    method: Method,
    ints: Vec<IntRange>,
    ips: Vec<IpPat>,
    exact: Exact,
    beg: Vec<(Vec<u8>, bool)>,
    end: Vec<(Vec<u8>, bool)>,
    sub: Vec<Item>,
    dir: Vec<Item>,
    dom: Vec<Item>,
    reg_sens: Vec<String>,
    reg_insens: Vec<String>,
    bins: HashSet<Box<[u8]>>,
}

impl PatternSetBuilder {
    pub fn new(method: Method) -> Self {
        PatternSetBuilder {
            method,
            ints: Vec::new(),
            ips: Vec::new(),
            exact: Exact::default(),
            beg: Vec::new(),
            end: Vec::new(),
            sub: Vec::new(),
            dir: Vec::new(),
            dom: Vec::new(),
            reg_sens: Vec::new(),
            reg_insens: Vec::new(),
            bins: HashSet::new(),
        }
    }

    /// Adds one pattern. `icase` is the `-i` state at this point of the line. `op` is an integer
    /// operator (only meaningful for the int and len methods).
    ///
    /// `bool` and `found` take no pattern, so anything pushed for them is ignored.
    pub fn push(&mut self, text: &str, icase: bool, op: Option<IntOp>) -> Result<(), String> {
        match self.method {
            Method::Found | Method::Bool => {}
            Method::Int | Method::Len => self.ints.push(parse_int_pattern(text, op)?),
            _ if op.is_some() => {
                return Err(format!("operator is only valid with -m int or len, not '{text}'"));
            }
            Method::Ip => self.ips.push(IpPat::parse(text)?),
            Method::Bin => {
                self.bins.insert(parse_hex_block(text)?.into_boxed_slice());
            }
            Method::Str => self.exact.insert(text.as_bytes(), icase),
            Method::Beg => self.beg.push((text.as_bytes().to_vec(), icase)),
            Method::End => self.end.push((text.as_bytes().to_vec(), icase)),
            Method::Sub => self.sub.push(Item { bytes: text.as_bytes().into(), icase }),
            Method::Dir => self.dir.push(Item { bytes: text.as_bytes().into(), icase }),
            Method::Dom => {
                // Leading and trailing delimiters of a domain pattern are ignored (7.1.3).
                let trimmed = text.trim_matches(|c| matches!(c, '.' | ':' | '/' | '?'));
                self.dom.push(Item { bytes: trimmed.as_bytes().into(), icase });
            }
            Method::Reg => {
                regex::bytes::RegexBuilder::new(text)
                    .case_insensitive(icase)
                    .build()
                    .map_err(|e| format!("invalid regex '{text}': {e}"))?;
                if icase {
                    self.reg_insens.push(text.to_owned());
                } else {
                    self.reg_sens.push(text.to_owned());
                }
            }
        }
        Ok(())
    }

    /// Freezes the list. Fails only if the regex set cannot be built.
    pub fn build(self) -> Result<PatternSet, String> {
        let regs = RegexSets {
            sens: build_regex_set(&self.reg_sens, false)?,
            insens: build_regex_set(&self.reg_insens, true)?,
        };
        Ok(PatternSet {
            method: self.method,
            ints: self.ints,
            ips: self.ips,
            exact: self.exact,
            beg: Affix::build(self.beg, false),
            end: Affix::build(self.end, true),
            sub: self.sub,
            dir: self.dir,
            dom: self.dom,
            regs,
            bins: self.bins,
        })
    }
}

fn build_regex_set(pats: &[String], icase: bool) -> Result<Option<RegexSet>, String> {
    if pats.is_empty() {
        return Ok(None);
    }
    RegexSetBuilder::new(pats)
        .case_insensitive(icase)
        .build()
        .map(Some)
        .map_err(|e| format!("invalid regex set: {e}"))
}

#[derive(Debug, Clone, Default)]
struct RegexSets {
    sens: Option<RegexSet>,
    insens: Option<RegexSet>,
}

impl RegexSets {
    fn is_match(&self, text: &[u8]) -> bool {
        self.sens.as_ref().is_some_and(|s| s.is_match(text))
            || self.insens.as_ref().is_some_and(|s| s.is_match(text))
    }
}

/// A frozen list of patterns with one matching method.
#[derive(Debug, Clone)]
pub struct PatternSet {
    method: Method,
    ints: Vec<IntRange>,
    ips: Vec<IpPat>,
    exact: Exact,
    beg: Affix,
    end: Affix,
    sub: Vec<Item>,
    dir: Vec<Item>,
    dom: Vec<Item>,
    regs: RegexSets,
    bins: HashSet<Box<[u8]>>,
}

impl PatternSet {
    pub fn method(&self) -> Method {
        self.method
    }

    /// Whether `sample` matches any pattern of the list. A sample that cannot be cast to what the
    /// method needs does not match.
    pub fn matches(&self, sample: Sample<'_>) -> bool {
        match self.method {
            Method::Found => true,
            Method::Bool => matches!(cast(sample, Kind::Bool), Some(Sample::Bool(true))),
            Method::Int => match cast(sample, Kind::Int) {
                Some(Sample::Int(v)) => self.ints.iter().any(|r| r.contains(v)),
                _ => false,
            },
            Method::Ip => match cast(sample, Kind::Ip) {
                Some(Sample::Ip(ip)) => self.ips.iter().any(|p| p.contains(ip)),
                _ => false,
            },
            Method::Len => {
                let len = match &sample {
                    Sample::Str(s) | Sample::Bin(s) => s.len(),
                    _ => match cast(sample.clone(), Kind::Str) {
                        Some(Sample::Str(s)) => s.len(),
                        _ => return false,
                    },
                };
                let len = i64::try_from(len).unwrap_or(i64::MAX);
                self.ints.iter().any(|r| r.contains(len))
            }
            Method::Bin => match sample {
                Sample::Bin(b) | Sample::Str(b) => self.bins.contains(&*b),
                other => match cast(other, Kind::Str) {
                    Some(Sample::Str(s)) => self.bins.contains(&*s),
                    _ => false,
                },
            },
            _ => match text_of(sample) {
                Some(text) => self.matches_text(&text),
                None => false,
            },
        }
    }

    /// Matches a string method against bytes. Used directly by map lookups.
    fn matches_text(&self, text: &[u8]) -> bool {
        match self.method {
            Method::Str => self.exact.matches(text),
            Method::Beg => self.beg.matches(text),
            Method::End => self.end.matches(text),
            Method::Sub => self.sub.iter().any(|i| contains_flag(text, &i.bytes, i.icase)),
            Method::Dir => self.dir.iter().any(|i| {
                find_delimited(text, &i.bytes, i.icase, |c| c == b'/')
            }),
            Method::Dom => self.dom.iter().any(|i| {
                find_delimited(text, &i.bytes, i.icase, |c| matches!(c, b'.' | b':' | b'/' | b'?'))
            }),
            Method::Reg => self.regs.is_match(text),
            _ => false,
        }
    }
}

/// The text a string method sees: the sample's bytes, cut at the first NUL for binary
/// samples (7.1.3, "the comparison stops at the occurrence of the first null byte"). Other
/// types are rendered as text first.
fn text_of(sample: Sample<'_>) -> Option<Cow<'_, [u8]>> {
    match sample {
        Sample::Str(s) => Some(s),
        Sample::Bin(b) => {
            let cut = b.iter().position(|&c| c == 0).unwrap_or(b.len());
            Some(match b {
                Cow::Borrowed(x) => Cow::Borrowed(&x[..cut]),
                Cow::Owned(mut v) => {
                    v.truncate(cut);
                    Cow::Owned(v)
                }
            })
        }
        other => match cast(other, Kind::Str) {
            Some(Sample::Str(s)) => Some(s),
            _ => None,
        },
    }
}
