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
use std::collections::HashSet;

use regex::bytes::{RegexSet, RegexSetBuilder};

use crate::cast::cast;
use crate::sample::{Kind, Sample};

mod int;
mod ip;
mod text;

pub use int::{IntOp, IntRange, parse_int_bound, parse_int_pattern};
pub use ip::IpPat;
pub use text::{TRIE_THRESHOLD, Trie};
pub(crate) use text::find_delimited;
use text::{Affix, Exact, Item, contains_flag};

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
