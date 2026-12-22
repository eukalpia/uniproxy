//! String matchers for `str`, `beg`, `end`, `sub`, `dir` and `dom`: exact sets, prefix and suffix
//! tries, and delimiter-aware substring search.

use std::collections::{HashMap, HashSet};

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
pub(super) struct Affix {
    linear_sens: Vec<Box<[u8]>>,
    linear_insens: Vec<Box<[u8]>>,
    trie_sens: Option<Trie<()>>,
    trie_insens: Option<Trie<()>>,
    reverse: bool,
}

/// Lists with more entries than this use a trie for prefix and suffix matching.
pub const TRIE_THRESHOLD: usize = 16;

impl Affix {
    pub(super) fn build(items: Vec<(Vec<u8>, bool)>, reverse: bool) -> Affix {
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

    pub(super) fn matches(&self, text: &[u8]) -> bool {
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
pub(super) struct Exact {
    sens: HashSet<Box<[u8]>>,
    insens: HashMap<u64, Vec<Box<[u8]>>>,
}

impl Exact {
    pub(super) fn insert(&mut self, p: &[u8], icase: bool) {
        if icase {
            let bucket = self.insens.entry(fnv1a_folded(p)).or_default();
            if !bucket.iter().any(|b| b.eq_ignore_ascii_case(p)) {
                bucket.push(p.into());
            }
        } else {
            self.sens.insert(p.into());
        }
    }

    pub(super) fn matches(&self, text: &[u8]) -> bool {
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
pub(super) struct Item {
    pub(super) bytes: Box<[u8]>,
    pub(super) icase: bool,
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

pub(super) fn contains_flag(text: &[u8], pat: &[u8], icase: bool) -> bool {
    if pat.is_empty() {
        return true;
    }
    if pat.len() > text.len() {
        return false;
    }
    text.windows(pat.len()).any(|w| eq_flag(w, pat, icase))
}
