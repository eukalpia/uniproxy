//! `filter-config`, `filter-enable`, `filter-disable` and `filter-sequence`: which filters of a section
//! work, once all of its lines have been read. (What a filter does is read in `bandwidth` and `spoe`.)

use std::borrow::Cow;
use std::collections::HashMap;

use super::compression::Direction;
use super::{Ctx, Proxy};
use crate::lexer::Word;
use crate::sections::Directive;

/// A class of filters, and the id of one of them.
type Name = (String, Option<String>);

/// The filters that are declared and stay off, apart from those that `bandwidth` and `spoe` read.
#[derive(Debug, Clone, Default)]
pub struct Switches(HashMap<Name, bool>);

/// What stands in `filter-config`: the filter, and whether the line itself switches it on.
fn declared(d: &Directive) -> Option<(Name, bool)> {
    let [kw, class, rest @ ..] = &d.words[..] else { return None };
    if !kw.is("filter-config") {
        return None;
    }
    let (id, rest) = match rest {
        [word, id, rest @ ..] if word.is("id") => (Some(id.text.clone()), rest),
        _ => (None, rest),
    };
    Some(((class.text.clone(), id), rest.first().is_some_and(|w| w.is("enabled"))))
}

/// `CLASS[/ID]`
fn named(word: &Word) -> Name {
    word.text.split_once('/').map_or_else(|| (word.text.clone(), None), |(class, id)| (class.to_owned(), Some(id.to_owned())))
}

/// The lines of a section with every `filter-config` as it is in the end: replaced ones are gone, and
/// `enabled` stands where `filter-enable` and `filter-disable` have left it. `body[..own_from]` is
/// inherited.
pub(super) fn settle<'d>(p: &mut Proxy, body: &[&'d Directive], own_from: usize, cx: &mut Ctx<'_>) -> Vec<Cow<'d, Directive>> {
    if !body.iter().any(|d| d.words[0].text.starts_with("filter-")) {
        return body.iter().map(|d| Cow::Borrowed(*d)).collect();
    }
    let mut on: HashMap<Name, bool> = HashMap::new();
    let mut last: HashMap<Name, usize> = HashMap::new();
    for (i, d) in body.iter().enumerate() {
        let Some((name, enabled)) = declared(d) else { continue };
        on.insert(name.clone(), enabled);
        // One of the section itself takes the place of the inherited one.
        last.insert(name, i);
    }
    // An instance may be declared below the line that switches it: these come after all of them.
    for d in body.iter().filter(|d| d.words[0].is("filter-enable") || d.words[0].is("filter-disable")) {
        let enable = d.words[0].is("filter-enable");
        if d.words.len() < 2 {
            cx.diags.error(d.line, format!("{}: нужен КЛАСС[/ID]", d.words[0].text));
        }
        for word in &d.words[1..] {
            let (class, id) = named(word);
            let mut found = false;
            for (name, state) in on.iter_mut().filter(|(name, _)| name.0 == class && (id.is_none() || name.1 == id)) {
                _ = name;
                (*state, found) = (enable, true);
            }
            if !found {
                cx.diags.error(d.line, format!("{}: нет filter-config для \"{}\"", d.words[0].text, word.text));
            }
        }
    }
    let lines = body.iter().enumerate().filter_map(|(i, d)| {
        let Some((name, enabled)) = declared(d) else { return Some(Cow::Borrowed(*d)) };
        let replaced = i < own_from && last[&name] >= own_from;
        let wanted = on[&name];
        if replaced {
            return None;
        }
        if wanted == enabled {
            return Some(Cow::Borrowed(*d));
        }
        let at = if name.1.is_some() { 4 } else { 2 };
        let mut words = d.words.clone();
        if wanted {
            let end = words[at - 1].end;
            words.insert(at, Word { text: "enabled".into(), start: end, end });
        } else {
            words.remove(at);
        }
        Some(Cow::Owned(Directive { words, ..(*d).clone() }))
    });
    let lines = lines.collect();
    p.filters = Switches(on);
    lines
}

/// Carries out what the switches say of compression, decompression and the cache, which have lines of
/// their own.
pub(super) fn apply(p: &mut Proxy) {
    let Switches(on) = std::mem::take(&mut p.filters);
    let of = |class: &str| on.get(&(class.to_owned(), None)).copied();
    // Declared here, a filter is not there of itself any more. Each says its direction.
    let (req, res) = (of("http-comp-req"), of("http-comp-res"));
    if req.is_some() || res.is_some() {
        let said = p.compress.direction.map_or(Direction::Response, |(d, _)| d);
        let wants = (
            req.unwrap_or(matches!(said, Direction::Request | Direction::Both)),
            res.unwrap_or(matches!(said, Direction::Response | Direction::Both)),
        );
        let line = p.compress.direction.map_or(p.line, |(_, line)| line);
        p.compress.direction = match wants {
            (true, true) => Some((Direction::Both, line)),
            (true, false) => Some((Direction::Request, line)),
            (false, true) => Some((Direction::Response, line)),
            (false, false) => {
                (p.compress, p.compress_algos, p.compress_types) = Default::default();
                None
            }
        };
    }
    if of("decomp-req") == Some(false) {
        (p.decompression.algo_req, p.decompression.mode_req) = (None, None);
    }
    if of("decomp-res") == Some(false) {
        (p.decompression.algo_res, p.decompression.mode_res) = (None, None);
    }
    p.cache_refs.retain(|cache| on.get(&("cache-store".to_owned(), Some(cache.name.clone()))) != Some(&false));
}

/// Where a filter of UniProxy stands on the way of a request, and of a response. The order is fixed.
fn place(class: &str, response: bool) -> Option<u8> {
    Some(match (class, response) {
        // The rules come first, and agents are asked by them.
        ("spoe", _) | ("fcgi", _) => 0,
        ("decomp-req", false) | ("decomp-res", true) => 1,
        // Whether the cache keeps a response before or after it is compressed nobody can see.
        ("cache-store", true) | ("http-comp-req", false) | ("http-comp-res", true) => 2,
        ("bwlim-in", false) | ("bwlim-out", true) => 3,
        _ => return None,
    })
}

/// `filter-sequence request|response|global INSTANCE:before(ENTITY) ...`: nothing to do when it is our
/// order anyway.
pub(super) fn sequence(args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let Some((side, moves)) = args.split_first().filter(|(_, moves)| !moves.is_empty()) else {
        return cx.diags.error(line, "filter-sequence: нужно global, request или response и КЛАСС[/ID]:before(КЛАСС[/ID])");
    };
    let response = match side.text.as_str() {
        // The order in which they are set up: nobody can see that.
        "global" => return,
        "request" => false,
        "response" => true,
        other => return cx.diags.error(line, format!("filter-sequence: \"{other}\": нужно global, request или response")),
    };
    for word in moves {
        let parsed = word.text.split_once(':').and_then(|(what, how)| {
            let (how, of) = how.strip_suffix(')')?.split_once('(')?;
            Some((what, how, of)).filter(|_| matches!(how, "before" | "after"))
        });
        let Some((what, how, of)) = parsed else {
            cx.diags.error(line, format!("filter-sequence: \"{}\": нужно КЛАСС[/ID]:before(КЛАСС[/ID]) или :after(...)", word.text));
            continue;
        };
        let class = |name: &str| name.split('/').next().unwrap_or(name).to_owned();
        let as_here = match (place(&class(what), response), place(&class(of), response)) {
            (Some(a), Some(b)) => if how == "before" { a <= b } else { a >= b },
            _ => false,
        };
        if !as_here {
            cx.diags.warn(line, format!("filter-sequence: \"{}\" не переносится: порядок фильтров у UniProxy постоянный, и он другой", word.text));
        }
    }
}
