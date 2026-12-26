//! String converters: case, length, trimming, concatenation, comparison, fields, regsub,
//! `language` and `nbsrv`.

use std::borrow::Cow;
use std::fmt::Write as _;

use super::int::bool_out;
use super::{Data, MAX_RESULT, PrepEnv, Prepared, Scratch, arg_literal, bytes_of, int_operand, int_out, literal_arg, str_out};

use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

// ---------------------------------------------------------------------------------------------
// String converters.
// ---------------------------------------------------------------------------------------------

pub(super) fn c_lower<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    str_out(bytes_of(s)?.to_ascii_lowercase())
}

pub(super) fn c_upper<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    str_out(bytes_of(s)?.to_ascii_uppercase())
}

pub(super) fn c_length<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(i64::try_from(bytes_of(s)?.len()).ok()?)
}

pub(super) fn c_reverse<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let mut v = bytes_of(s)?.into_owned();
    v.reverse();
    str_out(v)
}

pub(super) fn c_reverse_dom<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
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

pub(super) fn c_cut_crlf<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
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

pub(super) fn prep_char_set(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let chars = arg_literal(args, 0).ok_or("expects a string of characters")?;
    let mut set = Box::new([false; 256]);
    for &b in chars.as_bytes() {
        set[usize::from(b)] = true;
    }
    Ok(Data::Set(set))
}

pub(super) fn c_ltrim<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Set(set) = &p.data else { return None };
    let b = bytes_of(s)?;
    let start = b.iter().position(|&c| !set[usize::from(c)]).unwrap_or(b.len());
    Some(Sample::Str(match b {
        Cow::Borrowed(x) => Cow::Borrowed(&x[start..]),
        Cow::Owned(v) => Cow::Owned(v[start..].to_vec()),
    }))
}

pub(super) fn c_rtrim<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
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
pub(super) fn c_concat<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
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

pub(super) fn c_add_item<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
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

pub(super) fn prep_add_item(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    if args.len() == 1 {
        return Err("needs a variable or a suffix after the delimiter".into());
    }
    Ok(Data::None)
}

pub(super) fn c_strcmp<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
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

pub(super) fn c_secure_memcmp<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let left = bytes_of(s)?;
    let right = var_bytes(p, 0, c)?;
    if left.len() != right.len() {
        return bool_out(false);
    }
    // No early exit: black_box prevents the optimizer from turning the loop into a branch.
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    bool_out(std::hint::black_box(diff) == 0)
}

/// `nbsrv`: the usable servers of the backend named by the input. The count comes from the
/// context's `nbsrv(<backend>)` counter, which is absent when there is no such backend.
pub(super) fn c_nbsrv<'s>(s: Sample<'s>, _: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let name = bytes_of(s)?;
    let name = std::str::from_utf8(&name).ok()?;
    int_out(c.counter("nbsrv", Some(name))?)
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
    // The count can come from a variable: a negative one selects nothing.
    if index == 0 || count < 0 {
        return None;
    }
    let toks = fields(text, delims, skip_empty);
    let n = i64::try_from(toks.len()).ok()?;
    if n == 0 {
        return None;
    }
    let (first, last) = if index > 0 {
        if index > n {
            return None;
        }
        let first = index - 1;
        let last = if count == 0 { n - 1 } else { first.saturating_add(count - 1).min(n - 1) };
        (first, last)
    } else {
        // Negative indexes count back from the end; the range runs back towards the start.
        let pos = n + index;
        if pos < 0 {
            return None;
        }
        let first = if count == 0 { 0 } else { pos.saturating_sub(count - 1).max(0) };
        (first, pos)
    };
    let (start, _) = toks[usize::try_from(first).ok()?];
    let (_, end) = toks[usize::try_from(last).ok()?];
    Some(text[start..end].to_vec())
}

pub(super) fn prep_field(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    match (args.first(), args.get(2)) {
        (Some(Arg::Int(0)), _) => Err("index must not be zero".into()),
        (_, Some(Arg::Int(c))) if *c < 0 => Err("count must not be negative".into()),
        _ => Ok(Data::None),
    }
}

fn field_args(p: &Prepared, c: &dyn Ctx) -> Option<(i64, Vec<u8>, i64)> {
    let index = int_operand(p, 0, c)?;
    let delims = literal_arg(p, 1)?.into_bytes();
    let count = if p.args.len() >= 3 { int_operand(p, 2, c)? } else { 1 };
    Some((index, delims, count))
}

pub(super) fn c_field<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let text = bytes_of(s)?;
    let (index, delims, count) = field_args(p, c)?;
    str_out(select_fields(&text, index, &delims, count, false)?)
}

pub(super) fn c_word<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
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

pub(super) fn prep_regsub(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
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

pub(super) fn c_regsub<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Subst { re, repl, global } = &p.data else { return None };
    let text = bytes_of(s)?;
    // A text that does not grow is never too long.
    let most = text.len().max(MAX_RESULT);
    let mut out = Vec::with_capacity(text.len());
    let mut done = 0;
    for groups in re.captures_iter(&text).take(if *global { usize::MAX } else { 1 }) {
        let found = groups.get_match();
        out.extend_from_slice(&text[done..found.start()]);
        groups.expand(repl.as_bytes(), &mut out);
        done = found.end();
        if out.len() > most {
            return None;
        }
    }
    out.extend_from_slice(&text[done..]);
    (out.len() <= most).then(|| str_out(out))?
}

pub(super) fn prep_language(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let list = match args.first() {
        Some(Arg::Str(s)) => s.clone(),
        Some(Arg::Int(v)) => v.to_string(),
        _ => return Err("expects a semicolon-separated list of languages".into()),
    };
    Ok(Data::Languages(list.split(';').map(|l| l.as_bytes().to_vec()).collect()))
}

/// A quality value in thousandths, read as HAProxy's `http_parse_qvalue` reads it: up to three
/// decimals, and anything that is not a digit where one is expected gives 1.
fn qvalue(v: &[u8]) -> u32 {
    let digit = |i: usize| v.get(i).filter(|c| c.is_ascii_digit()).map(|c| u32::from(c - b'0'));
    let Some(whole) = digit(0) else { return 1000 };
    let mut q = whole * 1000;
    if v.get(1) == Some(&b'.') {
        let mut scale = 100;
        for i in 2..5 {
            let Some(d) = digit(i) else { break };
            q += d * scale;
            scale /= 10;
        }
    }
    q.min(1000)
}

/// Picks the best language of an `Accept-Language` value among the configured list (7.3.1).
pub(super) fn c_language<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Languages(list) = &p.data else { return None };
    let header = bytes_of(s)?;
    let mut best: Option<(u32, &[u8])> = None;
    for item in header.split(|&c| c == b',') {
        let item = item.trim_ascii();
        if item.is_empty() {
            continue;
        }
        let (lang, q) = match item.iter().position(|&c| c == b';') {
            Some(i) => {
                let params = std::str::from_utf8(&item[i + 1..]).ok()?.trim();
                let q = params.strip_prefix("q=").map_or(1000, |v| qvalue(v.trim_ascii_start().as_bytes()));
                (item[..i].trim_ascii(), q)
            }
            None => (item, 1000),
        };
        if q == 0 {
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
