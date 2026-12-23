//! Reading the words of a rule line: HAProxy times (`inspect-delay` and the timeouts), the
//! token checks of header names and values, and the value of an argument.

use std::time::Duration;
use crate::rule::Phase;
use uniproxy_acl::cond::{ParseError, Word, split_words};
use super::{Cx, PResult, perr};

/// Whether the first word of `text` is `keyword`.
pub(super) fn first_word_is(text: &str, keyword: &str) -> bool {
    text.split_whitespace().next() == Some(keyword)
}

/// `inspect-delay <time>`: a time in us, ms, s, m, h or d; a bare number is milliseconds
/// (configuration.txt 2.4). Only the content phases accept it.
pub(super) fn parse_inspect_delay(text: &str, phase: Phase) -> PResult<Duration> {
    let words = split_words(text)?;
    if !phase.inspects_content() {
        return perr(
            words[0].pos,
            format!("'inspect-delay' is not valid in {} rules", phase.keyword()),
        );
    }
    let Some(time) = words.get(1) else {
        return perr(text.len(), "'inspect-delay' needs a <timeout> argument");
    };
    if let Some(extra) = words.get(2) {
        return if extra.text == "if" || extra.text == "unless" {
            perr(extra.pos, "'inspect-delay' takes no condition")
        } else {
            perr(extra.pos, format!("unexpected argument '{}'", extra.text))
        };
    }
    parse_time(&time.text).ok_or_else(|| ParseError {
        pos: time.pos,
        message: format!("invalid time '{}'", time.text),
    })
}

/// A HAProxy time: digits and an optional unit (`us`, `ms`, `s`, `m`, `h`, `d`). No unit means
/// milliseconds. `None` on a bad form or an overflow.
pub(super) fn parse_time(text: &str) -> Option<Duration> {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    let value: u64 = text[..digits].parse().ok()?;
    let micros_per = match &text[digits..] {
        "us" => 1,
        "" | "ms" => 1_000,
        "s" => 1_000_000,
        "m" => 60 * 1_000_000,
        "h" => 3_600 * 1_000_000,
        "d" => 86_400 * 1_000_000,
        _ => return None,
    };
    let micros = value.checked_mul(micros_per)?;
    Some(Duration::from_micros(micros))
}

/// A byte count: digits with an optional `k`, `m` or `g` suffix (powers of 1024).
pub(super) fn parse_bytes(w: &Word) -> PResult<u64> {
    let digits = w.text.bytes().take_while(u8::is_ascii_digit).count();
    let n: u64 = match w.text[..digits].parse() {
        Ok(n) if digits > 0 => n,
        _ => return perr(w.pos, format!("invalid size '{}'", w.text)),
    };
    let mult: u64 = match &w.text[digits..] {
        "" => 1,
        "k" | "K" => 1 << 10,
        "m" | "M" => 1 << 20,
        "g" | "G" => 1 << 30,
        _ => return perr(w.pos, format!("invalid size '{}'", w.text)),
    };
    n.checked_mul(mult).map_or_else(|| perr(w.pos, format!("invalid size '{}'", w.text)), Ok)
}

pub(super) fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

pub(super) fn has_ctl(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

pub(super) fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The value of the argument at `i` for the keyword at `i - 1`.
pub(super) fn value<'w>(cx: &Cx, args: &'w [Word], i: usize, what: &str) -> PResult<&'w Word> {
    match args.get(i) {
        Some(w) => Ok(w),
        None => perr(cx.end, format!("'{}' needs a {what} argument", cx.name)),
    }
}
