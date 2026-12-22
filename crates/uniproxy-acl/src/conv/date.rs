//! Time converters: utime, ltime and their millisecond and microsecond forms, http_date, date.

use std::fmt::Write as _;

use chrono::format::{Item, StrftimeItems};
use chrono::{DateTime, Local, NaiveDate, TimeZone, Utc};

use super::{Data, PrepEnv, Prepared, Scratch, bytes_of, int_of, int_operand, int_out, literal_arg, str_out};

use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

// ---------------------------------------------------------------------------------------------
// Time.
// ---------------------------------------------------------------------------------------------

/// Expands `%N` (fraction of a second, width-limited with `%3N`, `%6N`, default 9) and returns
/// the chrono-compatible format.
fn expand_fraction(fmt: &str, nanos: u32) -> String {
    let mut out = String::with_capacity(fmt.len() + 9);
    let mut it = fmt.chars().peekable();
    while let Some(ch) = it.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        match it.peek().copied() {
            Some('%') => {
                it.next();
                out.push_str("%%");
            }
            Some(d) if d.is_ascii_digit() || d == 'N' => {
                let mut width = String::new();
                while let Some(d) = it.peek().copied().filter(char::is_ascii_digit) {
                    width.push(d);
                    it.next();
                }
                if it.peek() == Some(&'N') {
                    it.next();
                    let w: usize = width.parse().unwrap_or(9).clamp(1, 9);
                    let digits = format!("{nanos:09}");
                    out.push_str(&digits[..w]);
                } else {
                    out.push('%');
                    out.push_str(&width);
                }
            }
            _ => out.push('%'),
        }
    }
    out
}

/// Whether `fmt` is a format chrono can render.
fn valid_format(fmt: &str) -> bool {
    !StrftimeItems::new(fmt).any(|i| matches!(i, Item::Error))
}

fn render_time<Tz: TimeZone>(dt: DateTime<Tz>, fmt: &str, nanos: u32) -> Option<Sample<'static>>
where
    Tz::Offset: std::fmt::Display,
{
    let expanded = expand_fraction(fmt, nanos);
    if !valid_format(&expanded) {
        return None;
    }
    let mut out = String::new();
    write!(out, "{}", dt.format(&expanded)).ok()?;
    str_out(out.into_bytes())
}

/// Splits an input count in `unit` (1 for seconds, 1000 for ms, 1e6 for us) into seconds and
/// the nanoseconds part.
fn split_units(total: i64, per_second: i64) -> (i64, u32) {
    let secs = total.div_euclid(per_second);
    let rem = total.rem_euclid(per_second);
    let nanos = rem * (1_000_000_000 / per_second);
    (secs, u32::try_from(nanos).unwrap_or(0))
}

fn time_conv<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, per_second: i64, local: bool) -> Option<Sample<'s>> {
    let v = int_of(s)?;
    let fmt = literal_arg(p, 0)?;
    let offset = match p.args.get(1) {
        Some(_) => int_operand(p, 1, c)?,
        None => 0,
    };
    let (secs, nanos) = split_units(v.checked_add(offset)?, per_second);
    if local {
        let dt = Local.timestamp_opt(secs, nanos).single()?;
        render_time(dt, &fmt, nanos)
    } else {
        let dt = Utc.timestamp_opt(secs, nanos).single()?;
        render_time(dt, &fmt, nanos)
    }
}

pub(super) fn prep_time(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    match args.first() {
        Some(Arg::Str(f)) => {
            let expanded = expand_fraction(f, 0);
            if valid_format(&expanded) {
                Ok(Data::None)
            } else {
                Err(format!("invalid strftime format '{f}'"))
            }
        }
        _ => Err("expects a strftime format string".into()),
    }
}

pub(super) fn c_utime<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    time_conv(s, p, c, 1, false)
}
pub(super) fn c_ltime<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    time_conv(s, p, c, 1, true)
}
pub(super) fn c_ms_utime<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    time_conv(s, p, c, 1_000, false)
}
pub(super) fn c_ms_ltime<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    time_conv(s, p, c, 1_000, true)
}
pub(super) fn c_us_utime<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    time_conv(s, p, c, 1_000_000, false)
}
pub(super) fn c_us_ltime<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    time_conv(s, p, c, 1_000_000, true)
}

pub(super) fn c_http_date<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let v = int_of(s)?;
    let offset = match p.args.first() {
        Some(_) => int_operand(p, 0, c)?,
        None => 0,
    };
    let per_second = match p.args.get(1) {
        None => 1,
        Some(_) => match literal_arg(p, 1)?.as_str() {
            "s" => 1,
            "ms" => 1_000,
            "us" => 1_000_000,
            _ => return None,
        },
    };
    let (secs, nanos) = split_units(v.checked_add(offset)?, per_second);
    let dt = Utc.timestamp_opt(secs, nanos).single()?;
    render_time(dt, "%a, %d %b %Y %H:%M:%S GMT", 0)
}

pub(super) fn prep_http_date(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    if let Some(Arg::Str(u)) = args.get(1)
        && !matches!(u.as_str(), "s" | "ms" | "us")
    {
        return Err(format!("unit '{u}' must be s, ms or us"));
    }
    Ok(Data::None)
}

const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];

/// Parses the three HTTP date formats (IMF-fixdate, RFC 850, asctime) to a Unix timestamp.
fn parse_http_date(text: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(text).ok()?;
    let mut month: Option<u32> = None;
    let mut numbers: Vec<i64> = Vec::new();
    let mut time: Option<(u32, u32, u32)> = None;
    for tok in text.split(|c: char| c.is_ascii_whitespace() || c == ',' || c == '-') {
        if tok.is_empty() {
            continue;
        }
        if tok.contains(':') {
            let parts: Vec<u32> = tok.split(':').map(|p| p.parse().ok()).collect::<Option<_>>()?;
            if parts.len() != 3 {
                return None;
            }
            time = Some((parts[0], parts[1], parts[2]));
        } else if tok.bytes().all(|c| c.is_ascii_digit()) {
            numbers.push(tok.parse().ok()?);
        } else if tok.len() >= 3 && tok.bytes().all(|c| c.is_ascii_alphabetic()) {
            let lower = tok[..3].to_ascii_lowercase();
            if let Some(i) = MONTHS.iter().position(|m| *m == lower) {
                month = Some(u32::try_from(i + 1).ok()?);
            }
            // Other alphabetic tokens (weekday names, GMT) carry no information here.
        }
    }
    let month = month?;
    let (day, year) = match numbers.as_slice() {
        [d, y, ..] => (*d, *y),
        _ => return None,
    };
    let year = match year {
        y if (70..100).contains(&y) => y + 1900,
        y if y < 100 => y + 2000,
        y => y,
    };
    let (h, mi, s) = time?;
    let date = NaiveDate::from_ymd_opt(i32::try_from(year).ok()?, month, u32::try_from(day).ok()?)?;
    Some(date.and_hms_opt(h, mi, s)?.and_utc().timestamp())
}

pub(super) fn c_date<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(parse_http_date(&bytes_of(s)?)?)
}
