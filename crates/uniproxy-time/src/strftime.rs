//! `strftime(3)` in the C locale, compiled once and rendered many times.

use crate::{Civil, MONTHS, WEEKDAYS, month_abbr};

/// A compiled format: every specifier of C99 and POSIX, glibc's `%k %l %P %s`, its padding
/// flags (`%-d`, `%_d`, `%0e`), and HAProxy's `%N`: the fraction of the second, 9 digits or as
/// many as `%3N` says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Format(Vec<Item>);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Item {
    Text(String),
    /// A specifier, with a padding flag that replaces its own.
    Field(u8, Option<Pad>),
    /// `%N`: the first digits of the nanoseconds.
    Fraction(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pad {
    None,
    Space,
    Zero,
}

/// The time zone of a rendered time.
#[derive(Clone, Copy, Debug)]
pub struct Zone<'a> {
    /// Seconds east of UTC (`%z`).
    pub offset: i32,
    /// `%Z`.
    pub name: &'a str,
}

impl Zone<'_> {
    pub const UTC: Zone<'static> = Zone { offset: 0, name: "UTC" };
}

impl Format {
    /// Compiles `fmt`; the error names the specifier that does not exist.
    pub fn new(fmt: &str) -> Result<Format, String> {
        let mut items = Vec::new();
        compile(fmt, &mut items)?;
        Ok(Format(items))
    }

    /// Appends the time `secs` and `nanos` since the epoch, as `zone` shows it, to `out`.
    pub fn render(&self, secs: i64, nanos: u32, zone: Zone<'_>, out: &mut String) {
        let c = Civil::at(secs.saturating_add(i64::from(zone.offset)));
        for item in &self.0 {
            match item {
                Item::Text(t) => out.push_str(t),
                Item::Fraction(digits) => out.push_str(&format!("{:09}", nanos % 1_000_000_000)[..*digits]),
                Item::Field(spec, pad) => field(*spec, *pad, &c, secs, zone, out),
            }
        }
    }
}

fn compile(fmt: &str, items: &mut Vec<Item>) -> Result<(), String> {
    let mut rest = fmt;
    while let Some(at) = rest.find('%') {
        text(&rest[..at], items);
        let spec = &rest[at + 1..];
        let mut used = 0;
        let mut next = || {
            let b = spec.as_bytes().get(used).copied();
            used += 1;
            b
        };
        let mut b = next();
        let pad = match b {
            Some(b'-') => Some(Pad::None),
            Some(b'_') => Some(Pad::Space),
            Some(b'0') => Some(Pad::Zero),
            _ => None,
        };
        if pad.is_some() {
            b = next();
        }
        let mut width = None;
        while let Some(d @ b'0'..=b'9') = b {
            width = Some(width.unwrap_or(0usize).saturating_mul(10).saturating_add(usize::from(d - b'0')));
            b = next();
        }
        if let (None, Some(b'E' | b'O')) = (width, b) {
            b = next(); // the locale's own era and digits: there are none in the C locale
        }
        match (b, width) {
            (Some(b'N'), _) => items.push(Item::Fraction(width.unwrap_or(9).clamp(1, 9))),
            (Some(b'%'), None) => text("%", items),
            (Some(b'n'), None) => text("\n", items),
            (Some(b't'), None) => text("\t", items),
            (Some(b'c'), None) => compile("%a %b %e %H:%M:%S %Y", items)?,
            (Some(b'D' | b'x'), None) => compile("%m/%d/%y", items)?,
            (Some(b'F'), None) => compile("%Y-%m-%d", items)?,
            (Some(b'r'), None) => compile("%I:%M:%S %p", items)?,
            (Some(b'R'), None) => compile("%H:%M", items)?,
            (Some(b'T' | b'X'), None) => compile("%H:%M:%S", items)?,
            (Some(s), None) if b"aAbBCdegGhHIjklmMpPsSuUVwWyYzZ".contains(&s) => items.push(Item::Field(s, pad)),
            _ => {
                let shown: String = spec.chars().take(used).collect();
                return Err(format!("unknown time specifier %{shown}"));
            }
        }
        rest = &spec[used..];
    }
    text(rest, items);
    Ok(())
}

fn text(t: &str, items: &mut Vec<Item>) {
    match items.last_mut() {
        _ if t.is_empty() => {}
        Some(Item::Text(before)) => before.push_str(t),
        _ => items.push(Item::Text(t.to_owned())),
    }
}

fn field(spec: u8, pad: Option<Pad>, c: &Civil, secs: i64, zone: Zone<'_>, out: &mut String) {
    let half_day = (c.hour + 11) % 12 + 1;
    let weekday = c.weekday();
    // The number of the week that starts on Sunday, or on Monday.
    let week = |from_first: u32| (c.day_of_year() + 7 - from_first) / 7;
    let (value, width, own) = match spec {
        b'a' => return out.push_str(&WEEKDAYS[weekday as usize][..3]),
        b'A' => return out.push_str(WEEKDAYS[weekday as usize]),
        b'b' | b'h' => return out.push_str(month_abbr(c.month)),
        b'B' => return out.push_str(MONTHS[c.month as usize - 1]),
        b'p' => return out.push_str(if c.hour < 12 { "AM" } else { "PM" }),
        b'P' => return out.push_str(if c.hour < 12 { "am" } else { "pm" }),
        b'Z' => return out.push_str(zone.name),
        b'z' => {
            let minutes = zone.offset.unsigned_abs() / 60;
            out.push(if zone.offset < 0 { '-' } else { '+' });
            return out.push_str(&format!("{:02}{:02}", minutes / 60, minutes % 60));
        }
        b'C' => (c.year.div_euclid(100), 2, Pad::Zero),
        b'd' => (c.day.into(), 2, Pad::Zero),
        b'e' => (c.day.into(), 2, Pad::Space),
        b'g' => (c.iso_week().0.rem_euclid(100), 2, Pad::Zero),
        b'G' => (c.iso_week().0, 4, Pad::Zero),
        b'H' => (c.hour.into(), 2, Pad::Zero),
        b'I' => (half_day.into(), 2, Pad::Zero),
        b'j' => ((c.day_of_year() + 1).into(), 3, Pad::Zero),
        b'k' => (c.hour.into(), 2, Pad::Space),
        b'l' => (half_day.into(), 2, Pad::Space),
        b'm' => (c.month.into(), 2, Pad::Zero),
        b'M' => (c.minute.into(), 2, Pad::Zero),
        b's' => (secs, 1, Pad::None),
        b'S' => (c.second.into(), 2, Pad::Zero),
        b'u' => (((weekday + 6) % 7 + 1).into(), 1, Pad::None),
        b'U' => (week(weekday).into(), 2, Pad::Zero),
        b'V' => (c.iso_week().1.into(), 2, Pad::Zero),
        b'w' => (weekday.into(), 1, Pad::None),
        b'W' => (week((weekday + 6) % 7).into(), 2, Pad::Zero),
        b'y' => (c.year.rem_euclid(100), 2, Pad::Zero),
        b'Y' => (c.year, 4, Pad::Zero),
        _ => unreachable!("compile() lets no other specifier through"),
    };
    out.push_str(&match pad.unwrap_or(own) {
        Pad::None => format!("{value}"),
        Pad::Space => format!("{value:width$}"),
        Pad::Zero => format!("{value:0width$}"),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn show(fmt: &str, secs: i64) -> String {
        let mut out = String::new();
        Format::new(fmt).unwrap().render(secs, 123_456_789, Zone::UTC, &mut out);
        out
    }

    /// The right-hand sides come from the C library (macOS, TZ=UTC, C locale).
    #[test]
    fn agrees_with_the_c_library() {
        let all = "%a|%A|%b|%B|%c|%C|%d|%D|%e|%F|%g|%G|%h|%H|%I|%j|%k|%l|%m|%M|%p|%r|%R|%s|%S|%T|%u|%U|%V|%w|%W|%x|%X|%y|%Y|%-d|%-H|%-j";
        for (secs, want) in [
            (0, "Thu|Thursday|Jan|January|Thu Jan  1 00:00:00 1970|19|01|01/01/70| 1|1970-01-01|70|1970|Jan|00|12|001| 0|12|01|00|AM|12:00:00 AM|00:00|0|00|00:00:00|4|00|01|4|00|01/01/70|00:00:00|70|1970|1|0|1"),
            (784111777, "Sun|Sunday|Nov|November|Sun Nov  6 08:49:37 1994|19|06|11/06/94| 6|1994-11-06|94|1994|Nov|08|08|310| 8| 8|11|49|AM|08:49:37 AM|08:49|784111777|37|08:49:37|7|45|44|0|44|11/06/94|08:49:37|94|1994|6|8|310"),
            (1405009430, "Thu|Thursday|Jul|July|Thu Jul 10 16:23:50 2014|20|10|07/10/14|10|2014-07-10|14|2014|Jul|16|04|191|16| 4|07|23|PM|04:23:50 PM|16:23|1405009430|50|16:23:50|4|27|28|4|27|07/10/14|16:23:50|14|2014|10|16|191"),
            (951782400, "Tue|Tuesday|Feb|February|Tue Feb 29 00:00:00 2000|20|29|02/29/00|29|2000-02-29|00|2000|Feb|00|12|060| 0|12|02|00|AM|12:00:00 AM|00:00|951782400|00|00:00:00|2|09|09|2|09|02/29/00|00:00:00|00|2000|29|0|60"),
            (1104537600, "Sat|Saturday|Jan|January|Sat Jan  1 00:00:00 2005|20|01|01/01/05| 1|2005-01-01|04|2004|Jan|00|12|001| 0|12|01|00|AM|12:00:00 AM|00:00|1104537600|00|00:00:00|6|00|53|6|00|01/01/05|00:00:00|05|2005|1|0|1"),
            (1230768000, "Thu|Thursday|Jan|January|Thu Jan  1 00:00:00 2009|20|01|01/01/09| 1|2009-01-01|09|2009|Jan|00|12|001| 0|12|01|00|AM|12:00:00 AM|00:00|1230768000|00|00:00:00|4|00|01|4|00|01/01/09|00:00:00|09|2009|1|0|1"),
            (1735603199, "Mon|Monday|Dec|December|Mon Dec 30 23:59:59 2024|20|30|12/30/24|30|2024-12-30|25|2025|Dec|23|11|365|23|11|12|59|PM|11:59:59 PM|23:59|1735603199|59|23:59:59|1|52|01|1|53|12/30/24|23:59:59|24|2024|30|23|365"),
            (1735689599, "Tue|Tuesday|Dec|December|Tue Dec 31 23:59:59 2024|20|31|12/31/24|31|2024-12-31|25|2025|Dec|23|11|366|23|11|12|59|PM|11:59:59 PM|23:59|1735689599|59|23:59:59|2|52|01|2|53|12/31/24|23:59:59|24|2024|31|23|366"),
            (-1, "Wed|Wednesday|Dec|December|Wed Dec 31 23:59:59 1969|19|31|12/31/69|31|1969-12-31|70|1970|Dec|23|11|365|23|11|12|59|PM|11:59:59 PM|23:59|-1|59|23:59:59|3|52|01|3|52|12/31/69|23:59:59|69|1969|31|23|365"),
            (1609459199, "Thu|Thursday|Dec|December|Thu Dec 31 23:59:59 2020|20|31|12/31/20|31|2020-12-31|20|2020|Dec|23|11|366|23|11|12|59|PM|11:59:59 PM|23:59|1609459199|59|23:59:59|4|52|53|4|52|12/31/20|23:59:59|20|2020|31|23|366"),
            (253402300799, "Fri|Friday|Dec|December|Fri Dec 31 23:59:59 9999|99|31|12/31/99|31|9999-12-31|99|9999|Dec|23|11|365|23|11|12|59|PM|11:59:59 PM|23:59|253402300799|59|23:59:59|5|52|52|5|52|12/31/99|23:59:59|99|9999|31|23|365"),
        ] {
            assert_eq!(show(all, secs), want);
        }
    }

    #[test]
    fn flags_fractions_and_literals() {
        assert_eq!(show("%-d %_d %0e %-m/%-y", 0), "1  1 01 1/70");
        assert_eq!(show("%N %3N %6N %1N %20N", 0), "123456789 123 123456 1 123456789");
        assert_eq!(show("100%% é%n%t%Ey%Od", 0), "100% é\n\t7001");
        assert_eq!(show("", 0), "");
        let mut out = String::new();
        Format::new("%F %T %z %Z").unwrap().render(0, 0, Zone { offset: -16_200, name: "XST" }, &mut out);
        assert_eq!(out, "1969-12-31 19:30:00 -0430 XST");
    }

    #[test]
    fn unknown_specifiers_are_refused() {
        for (bad, named) in [("%Q", "%Q"), ("a %", "%"), ("%3d", "%3d"), ("%-", "%-"), ("%é", "%é"), ("%5%", "%5%")] {
            let e = Format::new(bad).unwrap_err();
            assert!(e.ends_with(named), "{bad}: {e}");
        }
    }
}
