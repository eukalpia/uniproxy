//! Calendar dates of Unix times: the one place where days become years, months and weekdays.
//!
//! No clock and no time zone inside: callers pass seconds since the epoch, already shifted by
//! the zone's offset where local time is wanted. The calendar is the proleptic Gregorian one,
//! the arithmetic is Howard Hinnant's, exact for every `i64` day count that seconds can give.
#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod http;
mod strftime;

pub use http::{http_date, parse_http_date, parse_imf_fixdate};
pub use strftime::{Format, Zone};

pub const DAY: i64 = 86_400;
pub const MONTHS: [&str; 12] =
    ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
/// From Sunday, as `tm_wday` counts.
pub const WEEKDAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

/// The three-letter name of `month` (1–12).
#[inline]
pub fn month_abbr(month: u32) -> &'static str {
    &MONTHS[month as usize - 1][..3]
}

/// A point in time as the calendar and the clock show it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Civil {
    pub year: i64,
    /// 1–12.
    pub month: u32,
    /// 1–31.
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    /// Days since 1970-01-01.
    pub days: i64,
}

impl Civil {
    /// The fields of `secs` since the epoch (add the zone's offset first for local time).
    #[inline]
    pub fn at(secs: i64) -> Civil {
        let days = secs.div_euclid(DAY);
        let of_day = secs.rem_euclid(DAY) as u32;
        let (year, month, day) = date_of(days);
        Civil { year, month, day, hour: of_day / 3600, minute: of_day % 3600 / 60, second: of_day % 60, days }
    }

    /// 0 for Sunday.
    pub fn weekday(&self) -> u32 {
        (self.days + 4).rem_euclid(7) as u32 // 1970-01-01 was a Thursday
    }

    /// 0 for 1 January.
    pub fn day_of_year(&self) -> u32 {
        (self.days - days_of(self.year, 1, 1)) as u32
    }

    /// ISO 8601: the year the week belongs to, and its number (1–53).
    pub fn iso_week(&self) -> (i64, u32) {
        let from_monday = i64::from((self.weekday() + 6) % 7);
        // A week belongs to the year of its Thursday.
        let thursday = self.days - from_monday + 3;
        let (year, _, _) = date_of(thursday);
        (year, (thursday - days_of(year, 1, 1)) as u32 / 7 + 1)
    }
}

/// Seconds since the epoch of a UTC date and time; `None` when there is no such date. A leap
/// second (`:60`) counts as the next one.
pub fn unix_secs(year: i64, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> Option<i64> {
    let exists = (-999_999..=999_999).contains(&year)
        && (1..=12).contains(&month)
        && (1..=days_in_month(year, month)).contains(&day)
        && hour < 24
        && minute < 60
        && second <= 60;
    exists.then(|| days_of(year, month, day) * DAY + i64::from(hour * 3600 + minute * 60 + second))
}

pub fn days_in_month(year: i64, month: u32) -> u32 {
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// (year, month, day) of a day count since 1970-01-01.
#[inline]
fn date_of(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

/// The inverse of [`date_of`].
fn days_of(year: i64, month: u32, day: u32) -> i64 {
    let (m, d) = (i64::from(month), i64::from(day));
    let y = year - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_day_of_eight_centuries_goes_there_and_back() {
        let (mut year, mut month, mut day) = (1600, 1, 1);
        for days in days_of(1600, 1, 1)..days_of(2400, 1, 1) {
            assert_eq!(date_of(days), (year, month, day));
            assert_eq!(days_of(year, month, day), days);
            day += 1;
            if day > days_in_month(year, month) {
                (day, month) = (1, month + 1);
            }
            if month > 12 {
                (month, year) = (1, year + 1);
            }
        }
    }

    #[test]
    fn fields_of_known_times() {
        let c = Civil::at(1_704_164_645);
        assert_eq!((c.year, c.month, c.day, c.hour, c.minute, c.second), (2024, 1, 2, 3, 4, 5));
        let c = Civil::at(-1);
        assert_eq!((c.year, c.month, c.day, c.hour, c.minute, c.second), (1969, 12, 31, 23, 59, 59));
        assert_eq!((Civil::at(0).weekday(), Civil::at(951_782_400).day_of_year()), (4, 59));
    }

    #[test]
    fn the_ends_of_the_range_do_not_overflow() {
        for secs in [i64::MIN, i64::MAX] {
            let c = Civil::at(secs);
            assert_eq!(days_of(c.year, c.month, c.day), c.days);
            let _ = (c.weekday(), c.day_of_year(), c.iso_week());
        }
    }

    #[test]
    fn dates_that_do_not_exist() {
        assert_eq!(unix_secs(2024, 2, 29, 0, 0, 0), Some(1_709_164_800));
        assert_eq!(unix_secs(2016, 12, 31, 23, 59, 60), Some(1_483_228_800));
        for (y, m, d, h, mi, s) in [(2023, 2, 29, 0, 0, 0), (2024, 13, 1, 0, 0, 0), (2024, 0, 1, 0, 0, 0), (2024, 1, 0, 0, 0, 0), (2024, 1, 1, 24, 0, 0), (2024, 1, 1, 0, 60, 0), (2024, 1, 1, 0, 0, 61), (i64::MAX, 1, 1, 0, 0, 0)] {
            assert_eq!(unix_secs(y, m, d, h, mi, s), None);
        }
    }
}
