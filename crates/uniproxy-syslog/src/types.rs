//! Syslog facilities, levels, output formats, and the timestamp type.

use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{Error, config};

/// Syslog severity. Smaller values are more severe, as in RFC 5424.
///
/// The derived ordering follows the numeric value, so `a > b` means `a` is less severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Level {
    Emerg = 0,
    Alert = 1,
    Crit = 2,
    Err = 3,
    Warning = 4,
    Notice = 5,
    Info = 6,
    Debug = 7,
}

const LEVEL_NAMES: [&str; 8] = [
    "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
];

impl Level {
    /// Name as written in a configuration file.
    pub fn name(self) -> &'static str {
        LEVEL_NAMES[self as usize]
    }
}

impl FromStr for Level {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        match LEVEL_NAMES.iter().position(|n| *n == s) {
            Some(i) => Ok(match i {
                0 => Level::Emerg,
                1 => Level::Alert,
                2 => Level::Crit,
                3 => Level::Err,
                4 => Level::Warning,
                5 => Level::Notice,
                6 => Level::Info,
                _ => Level::Debug,
            }),
            None => Err(config(format!("unknown log level '{s}'"))),
        }
    }
}

const FACILITY_NAMES: [&str; 24] = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "auth2",
    "ftp", "ntp", "audit", "alert", "cron2", "local0", "local1", "local2", "local3", "local4",
    "local5", "local6", "local7",
];

/// Syslog facility, numbered 0 (kern) to 23 (local7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Facility(u8);

impl Facility {
    /// Returns the facility with this number, or `None` when it is not in 0..=23.
    pub fn new(value: u8) -> Option<Facility> {
        (value < 24).then_some(Facility(value))
    }

    /// Numeric value used in the PRI field.
    pub fn value(self) -> u8 {
        self.0
    }

    /// Name as written in a configuration file.
    pub fn name(self) -> &'static str {
        FACILITY_NAMES[self.0 as usize]
    }
}

impl FromStr for Facility {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        match FACILITY_NAMES.iter().position(|n| *n == s) {
            Some(i) => Ok(Facility(i as u8)),
            None => Err(config(format!("unknown log facility '{s}'"))),
        }
    }
}

/// Output format of the `format` keyword.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Format {
    /// Legacy local format: RFC 3164 without the hostname.
    Local,
    /// RFC 3164 (the default for this crate; HAProxy's own default is `local`).
    #[default]
    Rfc3164,
    /// RFC 5424 with RFC 3339 timestamps in microseconds.
    Rfc5424,
    /// `<PRI>` followed by the message.
    Priority,
    /// `<level>` followed by the message. The facility is ignored.
    Short,
    /// `<level>` then an ISO timestamp then the message.
    Timed,
    /// An ISO timestamp then the message.
    Iso,
    /// The message only.
    Raw,
}

impl Format {
    /// Name as written in a configuration file.
    pub fn name(self) -> &'static str {
        match self {
            Format::Local => "local",
            Format::Rfc3164 => "rfc3164",
            Format::Rfc5424 => "rfc5424",
            Format::Priority => "priority",
            Format::Short => "short",
            Format::Timed => "timed",
            Format::Iso => "iso",
            Format::Raw => "raw",
        }
    }
}

impl FromStr for Format {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        Ok(match s {
            "local" => Format::Local,
            "rfc3164" => Format::Rfc3164,
            "rfc5424" => Format::Rfc5424,
            "priority" => Format::Priority,
            "short" => Format::Short,
            "timed" => Format::Timed,
            "iso" => Format::Iso,
            "raw" => Format::Raw,
            _ => return Err(config(format!("unknown log format '{s}'"))),
        })
    }
}

/// Seconds since the Unix epoch plus microseconds.
///
/// Times are clamped to years 1970 to 9999 so that formatting never overflows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    secs: i64,
    micros: u32,
}

const MIN_SECS: i64 = 0;
/// 9999-12-31T23:59:59Z
const MAX_SECS: i64 = 253_402_300_799;

impl Timestamp {
    /// Builds a timestamp. Out-of-range values are clamped.
    pub fn new(secs: i64, micros: u32) -> Timestamp {
        Timestamp {
            secs: secs.clamp(MIN_SECS, MAX_SECS),
            micros: micros.min(999_999),
        }
    }

    /// Current wall-clock time.
    pub fn now() -> Timestamp {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => Timestamp::new(d.as_secs() as i64, d.subsec_micros()),
            Err(_) => Timestamp::new(0, 0),
        }
    }

    pub fn secs(self) -> i64 {
        self.secs
    }

    pub fn micros(self) -> u32 {
        self.micros
    }
}

/// Calendar fields of a point in time, already shifted to the local offset.
pub(crate) struct Civil {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
}

/// Splits `local_secs` (seconds since the epoch, already shifted) into calendar fields.
/// Uses Howard Hinnant's `civil_from_days`, which is exact for the whole proleptic calendar.
pub(crate) fn civil(local_secs: i64) -> Civil {
    let days = local_secs.div_euclid(86_400);
    let sod = local_secs.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    Civil {
        year,
        month,
        day,
        hour: sod / 3600,
        minute: sod % 3600 / 60,
        second: sod % 60,
    }
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

pub(crate) const MONTH_NAMES: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_matches_known_dates() {
        let c = civil(1_704_164_645);
        assert_eq!(
            (c.year, c.month, c.day, c.hour, c.minute, c.second),
            (2024, 1, 2, 3, 4, 5)
        );
        let c = civil(0);
        assert_eq!((c.year, c.month, c.day), (1970, 1, 1));
        let c = civil(951_782_400); // 2000-02-29
        assert_eq!((c.year, c.month, c.day), (2000, 2, 29));
    }
}
