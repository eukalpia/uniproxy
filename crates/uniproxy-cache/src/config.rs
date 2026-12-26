//! Cache configuration, mirroring the keywords of HAProxy's `cache` section.

use std::fmt;

/// HAProxy's default `max-age`, in seconds.
pub const DEFAULT_MAX_AGE: u64 = 60;
/// HAProxy's default `max-secondary-entries`.
pub const DEFAULT_MAX_SECONDARY_ENTRIES: usize = 10;
/// HAProxy derives the default `max-object-size` as a 256th of the cache size.
const DEFAULT_OBJECT_DIVISOR: usize = 256;

/// Settings for one [`Cache`](crate::Cache).
///
/// Field names follow HAProxy keywords: `total-max-size`, `max-object-size`,
/// `max-age`, `process-vary`, `max-secondary-entries`. Sizes are in bytes, not
/// megabytes, because the accounting is byte-exact (HAProxy rounds to 1 kB blocks).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheConfig {
    /// Upper bound on accounted bytes (stored entries plus in-flight writes).
    pub total_max_size: usize,
    /// Largest object (stored headers plus body) that may be cached. At most half of
    /// `total_max_size`.
    pub max_object_size: usize,
    /// Cap on any freshness lifetime, in seconds. Also the heuristic lifetime for
    /// responses that carry only a validator.
    pub max_age: u64,
    /// Whether `Vary` on the supported request headers may be cached.
    pub process_vary: bool,
    /// Maximum number of variants (secondary entries) under one primary key.
    pub max_secondary_entries: usize,
    /// What an answer is of use for when it is not fresh any more.
    pub stale: Stale,
    /// So many seconds after its freshness an answer is kept, if the server can be asked whether it is
    /// still good.
    pub keep: u64,
    /// Which answers are stored, and for how long, if they do not say it themselves.
    pub valid: Valid,
    /// One request for an answer that is on its way already, instead of one from everybody who wants it.
    pub coalesce: bool,
    /// The files that have to be fetched in part are fetched and stored in pieces of this size.
    pub slice: Option<u64>,
}

/// How long an answer may be given after its freshness, in seconds (RFC 5861).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stale {
    /// Without this nothing of it counts, not even what the server says.
    pub on: bool,
    /// Instead of an error, when the server has no answer.
    pub if_error: u64,
    /// At once, while it is renewed.
    pub while_revalidate: u64,
    /// The most that the server can ask for, in the place of these two.
    pub most: u64,
}

/// The statuses of answers that are for everybody who asks the same. (401, 407 and 429 are for the one who
/// has asked, 412 and 416 are about fields of the request, and 206 is a part of an answer.)
pub const STATUSES: [u16; 24] = [
    200, 203, 204, 300, 301, 302, 303, 307, 308, 400, 403, 404, 405, 410, 414, 451, 500, 501, 502, 503, 504, 505, 508, 511,
];

/// Which answers are stored besides those with the status 200, and how long those are fresh that do not say
/// it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Valid([Option<u32>; STATUSES.len()]);

impl Valid {
    fn place(status: u16) -> Option<usize> {
        STATUSES.iter().position(|s| *s == status)
    }

    /// Answers with this status are stored: for so many seconds, or, with 0, only if they say themselves for how
    /// long. False: they never are.
    pub fn set(&mut self, status: u16, seconds: u64) -> bool {
        Self::place(status).map(|at| self.0[at] = Some(u32::try_from(seconds).unwrap_or(u32::MAX))).is_some()
    }

    pub(crate) fn takes(&self, status: u16) -> bool {
        status == 200 || Self::place(status).is_some_and(|at| self.0[at].is_some())
    }

    pub(crate) fn time(&self, status: u16) -> Option<u64> {
        self.0[Self::place(status)?].map(u64::from).filter(|seconds| *seconds > 0)
    }
}

impl CacheConfig {
    /// A configuration with HAProxy's defaults for everything except the total size.
    pub fn new(total_max_size: usize) -> Self {
        Self {
            total_max_size,
            max_object_size: total_max_size / DEFAULT_OBJECT_DIVISOR,
            max_age: DEFAULT_MAX_AGE,
            process_vary: false,
            max_secondary_entries: DEFAULT_MAX_SECONDARY_ENTRIES,
            stale: Stale::default(),
            keep: 0,
            valid: Valid::default(),
            coalesce: false,
            slice: None,
        }
    }

    /// Whether any request may wait for what another one fetches.
    pub(crate) fn shares(&self) -> bool {
        self.coalesce || self.stale.on || self.keep > 0 || self.slice.is_some()
    }

    /// Checks the constraints HAProxy enforces at configuration time.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.total_max_size == 0 {
            return Err(ConfigError::ZeroTotalSize);
        }
        if self.max_object_size == 0 {
            return Err(ConfigError::ZeroMaxObjectSize);
        }
        let limit = self.total_max_size / 2;
        if self.max_object_size > limit {
            return Err(ConfigError::MaxObjectTooLarge {
                max: self.max_object_size,
                limit,
            });
        }
        if self.max_secondary_entries == 0 {
            return Err(ConfigError::ZeroSecondaryEntries);
        }
        Ok(())
    }
}

/// A configuration that HAProxy would refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    ZeroTotalSize,
    ZeroMaxObjectSize,
    /// `max-object-size` is above half of `total-max-size`.
    MaxObjectTooLarge {
        max: usize,
        limit: usize,
    },
    ZeroSecondaryEntries,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroTotalSize => write!(f, "total-max-size must be greater than 0"),
            Self::ZeroMaxObjectSize => write!(f, "max-object-size must be greater than 0"),
            Self::MaxObjectTooLarge { max, limit } => write!(
                f,
                "max-object-size {max} is larger than half of total-max-size (limit {limit})"
            ),
            Self::ZeroSecondaryEntries => {
                write!(
                    f,
                    "max-secondary-entries must be a strictly positive integer"
                )
            }
        }
    }
}

impl std::error::Error for ConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_follow_haproxy() {
        let cfg = CacheConfig::new(256 * 1024);
        assert_eq!(cfg.max_object_size, 1024, "a 256th of the cache size");
        assert_eq!(cfg.max_age, 60);
        assert!(!cfg.process_vary);
        assert_eq!(cfg.max_secondary_entries, 10);
        assert_eq!(cfg.validate(), Ok(()));
    }

    #[test]
    fn max_object_size_may_be_half_the_total_but_not_more() {
        let mut cfg = CacheConfig::new(1000);
        cfg.max_object_size = 500;
        assert_eq!(cfg.validate(), Ok(()));
        cfg.max_object_size = 501;
        assert_eq!(
            cfg.validate(),
            Err(ConfigError::MaxObjectTooLarge {
                max: 501,
                limit: 500
            })
        );
    }

    #[test]
    fn zero_sizes_and_zero_secondary_entries_are_rejected() {
        assert_eq!(
            CacheConfig::new(0).validate(),
            Err(ConfigError::ZeroTotalSize)
        );
        let mut no_object = CacheConfig::new(1 << 20);
        no_object.max_object_size = 0;
        assert_eq!(no_object.validate(), Err(ConfigError::ZeroMaxObjectSize));
        let mut no_variants = CacheConfig::new(1 << 20);
        no_variants.max_secondary_entries = 0;
        assert_eq!(
            no_variants.validate(),
            Err(ConfigError::ZeroSecondaryEntries)
        );
    }

    #[test]
    fn errors_have_readable_messages() {
        let msg = ConfigError::MaxObjectTooLarge { max: 9, limit: 4 }.to_string();
        assert!(msg.contains("half of total-max-size"), "{msg}");
    }
}
