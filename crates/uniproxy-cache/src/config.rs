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
        }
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
