use std::ops::RangeInclusive;

/// A response content coding this crate can produce.
///
/// `zstd` is deliberately absent: the maintained Rust zstd crates bind libzstd (C), and the
/// pure-Rust crates decode only. See `docs/learn/18-compression.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algo {
    /// RFC 1952 gzip framing around DEFLATE.
    Gzip,
    /// RFC 1950 zlib framing around DEFLATE, the coding named `deflate` in HTTP.
    /// Browsers disagree about it; prefer `Gzip`. Offered for completeness.
    Deflate,
    /// RFC 7932 Brotli, coding `br`.
    Brotli,
}

impl Algo {
    /// Value for `Content-Encoding`. `x-gzip` is never emitted.
    pub fn token(self) -> &'static str {
        match self {
            Algo::Gzip => "gzip",
            Algo::Deflate => "deflate",
            Algo::Brotli => "br",
        }
    }

    /// Whether an `Accept-Encoding` coding token names this algorithm. Codings are
    /// case-insensitive (RFC 9110 8.4.1); `x-gzip` is the RFC alias of `gzip`.
    pub fn matches_coding(self, token: &[u8]) -> bool {
        let eq = |name: &str| token.eq_ignore_ascii_case(name.as_bytes());
        match self {
            Algo::Gzip => eq("gzip") || eq("x-gzip"),
            Algo::Deflate => eq("deflate"),
            Algo::Brotli => eq("br"),
        }
    }

    /// Levels this crate accepts. Higher levels are left out on purpose: on the request path
    /// the CPU cost outweighs the size gain (gzip 6 and brotli 5 measured at 2.1-2.6x the
    /// CPU of level 4 for 3-4% less output; see `docs/learn/18-compression.md`).
    pub fn level_range(self) -> RangeInclusive<u32> {
        match self {
            Algo::Gzip | Algo::Deflate => 1..=6,
            Algo::Brotli => 0..=5,
        }
    }

    pub fn default_level(self) -> u32 {
        match self {
            Algo::Gzip | Algo::Deflate => 4,
            Algo::Brotli => 4,
        }
    }

    /// Clamps `level` into `level_range`.
    pub fn clamp_level(self, level: u32) -> u32 {
        let range = self.level_range();
        level.clamp(*range.start(), *range.end())
    }
}
