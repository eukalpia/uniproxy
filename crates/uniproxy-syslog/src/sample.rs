//! `sample <ranges>:<size>`: send only the messages whose position in a repeating cycle
//! falls inside the listed ranges, as HAProxy does for its log targets.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{Error, config};

/// Parsed `<ranges>:<size>`. Ranges are sorted by their low limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampleSpec {
    ranges: Vec<(u32, u32)>,
    size: u32,
}

impl SampleSpec {
    /// Parses `1,3-4:5`. Positions are 1-based. A range is `N` or `N-M` with `M > N`.
    /// The size must not be smaller than the largest high limit.
    pub fn parse(spec: &str) -> Result<SampleSpec, Error> {
        let (ranges_text, size_text) = spec
            .split_once(':')
            .ok_or_else(|| config(format!("missing sample size in '{spec}'")))?;
        let size = parse_position(size_text)?;

        let mut ranges: Vec<(u32, u32)> = Vec::new();
        for part in ranges_text.split(',') {
            let range = match part.split_once('-') {
                None => {
                    let v = parse_position(part)?;
                    (v, v)
                }
                Some((low, high)) => {
                    let low = parse_position(low)?;
                    let high = parse_position(high)?;
                    if high <= low {
                        return Err(config(format!("wrong sample range '{part}'")));
                    }
                    (low, high)
                }
            };
            if ranges.iter().any(|r| range.0 <= r.1 && r.0 <= range.1) {
                return Err(config(format!("sample ranges are overlapping in '{spec}'")));
            }
            ranges.push(range);
        }

        let max_high = ranges.iter().map(|r| r.1).max().unwrap_or(0);
        if size < max_high {
            return Err(config(format!(
                "sample size {size} must be at least the largest range limit {max_high}"
            )));
        }
        ranges.sort_unstable_by_key(|r| r.0);
        Ok(SampleSpec { ranges, size })
    }

    /// Ranges as inclusive `(low, high)` pairs, sorted.
    pub fn ranges(&self) -> &[(u32, u32)] {
        &self.ranges
    }

    /// Period of the cycle, in messages.
    pub fn size(&self) -> u32 {
        self.size
    }
}

fn parse_position(text: &str) -> Result<u32, Error> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(config(format!("wrong sample value '{text}'")));
    }
    match text.parse::<u32>() {
        Ok(v) if v > 0 => Ok(v),
        _ => Err(config(format!(
            "sample values must be between 1 and {}",
            u32::MAX
        ))),
    }
}

/// Stateful sampler for one target. Lock-free: `admit` is a CAS loop, as in HAProxy.
///
/// The state packs the current range index (high 32 bits) and the position within the
/// cycle, already reduced modulo the size (low 32 bits).
#[derive(Debug)]
pub struct Sampler {
    spec: SampleSpec,
    state: AtomicU64,
}

impl Sampler {
    pub fn new(spec: SampleSpec) -> Sampler {
        Sampler {
            spec,
            state: AtomicU64::new(0),
        }
    }

    /// Returns true when the next message is inside the sample.
    pub fn admit(&self) -> bool {
        let size = u64::from(self.spec.size);
        let len = self.spec.ranges.len();
        let mut cur = self.state.load(Ordering::Relaxed);
        loop {
            let rg = (cur >> 32) as usize;
            let idx = (cur & 0xffff_ffff) + 1;
            let (low, high) = self.spec.ranges[rg];
            let (low, high) = (u64::from(low), u64::from(high));
            let in_range = low <= idx && idx <= high;
            let next_rg = if in_range && idx == high {
                (rg + 1) % len
            } else {
                rg
            };
            let next = ((next_rg as u64) << 32) | (idx % size);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return in_range,
                Err(actual) => cur = actual,
            }
        }
    }
}
