//! The `Range` field (RFC 9110 14): which byte ranges of a file are asked for, and whether the
//! request asks for something the file cannot give.

use crate::fields::trim;

/// The most range-specs one request may carry. More than this is ignored and the whole file
/// is sent, which RFC 9110 14.2 allows: such a request is a broken client or an attack.
const MAX_SPECS: usize = 16;

/// What the `Range` field asks for, given the length of the file.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Wanted {
    /// Nothing usable: the whole file with 200.
    Whole,
    /// Ranges were asked for and none is inside the file: 416.
    Unsatisfiable,
    /// Inclusive `(first, last)` offsets: sorted, disjoint, not adjacent, at least one, and
    /// together fewer bytes than the file.
    Ranges(Vec<(u64, u64)>),
}

/// One range-spec as it was written.
enum Spec {
    /// `first-` or `first-last`.
    Between(u64, Option<u64>),
    /// `-n`: the last `n` bytes.
    Suffix(u64),
}

/// `values` are the `Range` fields. Anything but a single well-formed `bytes` field is `Whole`.
pub(crate) fn wanted<'v>(values: impl Iterator<Item = &'v [u8]>, len: u64) -> Wanted {
    let mut values = values;
    let (Some(value), None) = (values.next(), values.next()) else {
        return Wanted::Whole;
    };
    parse(value, len).unwrap_or(Wanted::Whole)
}

/// `None` for a malformed field. Malformed and unknown units alike lead to `Whole`.
fn parse(value: &[u8], len: u64) -> Option<Wanted> {
    let list = unit_list(trim(value))?;
    let mut count = 0usize;
    let mut specs: Vec<(u64, u64)> = Vec::new();
    for element in list.split(|&b| b == b',') {
        let element = trim(element);
        if element.is_empty() {
            continue;
        }
        count += 1;
        if count > MAX_SPECS {
            return None;
        }
        match spec(element)? {
            Spec::Between(first, last) => {
                // Past the end is not satisfiable; a last position past the end is cut.
                if first < len {
                    specs.push((first, last.unwrap_or(u64::MAX).min(len - 1)));
                }
            }
            Spec::Suffix(n) => {
                if n > 0 && len > 0 {
                    specs.push((len - n.min(len), len - 1));
                }
            }
        }
    }
    if count == 0 {
        return None;
    }
    if specs.is_empty() {
        return Some(Wanted::Unsatisfiable);
    }
    specs.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(specs.len());
    for (first, last) in specs {
        match merged.last_mut() {
            // Overlapping or adjacent: one range. `prev.1` is below `len`, so `+ 1` is safe.
            Some(prev) if first <= prev.1 + 1 => prev.1 = prev.1.max(last),
            _ => merged.push((first, last)),
        }
    }
    let covered = merged
        .iter()
        .fold(0u64, |n, &(f, l)| n.saturating_add(l - f + 1));
    // The parts add up to the file or more: the file is cheaper to send whole.
    if covered >= len {
        return Some(Wanted::Whole);
    }
    Some(Wanted::Ranges(merged))
}

/// `bytes=` and the range set after it. Any other unit gives `None`: not ours to answer.
fn unit_list(value: &[u8]) -> Option<&[u8]> {
    let unit = value.get(..5)?;
    if !unit.eq_ignore_ascii_case(b"bytes") {
        return None;
    }
    let rest = trim(value.get(5..)?);
    rest.strip_prefix(b"=").map(trim)
}

fn spec(element: &[u8]) -> Option<Spec> {
    if let Some(suffix) = element.strip_prefix(b"-") {
        return Some(Spec::Suffix(digits(suffix)?));
    }
    let dash = element.iter().position(|&b| b == b'-')?;
    let first_digits = element.get(..dash)?;
    let first = digits(first_digits)?;
    let rest = element.get(dash + 1..)?;
    if rest.is_empty() {
        return Some(Spec::Between(first, None));
    }
    let last = digits(rest)?;
    // "last < first" is an invalid range, not an unsatisfiable one. The positions are compared as
    // digits: both may be past what a u64 holds, and then their saturated values are equal.
    not_below(rest, first_digits).then_some(Spec::Between(first, Some(last)))
}

/// Whether the decimal number `last` is at least `first`. Both are digits.
fn not_below(last: &[u8], first: &[u8]) -> bool {
    let (last, first) = (without_zeros(last), without_zeros(first));
    (last.len(), last) >= (first.len(), first)
}

fn without_zeros(d: &[u8]) -> &[u8] {
    &d[d.iter().position(|&b| b != b'0').unwrap_or(d.len())..]
}

/// Decimal digits, saturating at `u64::MAX`. A huge first position is past any file, a huge
/// last position is cut to the end, and a huge suffix is the whole file.
fn digits(d: &[u8]) -> Option<u64> {
    if d.is_empty() || !d.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(d.iter().fold(0u64, |n, &b| {
        n.saturating_mul(10).saturating_add(u64::from(b - b'0'))
    }))
}
