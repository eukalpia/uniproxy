//! A large file in pieces (`slice`): each is stored as an answer of its own, under the key of the whole and its
//! place in it.

use crate::headers::{parse_u64, trim_ows};
use crate::policy::Decision;
use crate::view::Header;

/// The piece that is asked for: from this byte on, so many at most.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Slice {
    pub first: u64,
    pub len: u64,
}

/// `bytes 0-9/100`: the first and the last one, and how many there are in all. `None` for all else, and for a
/// server that does not know the length.
pub(crate) fn content_range(headers: &[Header]) -> Option<(u64, u64, u64)> {
    let mut fields = headers.iter().filter(|h| h.name == b"content-range").map(|h| trim_ows(&h.value));
    let (Some(value), None) = (fields.next(), fields.next()) else { return None };
    let (unit, range) = value.split_at_checked(6)?;
    let mut parts = range.splitn(2, |b| *b == b'/');
    let (range, total) = (parts.next()?, parse_u64(parts.next()?)?);
    let mut ends = range.splitn(2, |b| *b == b'-');
    let (first, last) = (parse_u64(ends.next()?)?, parse_u64(ends.next()?)?);
    (unit.eq_ignore_ascii_case(b"bytes ") && first <= last && last < total).then_some((first, last, total))
}

impl Slice {
    /// The range of bytes to ask for.
    pub fn range(&self) -> String {
        format!("bytes={}-{}", self.first, self.first.saturating_add(self.len - 1))
    }

    /// How long the body of the answer has to be. `None`: it is another part than the one that was asked for.
    pub fn length_of(&self, answer: &Decision) -> Option<u64> {
        let (first, last, total) = content_range(&answer.shown.headers)?;
        let expected = self.first.saturating_add(self.len).min(total) - 1;
        let len = last - first + 1;
        (first == self.first && last == expected && answer.content_length.is_none_or(|told| told == len)).then_some(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_content_range_is_read_strictly() {
        let of = |values: &[&str]| content_range(&values.iter().map(|v| Header { name: b"content-range".to_vec(), value: v.as_bytes().to_vec() }).collect::<Vec<_>>());
        assert_eq!(of(&["bytes 0-9/100"]), Some((0, 9, 100)));
        assert_eq!(of(&["Bytes 99-99/100"]), Some((99, 99, 100)));
        for bad in ["bytes 0-9/*", "bytes */100", "bytes 9-0/100", "bytes 0-100/100", "items 0-9/100", "bytes 0-9", "0-9/100", "bytes=0-9/100", "bytes 0-9/100/100", "bytes  0-9/100", ""] {
            assert_eq!(of(&[bad]), None, "{bad}");
        }
        assert_eq!(of(&["bytes 0-9/100", "bytes 0-9/100"]), None);
        assert_eq!(of(&[]), None);
    }
}
