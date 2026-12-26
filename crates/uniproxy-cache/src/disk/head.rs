//! How a file begins: whose answer it is, and what is known of it. The body follows.
//!
//! All numbers are little endian. The checksum tells of a file that is damaged, and as the head is
//! written last, of one that was never finished. It does not keep out who may write to the files:
//! the rights of the directory do.

use super::name::VERSION;
use crate::view::Header;

const MAGIC: &[u8; 8] = b"UPcache\n";
/// The part in front of the key: it always has this length.
const FIXED: usize = 80;
const CHECKSUM: usize = 32;
/// So much tells how long a head is.
pub(super) const TELLS_LENGTH: usize = 16;
/// No head is longer: an answer that would have such a one is not stored.
const MOST: usize = 256 * 1024;

/// The head of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// The key of the request that it answers.
    pub primary: Vec<u8>,
    /// What the answer varies on, and the values that it is for (see `key`).
    pub vary: u8,
    pub variant: Vec<u8>,
    /// Without the length.
    pub headers: Vec<Header>,
    /// As in an entry in memory: when the answer came, how old it was then, and how old it may become.
    pub response_time: u64,
    pub initial_age: u64,
    pub lifetime: u64,
    /// The length of the body, and its checksum.
    pub len: u64,
    pub sum: [u8; 16],
}

/// A name as the cache keeps it: a token of small letters (RFC 9110 5.6.2).
fn is_name(name: &[u8]) -> bool {
    let good = |b: &u8| matches!(b, b'a'..=b'z' | b'0'..=b'9') || b"!#$%&'*+-.^_`|~".contains(b);
    !name.is_empty() && name.iter().all(good)
}

/// Nothing in it ends the line that it will stand in.
fn is_value(value: &[u8]) -> bool {
    !value.iter().any(|b| matches!(b, b'\r' | b'\n' | 0))
}

/// Takes numbers and stretches of bytes off the front.
struct Reading<'a>(&'a [u8]);

impl<'a> Reading<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(taken)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.bytes(N)?.try_into().ok()
    }

    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_le_bytes)
    }

    fn length(&mut self) -> Option<usize> {
        usize::try_from(u32::from_le_bytes(self.array()?)).ok()
    }

    /// A length and as many bytes.
    fn sized(&mut self) -> Option<&'a [u8]> {
        let n = self.length()?;
        self.bytes(n)
    }
}

impl Head {
    /// The second at which the answer is not fresh any more.
    pub fn fresh_until(&self) -> u64 {
        self.response_time.saturating_add(self.lifetime.saturating_sub(self.initial_age))
    }

    /// How long the head is. It does not depend on the body.
    pub fn size(&self) -> usize {
        let fields: usize = self.headers.iter().map(|h| 8 + h.name.len() + h.value.len()).sum();
        FIXED + 8 + self.primary.len() + self.variant.len() + fields + CHECKSUM
    }

    /// `None`: it is too long.
    pub fn encode(&self) -> Option<Vec<u8>> {
        let size = self.size();
        let number = |n: usize| u32::try_from(n).ok().map(u32::to_le_bytes);
        if size > MOST {
            return None;
        }
        let mut out = Vec::with_capacity(size);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&number(size)?);
        for n in [self.len, self.response_time, self.initial_age, self.lifetime] {
            out.extend_from_slice(&n.to_le_bytes());
        }
        out.extend_from_slice(&self.sum);
        out.extend_from_slice(&u64::from(self.vary).to_le_bytes());
        out.extend_from_slice(&u64::try_from(self.headers.len()).ok()?.to_le_bytes());
        debug_assert_eq!(out.len(), FIXED);
        let fields = self.headers.iter().flat_map(|h| [&h.name, &h.value]);
        for bytes in [&self.primary, &self.variant].into_iter().chain(fields) {
            out.extend_from_slice(&number(bytes.len())?);
            out.extend_from_slice(bytes);
        }
        out.extend_from_slice(blake3::hash(&out).as_bytes());
        debug_assert_eq!(out.len(), size);
        Some(out)
    }

    /// How long the head is that begins with `first`. `None`: this is none that we can read.
    pub fn length(first: &[u8]) -> Option<usize> {
        let mut first = Reading(first);
        let ours = first.bytes(MAGIC.len())? == MAGIC && first.array()? == VERSION.to_le_bytes();
        first.length().filter(|n| ours && (FIXED + CHECKSUM..=MOST).contains(n))
    }

    /// Reads the head at the beginning of `bytes`. `None`: it is damaged, or not all of it is there.
    pub fn decode(bytes: &[u8]) -> Option<Head> {
        let bytes = bytes.get(..Head::length(bytes)?)?;
        let (told, checksum) = bytes.split_at_checked(bytes.len() - CHECKSUM)?;
        if blake3::hash(told).as_bytes() != checksum {
            return None;
        }
        let mut rest = Reading(told.get(TELLS_LENGTH..)?);
        let [len, response_time, initial_age, lifetime] = [rest.u64()?, rest.u64()?, rest.u64()?, rest.u64()?];
        let sum = rest.array()?;
        let (vary, count) = (u8::try_from(rest.u64()?).ok()?, rest.u64()?);
        let (primary, variant) = (rest.sized()?.to_vec(), rest.sized()?.to_vec());
        let mut headers = Vec::new();
        for _ in 0..count {
            let (name, value) = (rest.sized()?, rest.sized()?);
            if !is_name(name) || !is_value(value) {
                return None;
            }
            headers.push(Header { name: name.to_vec(), value: value.to_vec() });
        }
        let is_whole = rest.0.is_empty() && initial_age < lifetime;
        is_whole.then_some(Head { primary, vary, variant, headers, response_time, initial_age, lifetime, len, sum })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head() -> Head {
        let header = |name: &str, value: &str| Header { name: name.into(), value: value.into() };
        Head {
            primary: b"key".to_vec(),
            vary: 1,
            variant: b"\0\0\0\x04gzip".to_vec(),
            headers: vec![header("content-type", "text/plain"), header("etag", "\"a\""), header("x-empty", "")],
            response_time: 1_700_000_000,
            initial_age: 5,
            lifetime: 60,
            len: 11,
            sum: [7; 16],
        }
    }

    #[test]
    fn a_head_reads_back() {
        let bytes = head().encode().unwrap();
        assert_eq!((bytes.len(), Head::length(&bytes[..TELLS_LENGTH])), (head().size(), Some(bytes.len())));
        assert_eq!(Head::decode(&[&bytes[..], b"hello world"].concat()), Some(head()));
        assert_eq!(head().fresh_until(), 1_700_000_055);
    }

    #[test]
    fn a_head_that_was_changed_anywhere_is_none() {
        let bytes = head().encode().unwrap();
        for at in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[at] ^= 1;
            assert_eq!(Head::decode(&bad), None, "byte {at}");
            assert_eq!(Head::decode(&bytes[..at]), None, "cut at {at}");
        }
        assert_eq!(Head::decode(&vec![0; 4096]), None, "what was never written");
    }

    /// Whoever computes the checksum anew still gets nothing into an answer that is no field of it.
    #[test]
    fn a_field_that_would_break_the_answer_is_refused() {
        let with = |name: &[u8], value: &[u8]| {
            let mut head = head();
            head.headers.push(Header { name: name.to_vec(), value: value.to_vec() });
            Head::decode(&head.encode().unwrap())
        };
        assert!(with(b"x-a", b"\xc3\xbc b").is_some());
        for (name, value) in [(&b""[..], &b"v"[..]), (b"X-A", b"v"), (b"a b", b"v"), (b"a:", b"v"), (b"a", b"v\r\nb: c"), (b"a", b"\0")] {
            assert_eq!(with(name, value), None, "{name:?} {value:?}");
        }
        let mut old = head();
        old.initial_age = old.lifetime;
        assert_eq!(Head::decode(&old.encode().unwrap()), None, "it was never fresh");
    }

    #[test]
    fn a_head_has_a_bound() {
        let mut long = head();
        long.headers.push(Header { name: b"x".to_vec(), value: vec![b'v'; MOST] });
        assert_eq!(long.encode(), None);
        let mut bytes = head().encode().unwrap();
        bytes[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(Head::length(&bytes), None);
    }
}
