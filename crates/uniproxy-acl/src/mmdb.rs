//! Databases in the format of MaxMind (`.mmdb`, version 2.0): what is known of the network of an address, for
//! `mmdb(file,path)`.
//!
//! A file has a binary tree, in which the bits of an address lead to a place in the data, then the data, and
//! at its end a description of itself. A file is as trusted as any other of the configuration, but it comes from
//! somewhere else: whatever is in it, a lookup ends after a bounded number of steps, reads nothing outside of
//! it, and at worst finds nothing.

use std::net::IpAddr;

/// The description begins behind the last one of these.
const MARK: &[u8] = b"\xab\xcd\xefMaxMind.com";
/// It is among so many bytes at the end.
const DESCRIPTION: usize = 128 * 1024;
/// Between the tree and the data.
const GAP: usize = 16;
/// The fields that one lookup may look at. Real ones look at a few dozen.
const STEPS: usize = 1 << 14;

mod kind {
    pub const POINTER: u8 = 1;
    pub const TEXT: u8 = 2;
    pub const DOUBLE: u8 = 3;
    pub const BYTES: u8 = 4;
    pub const U16: u8 = 5;
    pub const U32: u8 = 6;
    pub const MAP: u8 = 7;
    pub const I32: u8 = 8;
    pub const U64: u8 = 9;
    pub const U128: u8 = 10;
    pub const ARRAY: u8 = 11;
    pub const BOOLEAN: u8 = 14;
    pub const FLOAT: u8 = 15;
}

/// A database, whole in memory.
pub struct Database {
    bytes: Vec<u8>,
    /// Nodes of the tree, and the bits of one of their two records: 24, 28 or 32.
    nodes: usize,
    record: usize,
    /// The addresses in the tree have 128 bits.
    is_v6: bool,
    /// Where the addresses of IPv4 begin in it.
    v4: usize,
    /// The data: from here to there.
    data: (usize, usize),
    /// What it calls itself: `GeoLite2-Country`.
    pub name: String,
    /// When it was made, in seconds since 1970.
    pub made: u64,
}

impl std::fmt::Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Database({}, {} bytes)", self.name, self.bytes.len())
    }
}

/// A value, or a part of one that has no parts itself.
#[derive(Debug, Clone, PartialEq)]
pub enum Value<'a> {
    Text(&'a [u8]),
    Bytes(&'a [u8]),
    Unsigned(u128),
    Signed(i32),
    Real(f64),
    Bool(bool),
}

/// Fields one behind the other. Pointers count from its beginning.
#[derive(Clone, Copy)]
struct Section<'a>(&'a [u8]);

struct Field {
    kind: u8,
    /// Of what follows; the number of parts of a map or an array; the value of a boolean; where a pointer leads.
    size: usize,
    /// Where its content begins.
    at: usize,
}

impl<'a> Section<'a> {
    fn number(self, at: usize, len: usize) -> Option<usize> {
        let bytes = self.0.get(at..at.checked_add(len)?)?;
        Some(bytes.iter().fold(0, |n, b| n << 8 | usize::from(*b)))
    }

    /// The field at `at`, as it stands there.
    fn field(self, at: usize) -> Option<Field> {
        let first = *self.0.get(at)?;
        let (mut kind, bits, mut at) = (first >> 5, usize::from(first & 0x1f), at + 1);
        if kind == kind::POINTER {
            let (len, high) = (bits >> 3, bits & 7);
            let low = self.number(at, len + 1)?;
            let size = match len {
                0 => high << 8 | low,
                1 => (high << 16 | low) + 2048,
                2 => (high << 24 | low) + 526_336,
                _ => low,
            };
            return Some(Field { kind, size, at: at + len + 1 });
        }
        if kind == 0 {
            kind = self.0.get(at)?.checked_add(7)?;
            at += 1;
        }
        let (size, more) = match bits {
            29 => (29 + self.number(at, 1)?, 1),
            30 => (285 + self.number(at, 2)?, 2),
            31 => (65_821 + self.number(at, 3)?, 3),
            size => (size, 0),
        };
        Some(Field { kind, size, at: at + more })
    }

    /// The field that is meant at `at`: what a pointer leads to, which is no pointer again. And where the next one
    /// is, if this one has no content of its own there.
    fn meant(self, at: usize) -> Option<(Field, Option<usize>)> {
        let field = self.field(at)?;
        if field.kind != kind::POINTER {
            return Some((field, None));
        }
        let there = self.field(field.size)?;
        (there.kind != kind::POINTER).then_some((there, Some(field.at)))
    }

    /// Where the field behind the one at `at` is, whatever is in that.
    fn skip(self, mut at: usize, steps: &mut usize) -> Option<usize> {
        let mut left = 1_usize;
        while left > 0 {
            *steps = steps.checked_sub(1)?;
            let field = self.field(at)?;
            left -= 1;
            at = field.at;
            match field.kind {
                kind::POINTER | kind::BOOLEAN => {}
                kind::MAP => left = left.checked_add(field.size.checked_mul(2)?)?,
                kind::ARRAY => left = left.checked_add(field.size)?,
                _ => at = at.checked_add(field.size)?,
            }
        }
        Some(at)
    }

    /// The part of the value at `at` that `path` leads to.
    fn get<S: AsRef<str>>(self, mut at: usize, path: &[S], steps: &mut usize) -> Option<Value<'a>> {
        for part in path {
            let part = part.as_ref();
            let (field, _) = self.meant(at)?;
            at = field.at;
            match field.kind {
                kind::MAP => {
                    let mut left = field.size;
                    at = loop {
                        left = left.checked_sub(1)?;
                        *steps = steps.checked_sub(1)?;
                        let (key, behind) = self.meant(at)?;
                        let end = key.at.checked_add(key.size)?;
                        if key.kind != kind::TEXT {
                            return None;
                        }
                        let value = behind.unwrap_or(end);
                        if self.0.get(key.at..end)? == part.as_bytes() {
                            break value;
                        }
                        at = self.skip(value, steps)?;
                    };
                }
                kind::ARRAY => {
                    let index: usize = part.parse().ok()?;
                    if index >= field.size {
                        return None;
                    }
                    for _ in 0..index {
                        at = self.skip(at, steps)?;
                    }
                }
                _ => return None,
            }
        }
        self.value(self.meant(at)?.0)
    }

    fn value(self, field: Field) -> Option<Value<'a>> {
        let content = |most: usize| self.0.get(field.at..field.at.checked_add(field.size)?).filter(|c| c.len() <= most);
        // (Zeros in front of a number are left out.)
        let number = |most| content(most).map(|c| c.iter().fold(0_u128, |n, b| n << 8 | u128::from(*b)));
        Some(match field.kind {
            kind::TEXT => Value::Text(content(usize::MAX)?),
            kind::BYTES => Value::Bytes(content(usize::MAX)?),
            kind::U16 => Value::Unsigned(number(2)?),
            kind::U32 => Value::Unsigned(number(4)?),
            kind::U64 => Value::Unsigned(number(8)?),
            kind::U128 => Value::Unsigned(number(16)?),
            kind::I32 => Value::Signed(number(4)? as u32 as i32),
            kind::DOUBLE => Value::Real(f64::from_be_bytes(content(8)?.try_into().ok()?)),
            kind::FLOAT => Value::Real(f32::from_be_bytes(content(4)?.try_into().ok()?).into()),
            kind::BOOLEAN if field.size <= 1 => Value::Bool(field.size == 1),
            _ => return None,
        })
    }
}

impl Database {
    /// Reads what a file says of itself, and whether it is as large as it says.
    pub fn new(bytes: Vec<u8>) -> Result<Database, String> {
        let from = bytes.len().saturating_sub(DESCRIPTION);
        let mark = memchr::memmem::rfind(&bytes[from..], MARK).ok_or("is no MaxMind database (.mmdb)")? + from;
        let about = Section(&bytes[mark + MARK.len()..]);
        let field = |name: &str| about.get(0, &[name], &mut STEPS.clone());
        let number = |name: &str| match field(name) {
            Some(Value::Unsigned(n)) => usize::try_from(n).map_err(|_| format!("has a bad {name}")),
            _ => Err(format!("does not say its {name}")),
        };
        let version = number("binary_format_major_version")?;
        if version != 2 {
            return Err(format!("has version {version} of the format, and 2 is known"));
        }
        let (nodes, record) = (number("node_count")?, number("record_size")?);
        let is_v6 = match number("ip_version")? {
            4 => false,
            6 => true,
            other => return Err(format!("has addresses of version {other}")),
        };
        if !matches!(record, 24 | 28 | 32) {
            return Err(format!("has records of {record} bits"));
        }
        let data = nodes.checked_mul(record / 4).and_then(|tree| tree.checked_add(GAP)).filter(|data| *data <= mark).ok_or("is shorter than it says")?;
        let text = |name: &str| if let Some(Value::Text(text)) = field(name) { String::from_utf8_lossy(text).into_owned() } else { String::new() };
        let made = number("build_epoch").unwrap_or(0) as u64;
        let mut database = Database { name: text("database_type"), made, nodes, record, is_v6, v4: 0, data: (data, mark), bytes };
        if is_v6 {
            // (They are the addresses ::a.b.c.d there.)
            database.v4 = database.follow(0, 0, 96);
        }
        Ok(database)
    }

    /// The record of `node` for a bit.
    fn record(&self, node: usize, bit: bool) -> usize {
        let at = node * (self.record / 4);
        let byte = |i: usize| usize::from(self.bytes.get(at + i).copied().unwrap_or(0));
        match (self.record, bit) {
            (24, _) => (0..3).fold(0, |n, i| n << 8 | byte(if bit { 3 + i } else { i })),
            (28, false) => (byte(3) >> 4) << 24 | byte(0) << 16 | byte(1) << 8 | byte(2),
            (28, true) => (byte(3) & 15) << 24 | byte(4) << 16 | byte(5) << 8 | byte(6),
            _ => (0..4).fold(0, |n, i| n << 8 | byte(if bit { 4 + i } else { i })),
        }
    }

    /// Goes from `node` along the upper `len` bits of `bits`, as long as there are nodes.
    fn follow(&self, mut node: usize, bits: u128, len: u32) -> usize {
        for i in 0..len {
            if node >= self.nodes {
                break;
            }
            node = self.record(node, bits >> (127 - i) & 1 == 1);
        }
        node
    }

    /// What is known of `ip` under `path`, the names of the parts from the outside to the inside (a number for one
    /// of a list). `None`: nothing, or it has parts itself.
    pub fn get<S: AsRef<str>>(&self, ip: IpAddr, path: &[S]) -> Option<Value<'_>> {
        let end = match ip.to_canonical() {
            IpAddr::V4(ip) => self.follow(self.v4, u128::from(u32::from(ip)) << 96, 32),
            IpAddr::V6(_) if !self.is_v6 => return None,
            IpAddr::V6(ip) => self.follow(0, ip.into(), 128),
        };
        // (The number of nodes itself means that nothing is known.)
        let at = end.checked_sub(self.nodes)?.checked_sub(GAP)?;
        Section(&self.bytes[self.data.0..self.data.1]).get(at, path, &mut STEPS.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoded(bytes: &[u8]) -> Option<Value<'_>> {
        Section(bytes).get::<&str>(0, &[], &mut 100)
    }

    /// The examples of the format's own tests.
    #[test]
    fn values_are_read_as_the_format_says() {
        let long = |head: &[u8], n: usize| [head, &vec![b'x'; n]].concat();
        for (bytes, n) in [(long(&[0x40], 0), 0), (long(&[0x5b], 27), 27), (long(&[0x5d, 0], 29), 29), (long(&[0x5d, 1], 30), 30), (long(&[0x5e, 0, 0xd7], 500), 500), (long(&[0x5e, 6, 0xb3], 2000), 2000), (long(&[0x5f, 0, 0x10, 0x53], 70_000), 70_000)] {
            assert_eq!(decoded(&bytes), Some(Value::Text(&vec![b'x'; n])), "{n}");
        }
        for (bytes, value) in [
            (&[0x43, 0xe4, 0xba, 0xba][..], Value::Text("人".as_bytes())),
            (&[0xa0], Value::Unsigned(0)),
            (&[0xa2, 1, 0xf4], Value::Unsigned(500)),
            (&[0xc3, 0xff, 0xff, 0xff], Value::Unsigned(16_777_215)),
            (&[2, 2, 0x2a, 0x78], Value::Unsigned(10_872)),
            (&[0x10, 3, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], Value::Unsigned(u128::MAX)),
            (&[0, 1], Value::Signed(0)),
            (&[4, 1, 0xff, 0xff, 0xff, 0xff], Value::Signed(-1)),
            (&[1, 1, 0xff], Value::Signed(255)),
            (&[0, 7], Value::Bool(false)),
            (&[1, 7], Value::Bool(true)),
            (&[0x68, 0x40, 4, 0, 0, 0, 0, 0, 0], Value::Real(2.5)),
            (&[4, 8, 0x3f, 0x80, 0, 0], Value::Real(1.0)),
        ] {
            assert_eq!(decoded(bytes), Some(value), "{bytes:?}");
        }
        for (bytes, to) in [
            (&[0x20, 0][..], 0),
            (&[0x23, 0xff], 1023),
            (&[0x28, 3, 0xc9], 3017),
            (&[0x2f, 0xf7, 0xfb], 524_283),
            (&[0x2f, 0xff, 0xff], 526_335),
            (&[0x37, 0xf7, 0xf7, 0xfe], 134_217_726),
            (&[0x38, 0x7f, 0xff, 0xff, 0xff], 2_147_483_647),
        ] {
            assert_eq!(Section(bytes).field(0).map(|f| (f.kind, f.size, f.at)), Some((kind::POINTER, to, bytes.len())), "{bytes:?}");
        }
        // {"en": "Foo", "zh": ["人", {"a": true}]}, with a pointer for the second name.
        let map = [&[0xe2, 0x42][..], b"en", &[0x43], b"Foo", &[0x20, 24, 2, 4, 0x43], "人".as_bytes(), &[0xe1, 0x41, b'a', 1, 7], &[0; 3], &[0x42], b"zh"].concat();
        assert_eq!(map[24], 0x42, "where the pointer leads");
        let get = |path: &[&str]| Section(&map).get(0, path, &mut 100);
        assert_eq!((get(&["en"]), get(&["zh", "0"]), get(&["zh", "1", "a"])), (Some(Value::Text(b"Foo")), Some(Value::Text("人".as_bytes())), Some(Value::Bool(true))));
        for nothing in [&["de"][..], &["zh"], &["zh", "2"], &["zh", "x"], &["en", "x"], &[]] {
            assert_eq!(get(nothing), None, "{nothing:?}");
        }
    }

    #[test]
    fn what_makes_no_sense_ends() {
        // A pointer to itself and to another, a list of a million, a map without its end, numbers that are too long.
        for bytes in [&[0x20, 0][..], &[0x20, 2, 0x20, 0], &[0x1f, 4, 0xff, 0xff, 0xff], &[0xff, 0xff, 0xff, 0xff, 0x41, b'a'], &[0xc5, 1, 1, 1, 1, 1], &[0x67, 0], &[2, 7], &[0, 0xff], &[0], &[], &[0x5f]] {
            for path in [&[][..], &["a"], &["1000000"]] {
                assert_eq!(Section(bytes).get(0, path, &mut STEPS.clone()), None, "{bytes:?}");
            }
        }
        // Lists in lists in lists.
        let deep = [&[1, 4].repeat(100_000)[..], &[0xa0]].concat();
        assert_eq!(Section(&deep).skip(0, &mut STEPS.clone()), None);
        assert_eq!(Section(&deep).skip(0, &mut 1_000_000), Some(deep.len()));
    }
}
