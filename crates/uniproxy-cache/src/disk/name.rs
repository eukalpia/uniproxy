//! What the files are called: by hashes alone, never by anything that a client has sent.
//!
//! `ab/cd/<resource>-<scope>-<vary>-<variant>.<version>`, where `abcd` is how the hash of the resource
//! begins. All answers for a resource are in one directory and begin alike, so that they can be
//! found there without knowing them. Two keys with the same hashes cost each other a miss: the file
//! has the key inside, and that is compared.

use crate::key::Primary;

/// Of the format of a file. One with another number is not read, and removed.
pub(super) const VERSION: u32 = 1;

/// Where the answers to a request are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Place {
    pub resource: u128,
    pub scope: u64,
}

/// One file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Name {
    pub place: Place,
    /// What the answer varies on (see `key`), and a hash of the values that it is for.
    pub vary: u8,
    pub variant: u64,
}

/// What a name in the directory is.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Stored(Name),
    /// Of a process that was given this number, and that may still write it.
    Temporary(u64),
    /// Of another version of the format.
    Old,
    /// Not ours: it is left alone.
    Foreign,
}

/// The first bytes of a hash of `bytes`. `what` keeps the hashes of different things apart.
fn hash<const N: usize>(what: u8, bytes: &[u8]) -> [u8; N] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[what]).update(bytes);
    let mut out = [0; N];
    out.copy_from_slice(&hasher.finalize().as_bytes()[..N]);
    out
}

impl Place {
    pub fn of(primary: &Primary) -> Place {
        Place { resource: u128::from_be_bytes(hash(0, primary.resource())), scope: u64::from_be_bytes(hash(1, primary.scope())) }
    }

    /// The directory of its resource.
    pub fn dir(&self) -> String {
        let hex = format!("{:032x}", self.resource);
        format!("{}/{}", &hex[..2], &hex[2..4])
    }

    /// How the names of all the files of its resource begin.
    pub fn beginning(&self) -> String {
        format!("{:032x}-", self.resource)
    }
}

impl Name {
    pub fn new(place: Place, vary: u8, variant: &[u8]) -> Name {
        Name { place, vary, variant: variant_hash(variant) }
    }

    fn file(&self) -> String {
        let Name { place: Place { resource, scope }, vary, variant } = self;
        format!("{resource:032x}-{scope:016x}-{vary:x}-{variant:016x}.{VERSION}")
    }

    pub fn path(&self) -> String {
        format!("{}/{}", self.place.dir(), self.file())
    }

    /// The name until the file is whole. `process` is a number of this process alone.
    pub fn temporary(&self, process: u64, n: u64) -> String {
        format!("{}.{process:016x}.{n:x}.tmp", self.path())
    }
}

/// What a directory of the first level is.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum DirKind {
    Ours,
    /// All that was in it has been given up.
    Emptied,
    Foreign,
}

/// The name of such a directory once it is given up.
pub(super) fn emptied(dir: &str, process: u64, n: u64) -> String {
    format!("{dir}.{process:016x}.{n:x}.old")
}

pub(super) fn dir_kind(name: &[u8]) -> DirKind {
    let parse = || {
        let (_, rest) = digits(name, 2)?;
        if rest.is_empty() {
            return Some(DirKind::Ours);
        }
        let (_, rest) = digits(rest.strip_prefix(b".")?, 16)?;
        let n = rest.strip_prefix(b".")?.strip_suffix(b".old")?;
        digits(n, n.len()).filter(|_| n.len() <= 16).map(|_| DirKind::Emptied)
    };
    parse().unwrap_or(DirKind::Foreign)
}

pub(super) fn variant_hash(variant: &[u8]) -> u64 {
    u64::from_be_bytes(hash(2, variant))
}

/// So many digits of `hex`, and what is behind them.
fn digits(hex: &[u8], n: usize) -> Option<(u128, &[u8])> {
    let (digits, rest) = hex.split_at_checked(n)?;
    let is_ours = |b: &u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    let digits = std::str::from_utf8(digits).ok().filter(|d| !d.is_empty() && d.bytes().all(|b| is_ours(&b)))?;
    Some((u128::from_str_radix(digits, 16).ok()?, rest))
}

/// What the file `name` of some directory is.
pub(super) fn kind(name: &[u8]) -> Kind {
    parse(name).unwrap_or(Kind::Foreign)
}

fn parse(name: &[u8]) -> Option<Kind> {
    let (resource, rest) = digits(name, 32)?;
    let (scope, rest) = digits(rest.strip_prefix(b"-")?, 16)?;
    let (vary, rest) = digits(rest.strip_prefix(b"-")?, 1)?;
    let (variant, rest) = digits(rest.strip_prefix(b"-")?, 16)?;
    let mut parts = rest.strip_prefix(b".")?.split(|b| *b == b'.');
    let version = std::str::from_utf8(parts.next()?).ok()?;
    if version.is_empty() || version.len() > 9 || !version.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (None, ..) if version != VERSION.to_string() => Some(Kind::Old),
        (None, ..) => {
            let place = Place { resource, scope: u64::try_from(scope).ok()? };
            Some(Kind::Stored(Name { place, vary: u8::try_from(vary).ok()?, variant: u64::try_from(variant).ok()? }))
        }
        (Some(process), Some(n), Some(b"tmp"), None) if process.len() == 16 && (1..=16).contains(&n.len()) => {
            digits(n, n.len())?;
            Some(Kind::Temporary(u64::try_from(digits(process, 16)?.0).ok()?))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name() -> Name {
        Name::new(Place { resource: 0xabcd_0000_0000_0000_0000_0000_0000_0001, scope: 7 }, 5, b"gzip")
    }

    #[test]
    fn a_name_reads_back() {
        let path = name().path();
        assert!(path.starts_with("ab/cd/abcd0000"), "{path}");
        assert_eq!(kind(&path.as_bytes()[6..]), Kind::Stored(name()));
        assert!(path[6..].starts_with(&name().place.beginning()));
        assert_eq!(kind(&name().temporary(9, 300).as_bytes()[6..]), Kind::Temporary(9));
    }

    #[test]
    fn what_is_not_ours_is_told_apart() {
        let path = name().path();
        let ours = &path[6..];
        assert_eq!(kind(format!("{}.2", ours.strip_suffix(".1").unwrap()).as_bytes()), Kind::Old);
        let upper = ours.to_uppercase();
        let long = format!("{ours}x");
        let short = &ours[1..];
        for foreign in ["", ".", "index.html", &upper, &long, short, &format!("{ours}.tmp"), &format!("{ours}.x.1.tmp"), &format!("{ours}.0000000000000009..tmp"), &format!("{ours}.0000000000000009.1.tmp.gz")] {
            assert_eq!(kind(foreign.as_bytes()), Kind::Foreign, "{foreign}");
        }
        assert_eq!(kind(&[0xff; 70]), Kind::Foreign);
    }

    #[test]
    fn directories_are_told_apart() {
        assert_eq!((dir_kind(b"ab"), dir_kind(b"0f")), (DirKind::Ours, DirKind::Ours));
        assert_eq!(dir_kind(emptied("ab", 7, 300).as_bytes()), DirKind::Emptied);
        for foreign in ["", "a", "abc", "AB", "xy", "..", "ab.old", "ab.1.1.old", "ab.0000000000000007..old", "ab.0000000000000007.1.older"] {
            assert_eq!(dir_kind(foreign.as_bytes()), DirKind::Foreign, "{foreign}");
        }
    }

    #[test]
    fn a_name_has_nothing_of_the_request() {
        let view = |target: &'static [u8]| crate::view::RequestView {
            method: b"GET",
            scheme: b"https",
            host: b"../../etc",
            target,
            scope: b"/",
            version_at_least_1_1: true,
            has_body: false,
            headers: &[],
        };
        let of = |target| Name::new(Place::of(&Primary::of(&view(target))), 0, b"").path();
        let path = of(b"/../../passwd");
        assert!(path.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'-' | b'.' | b'/')) && !path.contains(".."), "{path}");
        assert_ne!(path, of(b"/../../passwe"));
    }
}
