//! Keys between samples, table keys and the values `sc_key` returns.

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use uniproxy_acl::cast::cast;
use uniproxy_acl::sample::{Kind, Sample};
use uniproxy_stick::{Key, KeyType};

/// The sample kind a table of `kind` keys by.
fn kind_of(kind: KeyType) -> Kind {
    match kind {
        KeyType::Ip | KeyType::Ipv6 => Kind::Ip,
        KeyType::Integer => Kind::Int,
        KeyType::String => Kind::Str,
        KeyType::Binary => Kind::Bin,
    }
}

/// The sample as the kind of the table. The key of an address is that of the client, however the
/// address is written: `::ffff:192.0.2.1` is 192.0.2.1 also as a text.
fn in_kind<'a>(kind: KeyType, sample: &Sample<'a>) -> Option<Sample<'a>> {
    let sample = match sample {
        Sample::Ip(ip) => Sample::Ip(ip.to_canonical()),
        other => other.clone(),
    };
    cast(sample, kind_of(kind))
}

/// Calls `f` with `sample` as a key of a table of `kind`, converted as HAProxy's
/// `smp_to_stkey` converts it. `None` when the sample cannot be converted.
pub fn with_key<R>(kind: KeyType, sample: &Sample<'_>, f: impl FnOnce(&Key<'_>) -> R) -> Option<R> {
    let converted = in_kind(kind, sample)?;
    let key = match (kind, &converted) {
        (KeyType::Ip | KeyType::Ipv6, Sample::Ip(ip)) => Key::Ip(*ip),
        // An integer keeps its low 32 bits, as HAProxy stores it.
        (KeyType::Integer, Sample::Int(i)) => Key::Int(*i as i32),
        (KeyType::String, Sample::Str(b)) => Key::Str(b),
        (KeyType::Binary, Sample::Bin(b)) => Key::Bin(b),
        _ => return None,
    };
    Some(f(&key))
}

/// The key that stored bytes `bytes` (normalised by the table) stand for, in the table's type.
pub fn key_from_stored(kind: KeyType, bytes: &[u8]) -> Option<Key<'_>> {
    Some(match kind {
        KeyType::Ip => Key::Ip(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?))),
        KeyType::Ipv6 => Key::Ip(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?))),
        KeyType::Integer => Key::Int(i32::from_be_bytes(<[u8; 4]>::try_from(bytes).ok()?)),
        KeyType::String => Key::Str(bytes),
        KeyType::Binary => Key::Bin(bytes),
    })
}

/// The stored key as a sample (`sc_key`): an address, an integer, or the bytes up to the first
/// NUL for a string. Allocates only for strings and binaries.
pub fn sample_of(kind: KeyType, bytes: &[u8]) -> Sample<'static> {
    match key_from_stored(kind, bytes) {
        Some(Key::Ip(ip)) => Sample::Ip(ip),
        Some(Key::Int(i)) => Sample::Int(i64::from(i)),
        Some(Key::Str(s)) => {
            let cut = s.iter().position(|&b| b == 0).unwrap_or(s.len());
            Sample::Str(Cow::Owned(s[..cut].to_vec()))
        }
        _ => Sample::Bin(Cow::Owned(bytes.to_vec())),
    }
}

/// Whether a sample of type `from` can be a key of a table of type `to`.
pub fn castable(from: Kind, to: KeyType) -> bool {
    uniproxy_acl::cast::castable(from, kind_of(to))
}

/// The sample converted to the key type of a table, owned: what a stored key is made of.
pub fn converted(kind: KeyType, sample: &Sample<'_>) -> Option<Sample<'static>> {
    in_kind(kind, sample).map(Sample::into_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_has_one_key_however_its_address_is_written() {
        let ip = |text: &str| Sample::Ip(text.parse().unwrap());
        for kind in [KeyType::String, KeyType::Binary, KeyType::Integer] {
            let short = converted(kind, &ip("192.0.2.7")).unwrap();
            let long = ip("::ffff:192.0.2.7");
            assert_eq!(converted(kind, &long).as_ref(), Some(&short), "{kind:?}");
            assert_eq!(with_key(kind, &long, |k| format!("{k:?}")), with_key(kind, &short, |k| format!("{k:?}")), "{kind:?}");
        }
        let own = with_key(KeyType::String, &ip("2001:db8::7"), |k| *k == Key::Str(b"2001:db8::7"));
        assert_eq!(own, Some(true));
    }
}
