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

/// Calls `f` with `sample` as a key of a table of `kind`, converted as HAProxy's
/// `smp_to_stkey` converts it. `None` when the sample cannot be converted.
pub(super) fn with_key<R>(kind: KeyType, sample: &Sample<'_>, f: impl FnOnce(&Key<'_>) -> R) -> Option<R> {
    let converted = cast(sample.clone(), kind_of(kind))?;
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
pub(super) fn key_from_stored(kind: KeyType, bytes: &[u8]) -> Option<Key<'_>> {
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
pub(super) fn sample_of(kind: KeyType, bytes: &[u8]) -> Sample<'static> {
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
pub(super) fn castable(from: Kind, to: KeyType) -> bool {
    uniproxy_acl::cast::castable(from, kind_of(to))
}

/// The sample converted to the key type of a table, owned: what a stored key is made of.
pub(super) fn converted(kind: KeyType, sample: &Sample<'_>) -> Option<Sample<'static>> {
    cast(sample.clone(), kind_of(kind)).map(Sample::into_owned)
}
