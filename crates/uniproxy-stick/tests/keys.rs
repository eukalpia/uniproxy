//! Key normalisation per key type, checked through the table: two keys that normalise to the
//! same bytes must address the same entry, and `StickEntry::key` shows the stored bytes.
//!
//! Rules (from `reference/haproxy/src/stick_table.c`, `stksess_setkey`):
//! - string: bytes up to the first NUL, cut to `len - 1`, then zero-padded to `len`;
//! - binary: copied to `len` bytes, zero-padded when shorter, cut when longer;
//! - ip (IPv4) is 4 bytes, ipv6 is 16 bytes, an IPv4 address in an ipv6 table is mapped to
//!   `::ffff:a.b.c.d`;
//! - integer is 4 bytes (big-endian here; only equality matters inside a table).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use uniproxy_stick::{Key, KeyType, StickError, StickTable, TableSchema};

fn table(key_type: KeyType, key_len: usize) -> StickTable {
    let s = TableSchema {
        name: "k".into(),
        key_type,
        key_len,
        size: 64,
        expire: Duration::from_secs(60),
        nopurge: false,
        peers: false,
        data: vec![],
        gpc_rate_len: 0,
    };
    StickTable::with_shards(s, 1).unwrap()
}

#[test]
fn ipv4_key_is_four_bytes_and_ipv6_table_maps_it() {
    let v4 = Ipv4Addr::new(10, 1, 2, 3);
    let t = table(KeyType::Ip, 0);
    let e = t.lookup_or_insert(&Key::Ip(IpAddr::V4(v4)), 0).unwrap();
    assert_eq!(e.key(), &[10, 1, 2, 3]);

    let t6 = table(KeyType::Ipv6, 0);
    let mapped: Ipv6Addr = v4.to_ipv6_mapped();
    let e6 = t6.lookup_or_insert(&Key::Ip(IpAddr::V4(v4)), 0).unwrap();
    assert_eq!(e6.key(), &mapped.octets());
    // The same address written as an IPv6 key addresses the same entry.
    assert!(t6.lookup(&Key::Ip(IpAddr::V6(mapped))).unwrap().is_some());
}

#[test]
fn an_ipv4_table_knows_an_address_that_is_written_as_ipv6() {
    let t = table(KeyType::Ip, 0);
    t.lookup_or_insert(&Key::Ip("192.0.2.7".parse().unwrap()), 0).unwrap();
    // The forms of `v6tov4` in tools.c: mapped, compatible, 6to4.
    for same in ["::ffff:192.0.2.7", "::192.0.2.7", "2002:c000:207::1"] {
        let found = t.lookup(&Key::Ip(same.parse().unwrap())).unwrap();
        assert_eq!(found.expect(same).key(), &[192, 0, 2, 7], "{same}");
    }
    assert!(t.lookup(&Key::Ip("::ffff:192.0.2.8".parse().unwrap())).unwrap().is_none());
    assert!(t.lookup(&Key::Ip("::fffe:192.0.2.7".parse().unwrap())).is_err(), "an address of IPv6 alone");
}

#[test]
fn ipv6_address_is_rejected_by_ipv4_table() {
    let t = table(KeyType::Ip, 0);
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    assert!(matches!(
        t.lookup_or_insert(&Key::Ip(v6), 0),
        Err(StickError::Key(_))
    ));
}

#[test]
fn integer_keys_are_exact() {
    let t = table(KeyType::Integer, 0);
    t.lookup_or_insert(&Key::Int(-1), 0).unwrap();
    assert!(t.lookup(&Key::Int(1)).unwrap().is_none());
    assert!(t.lookup(&Key::Int(-1)).unwrap().is_some());
    assert_eq!(
        t.lookup_or_insert(&Key::Int(7), 0).unwrap().key(),
        &7i32.to_be_bytes()
    );
}

#[test]
fn string_keys_stop_at_nul_and_truncate_to_len_minus_one() {
    let t = table(KeyType::String, 8);
    let e = t.lookup_or_insert(&Key::Str(b"abc"), 0).unwrap();
    // Stored padded to the table length.
    assert_eq!(e.key(), b"abc\0\0\0\0\0");
    // Bytes after a NUL are not part of the key.
    assert!(t.lookup(&Key::Str(b"abc\0zzz")).unwrap().is_some());
    // Longer than len - 1 = 7 bytes: only the first 7 count.
    let long = t.lookup_or_insert(&Key::Str(b"abcdefgh"), 0).unwrap();
    assert_eq!(long.key(), b"abcdefg\0");
    assert!(t.lookup(&Key::Str(b"abcdefgZZ")).unwrap().is_some());
    assert!(t.lookup(&Key::Str(b"abcdefX")).unwrap().is_none());
}

#[test]
fn binary_keys_pad_short_input_and_cut_long_input() {
    let t = table(KeyType::Binary, 4);
    let e = t.lookup_or_insert(&Key::Bin(&[1]), 0).unwrap();
    assert_eq!(e.key(), &[1, 0, 0, 0]);
    assert!(
        t.lookup(&Key::Bin(&[1, 0, 0, 0])).unwrap().is_some(),
        "padding equals zeros"
    );
    assert!(
        t.lookup(&Key::Bin(&[1, 0, 0, 0, 9, 9])).unwrap().is_some(),
        "extra bytes are cut"
    );
    assert!(t.lookup(&Key::Bin(&[1, 0, 0, 1])).unwrap().is_none());
}

#[test]
fn key_of_the_wrong_kind_is_an_error() {
    let s = table(KeyType::String, 8);
    assert!(matches!(
        s.lookup(&Key::Int(3)),
        Err(uniproxy_stick::KeyError::WrongType { .. })
    ));
    let b = table(KeyType::Binary, 4);
    assert!(matches!(
        b.lookup(&Key::Str(b"abcd")),
        Err(uniproxy_stick::KeyError::WrongType { .. })
    ));
    let i = table(KeyType::Integer, 0);
    assert!(matches!(
        i.lookup(&Key::Bin(&[0; 4])),
        Err(uniproxy_stick::KeyError::WrongType { .. })
    ));
}
