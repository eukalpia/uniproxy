//! The message: what is written is what the RFC says, and nothing else is read.

use std::net::IpAddr;
use std::time::Duration;

use proptest::prelude::*;
use uniproxy_vrrp::packet::{self, Bad, Envelope, Every, Sum, TTL, build, open_ipv4, parse};

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn every(ms: u64) -> Every {
    Every::new(Duration::from_millis(ms)).unwrap()
}

fn v4() -> Envelope {
    Envelope { from: ip("10.0.0.1"), to: ip("224.0.0.18"), ttl: TTL }
}

fn v6() -> Envelope {
    Envelope { from: ip("fe80::1"), to: ip("ff02::12"), ttl: TTL }
}

fn message(e: &Envelope, addresses: &[IpAddr]) -> Vec<u8> {
    build(51, 100, every(1000), addresses.iter().copied(), e.from, e.to, Sum::WithHeader)
}

/// Writes the right checksum into a message that has been changed.
fn seal(message: &mut [u8], e: &Envelope) {
    message[6..8].fill(0);
    let mut all: Vec<u8> = Vec::new();
    for ip in [e.from, e.to] {
        match ip {
            IpAddr::V4(ip) => all.extend(ip.octets()),
            IpAddr::V6(ip) => all.extend(ip.octets()),
        }
    }
    all.extend((message.len() as u32).to_be_bytes());
    all.extend([0, 0, 0, 112]);
    all.extend(&*message);
    all.resize(all.len().next_multiple_of(2), 0);
    let mut sum: u32 = all.chunks(2).map(|b| u32::from(u16::from_be_bytes([b[0], b[1]]))).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    message[6..8].copy_from_slice(&(!(sum as u16)).to_be_bytes());
}

/// Worked out by hand: 3133 + 6401 + 0064 + 0a00 + 0064 is 9ffc, and with 0a00 + 0001 + e000 + 0012 +
/// 0070 + 000c of the header 18a8b, which wraps to 8a8c.
#[test]
fn the_bytes_are_those_of_the_protocol() {
    let bytes = message(&v4(), &[ip("10.0.0.100")]);
    assert_eq!(bytes, [0x31, 51, 100, 1, 0, 100, 0x75, 0x73, 10, 0, 0, 100]);
    let alone = build(51, 100, every(1000), [ip("10.0.0.100")].into_iter(), v4().from, v4().to, Sum::MessageOnly);
    assert_eq!(alone[6..8], [0x60, 0x03]);
}

#[test]
fn a_message_is_read_as_it_was_written() {
    for (e, addresses) in [(v4(), vec![ip("10.0.0.100"), ip("10.0.0.101")]), (v6(), vec![ip("fe80::64"), ip("2001:db8::64")])] {
        let bytes = message(&e, &addresses);
        let said = parse(&bytes, &e).unwrap();
        assert_eq!((said.id, said.priority, said.every, said.sum), (51, 100, every(1000), Sum::WithHeader));
        assert!(said.names(addresses.iter().rev().copied()), "in whatever order");
        assert!(!said.names(addresses[..1].iter().copied()));
        assert!(!said.names([addresses[0], ip("10.9.9.9")].into_iter()));
        let mut again = bytes.clone();
        seal(&mut again, &e);
        assert_eq!(bytes, again, "the checksum of this test");
    }
}

#[test]
fn over_ipv4_the_checksum_may_leave_the_header_out() {
    let e = v4();
    let bytes = build(51, 100, every(1000), [ip("10.0.0.100")].into_iter(), e.from, e.to, Sum::MessageOnly);
    assert_eq!(parse(&bytes, &e).unwrap().sum, Sum::MessageOnly);
    // Over IPv6 it may not.
    let e = v6();
    let mut bytes = message(&e, &[ip("fe80::64")]);
    bytes[6..8].fill(0);
    let sum: u32 = bytes.chunks(2).map(|b| u32::from(u16::from_be_bytes([b[0], b[1]]))).sum();
    let sum = (sum & 0xffff) + (sum >> 16);
    bytes[6..8].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    assert_eq!(parse(&bytes, &e), Err(Bad::Checksum));
    assert_eq!(build(51, 100, every(1000), [ip("fe80::64")].into_iter(), e.from, e.to, Sum::MessageOnly), message(&e, &[ip("fe80::64")]));
}

#[test]
fn what_breaks_a_rule_is_refused_for_that_rule() {
    let e = v4();
    let good = message(&e, &[ip("10.0.0.100")]);
    let changed = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut bytes = good.clone();
        change(&mut bytes);
        seal(&mut bytes, &e);
        parse(&bytes, &e).map(|_| ())
    };
    assert_eq!(changed(&|_| {}), Ok(()));
    assert_eq!(changed(&|b| b[0] = 0x21), Err(Bad::Version(2)));
    assert_eq!(changed(&|b| b[0] = 0x32), Err(Bad::Kind(2)));
    assert_eq!(changed(&|b| b[1] = 0), Err(Bad::Id));
    assert_eq!(changed(&|b| b[3] = 0), Err(Bad::NoAddresses));
    assert_eq!(changed(&|b| b[3] = 2), Err(Bad::Length));
    assert_eq!(changed(&|b| b.extend([0; 4])), Err(Bad::Length));
    assert_eq!(changed(&|b| b.truncate(11)), Err(Bad::Length));
    assert_eq!(changed(&|b| b[5] = 0), Err(Bad::Every));
    // These four bits say nothing.
    assert_eq!(changed(&|b| b[4] |= 0xf0), Ok(()));
    let mut bytes = good.clone();
    bytes[2] = 200;
    assert_eq!(parse(&bytes, &e), Err(Bad::Checksum), "another priority");
    for ttl in [0, 1, 64, 254] {
        assert_eq!(parse(&good, &Envelope { ttl, ..e }), Err(Bad::Ttl(ttl)));
    }
    assert_eq!(parse(&good, &Envelope { from: ip("10.0.0.2"), ..e }), Err(Bad::Checksum), "from somebody else");
    for from in ["0.0.0.0", "255.255.255.255", "224.0.0.18", "fe80::1"] {
        assert_eq!(parse(&good, &Envelope { from: ip(from), ..e }), Err(Bad::Sender), "{from}");
    }
    for from in ["::", "ff02::12", "2001:db8::1", "10.0.0.1"] {
        assert_eq!(parse(&message(&v6(), &[ip("fe80::64")]), &Envelope { from: ip(from), ..v6() }), Err(Bad::Sender), "{from}");
    }
}

#[test]
fn every_length_that_is_too_short_is_refused() {
    for e in [v4(), v6()] {
        let bytes = message(&e, &[if e.to.is_ipv6() { ip("fe80::64") } else { ip("10.0.0.100") }]);
        for len in 0..bytes.len() {
            assert!(parse(&bytes[..len], &e).is_err(), "{len}");
        }
    }
}

#[test]
fn only_times_that_the_protocol_can_say_are_intervals() {
    let of = |us| Every::new(Duration::from_micros(us)).map(Every::time);
    assert_eq!(of(10_000), Some(Duration::from_millis(10)));
    assert_eq!(of(40_950_000), Some(Duration::from_millis(40_950)));
    for us in [0, 1, 9_999, 15_000, 1_000_001, 40_960_000, u64::MAX] {
        assert_eq!(of(us), None, "{us}");
    }
}

/// The header of a datagram, as Linux gives it to a raw socket.
fn datagram(message: &[u8], options: usize) -> Vec<u8> {
    let len = 20 + options;
    let mut out = vec![0; len];
    out[0] = 0x40 | (len / 4) as u8;
    out[2..4].copy_from_slice(&((len + message.len()) as u16).to_be_bytes());
    (out[8], out[9]) = (255, 112);
    out[12..20].copy_from_slice(&[10, 0, 0, 1, 224, 0, 0, 18]);
    out.extend(message);
    out
}

#[test]
fn the_header_of_ipv4_is_taken_off() {
    let bytes = message(&v4(), &[ip("10.0.0.100")]);
    for options in [0, 4, 40] {
        assert_eq!(open_ipv4(&datagram(&bytes, options)), Some((v4(), &bytes[..])));
    }
    // What is behind the end of the datagram is no part of it.
    let mut padded = datagram(&bytes, 0);
    padded.extend([7; 14]);
    assert_eq!(open_ipv4(&padded), Some((v4(), &bytes[..])));
    let bad = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut all = datagram(&bytes, 0);
        change(&mut all);
        open_ipv4(&all).is_none()
    };
    assert!(bad(&|b| b[0] = 0x65), "IPv6");
    assert!(bad(&|b| b[0] = 0x44), "a header of 16 bytes");
    assert!(bad(&|b| b[9] = 17), "UDP");
    assert!(bad(&|b| b[3] = 19), "shorter than its header");
    assert!(bad(&|b| b[3] += 1), "longer than what has come");
    assert!(bad(&|b| b.truncate(19)));
}

#[test]
fn no_message_is_longer_than_the_room_for_it() {
    let all: Vec<IpAddr> = (0..300u16).map(|n| IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, n])).collect();
    let bytes = message(&v6(), &all);
    assert_eq!(bytes[3], 255);
    assert!(60 + bytes.len() <= packet::LONGEST);
    assert!(parse(&bytes, &v6()).is_ok());
}

proptest! {
    #[test]
    fn nothing_that_comes_is_a_panic(bytes in proptest::collection::vec(any::<u8>(), 0..64), ttl: u8) {
        let _ = parse(&bytes, &Envelope { ttl, ..v4() });
        let _ = parse(&bytes, &v6());
        if let Some((e, message)) = open_ipv4(&bytes) {
            let _ = parse(message, &e);
        }
    }

    /// A bit that is wrong is always found: that is what the checksum is for.
    #[test]
    fn a_changed_bit_is_noticed(at in 0usize..96, id in 1u8.., priority: u8) {
        let e = v4();
        let mut bytes = build(id, priority, every(1000), [ip("10.0.0.100")].into_iter(), e.from, e.to, Sum::WithHeader);
        bytes[at / 8] ^= 1 << (at % 8);
        prop_assert!(parse(&bytes, &e).is_err());
    }
}
