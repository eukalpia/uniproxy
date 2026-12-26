#![no_main]
//! Whatever comes: no panic, and what is taken keeps to the protocol. The first byte says how it came, and
//! the checksum is put right for half of the inputs, or nothing would get past it.

use std::net::IpAddr;

use libfuzzer_sys::fuzz_target;
use uniproxy_vrrp::packet::{self, Envelope, Sum, TTL, build, open_ipv4, parse};

fn check(message: &[u8], e: &Envelope) {
    let Ok(advert) = parse(message, e) else { return };
    assert!(advert.id > 0 && e.ttl == TTL);
    assert!(!advert.every.time().is_zero());
    // The addresses that it has, read independently.
    let each = if e.to.is_ipv6() { 16 } else { 4 };
    let addresses: Vec<IpAddr> = message[8..]
        .chunks_exact(each)
        .map(|a| match <[u8; 4]>::try_from(a) {
            Ok(a) => a.into(),
            Err(_) => <[u8; 16]>::try_from(a).unwrap().into(),
        })
        .collect();
    assert_eq!(addresses.len(), usize::from(message[3]));
    assert!(advert.names(addresses.iter().copied()));
    // Written again it is the same, but for the four bits that say nothing and the checksum with them.
    let again = build(advert.id, advert.priority, advert.every, addresses.into_iter(), e.from, e.to, advert.sum);
    assert_eq!((&again[..4], &again[8..]), (&message[..4], &message[8..]));
    assert!(parse(&again, e).is_ok());
}

fuzz_target!(|data: &[u8]| {
    let Some((how, data)) = data.split_first() else { return };
    if how & 1 == 0 {
        if let Some((e, message)) = open_ipv4(data) {
            check(message, &e);
        }
        return;
    }
    let from: IpAddr = if how & 2 == 0 { [10, 0, 0, 1].into() } else { [0xfe80, 0, 0, 0, 0, 0, 0, 1].into() };
    let e = Envelope { from, to: packet::group(from.is_ipv6()), ttl: TTL };
    check(data, &e);
    // The same with the checksum that it should have, as far as it is a message.
    let each = if from.is_ipv6() { 16 } else { 4 };
    if let Some((head, rest)) = data.split_first_chunk::<8>()
        && let Some(every) = packet::Every::new(std::time::Duration::from_millis(u64::from(u16::from_be_bytes([head[4] & 0xf, head[5]])) * 10))
    {
        let addresses = rest.chunks_exact(each).map(|a| match <[u8; 4]>::try_from(a) {
            Ok(a) => IpAddr::from(a),
            Err(_) => <[u8; 16]>::try_from(a).unwrap().into(),
        });
        let sum = if how & 4 == 0 { Sum::WithHeader } else { Sum::MessageOnly };
        check(&build(head[1], head[2], every, addresses, e.from, e.to, sum), &e);
    }
});
