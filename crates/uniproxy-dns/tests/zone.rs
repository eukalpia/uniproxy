//! The records that tell where a zone begins and who serves it, and the message that changes it.

use uniproxy_dns::Name;
use uniproxy_dns::update::{Change, OPCODE_UPDATE, encode_txt_update};
use uniproxy_dns::wire::{self, Message, RData, TYPE_NS, TYPE_SOA, TYPE_TXT};

fn name(s: &str) -> Name {
    Name::parse(s).unwrap()
}

/// A reply without a question that holds `records`, each as type and data.
fn reply(records: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![0, 7, 0x84, 0, 0, 0, 0, records.len() as u8, 0, 0, 0, 0];
    for (rtype, data) in records {
        out.extend_from_slice(name("example.com").as_wire());
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
    }
    out
}

fn soa(primary: &str) -> Vec<u8> {
    [name(primary).as_wire(), name("hostmaster.example.com").as_wire(), &[0; 20]].concat()
}

#[test]
fn the_servers_and_the_beginning_of_a_zone_are_read() {
    let m = Message::decode(&reply(&[(TYPE_NS, name("ns1.example.net").as_wire().to_vec()), (TYPE_SOA, soa("ns1.example.net"))])).unwrap();
    assert_eq!(m.answers[0].data, RData::Ns(name("ns1.example.net")));
    assert_eq!(m.answers[1].data, RData::Soa(name("ns1.example.net")));
}

/// A resolver that is asked for an address must not fail over a record that nobody has asked for.
#[test]
fn a_broken_ns_or_soa_is_kept_as_bytes_and_the_others_are_read() {
    let forward = vec![0xc0, 0xff];
    let short = name("ns1.example.net").as_wire().to_vec();
    let long = [name("ns1.example.net").as_wire(), &[1, 2, 3]].concat();
    let good = (wire::TYPE_A, vec![10, 0, 0, 1]);
    for (rtype, bad) in [(TYPE_NS, forward.clone()), (TYPE_SOA, forward), (TYPE_SOA, short), (TYPE_NS, long), (TYPE_NS, vec![]), (TYPE_SOA, vec![63])] {
        let m = Message::decode(&reply(&[(rtype, bad.clone()), good.clone()])).unwrap_or_else(|e| panic!("{rtype} {bad:?}: {e:?}"));
        assert_eq!(m.answers[0].data, RData::Other(bad));
        assert_eq!(m.answers[1].data, RData::A([10, 0, 0, 1].into()));
    }
}

#[test]
fn a_server_of_the_zone_is_not_asked_to_look_further() {
    let (far, near) = (wire::encode_query(1, &name("a.test"), TYPE_TXT, 1232), wire::encode_direct_query(1, &name("a.test"), TYPE_TXT, 1232));
    let desired = |m: &[u8]| Message::decode(m).unwrap().header.recursion_desired;
    assert!(desired(&far) && !desired(&near));
    assert_eq!(far[4..], near[4..]);
}

#[test]
fn a_name_is_in_its_zone_and_in_those_above() {
    let full = name("_acme-challenge.a.example.co.uk");
    for (zone, inside) in [("example.co.uk", true), ("co.uk", true), ("a.example.co.uk", true), ("ple.co.uk", false), ("b.example.co.uk", false), ("x._acme-challenge.a.example.co.uk", false)] {
        assert_eq!(full.is_in(&name(zone)), inside, "{zone}");
    }
    assert_eq!(name("a.b").parent(), Some(name("b")));
    assert_eq!(name("").parent(), None);
}

#[test]
fn an_update_adds_one_record_or_removes_the_very_one() {
    let (zone, record) = (name("example.com"), name("_acme-challenge.a.example.com"));
    for (change, class, ttl) in [(Change::Add { ttl: 60 }, 1, 60), (Change::Remove, 254, 0)] {
        let m = Message::decode(&encode_txt_update(9, &zone, &record, b"value", change)).unwrap();
        assert_eq!((m.header.id, m.header.opcode, m.header.response), (9, OPCODE_UPDATE, false));
        assert_eq!((&m.questions[0].name, m.questions[0].qtype, m.questions[0].qclass), (&zone, TYPE_SOA, 1));
        assert!(m.answers.is_empty(), "no prerequisites");
        let [r] = &m.authority[..] else { panic!("{m:?}") };
        assert_eq!((&r.name, r.rtype, r.class, r.ttl), (&record, TYPE_TXT, class, ttl));
        assert_eq!(r.data, RData::Txt(vec![b"value".to_vec()]));
    }
    let long = vec![b'x'; 300];
    let m = Message::decode(&encode_txt_update(9, &zone, &record, &long, Change::Remove)).unwrap();
    assert_eq!(m.authority[0].data, RData::Txt(vec![long[..255].to_vec(), long[255..].to_vec()]));
}
