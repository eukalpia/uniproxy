//! Checks on the parts of a response that a query does not fix by itself: the opcode, the class
//! of each record, the root target of an SRV record, and the type and class of the question
//! when it is compared with the query.

use crate::common;

use std::time::Instant;

use common::captured::{self, hex};
use common::{Rr, a, config, query_id, response, srv, with_id};
use uniproxy_dns::wire::{self, TYPE_A, TYPE_SRV};
use uniproxy_dns::{DropReason, Failure, Family, Resolvers, SplitMix64, SrvOptions, Verdict};

const SVC: &str = "_xmpp._tcp.example.com";

fn resolver_for(name: &str) -> Resolvers<SplitMix64> {
    let mut r = Resolvers::new(config(1), SplitMix64::new(1)).unwrap();
    r.add_name(name, Family::Ipv4, &[]).unwrap();
    r
}

fn first_id(r: &mut Resolvers<SplitMix64>, now: Instant) -> u16 {
    query_id(&r.poll(now)[0].1)
}

#[test]
fn response_with_a_non_zero_opcode_is_dropped() {
    let base = Instant::now();
    let mut r = resolver_for("example.com");
    let id = first_id(&mut r, base);
    // OPCODE is bits 3 to 6 of the second flags byte. 1 is IQUERY.
    let mut bytes = with_id(&hex(captured::A_EXAMPLE), id);
    bytes[2] |= 0x08;
    assert_eq!(
        r.on_datagram(0, &bytes, base),
        Verdict::Dropped(DropReason::Malformed)
    );
    assert_eq!(r.results("example.com").status, uniproxy_dns::Status::None);
}

#[test]
fn answer_record_of_another_class_is_not_an_address() {
    let base = Instant::now();
    let mut r = resolver_for("example.com");
    let id = first_id(&mut r, base);
    // Both answer records get class CH (3) instead of IN (1).
    let text = captured::A_EXAMPLE.replacen("c00c00010001", "c00c00010003", 2);
    let bytes = with_id(&hex(&text), id);
    assert_eq!(
        r.on_datagram(0, &bytes, base),
        Verdict::Failed(Failure::NoAnswer)
    );
}

#[test]
fn cname_record_of_another_class_is_not_followed() {
    let base = Instant::now();
    let mut r = resolver_for("www.github.com");
    let id = first_id(&mut r, base);
    // Rewrite only the CNAME record's class from IN (1) to CH (3); the target A record stays IN.
    let text = captured::CNAME_WWW_GITHUB.replacen("c00c00050001", "c00c00050003", 1);
    let bytes = with_id(&hex(&text), id);
    assert_eq!(
        r.on_datagram(0, &bytes, base),
        Verdict::Failed(Failure::NoAnswer)
    );
}

#[test]
fn srv_record_with_the_root_target_is_not_a_server() {
    // RFC 2782: target "." means that the service is not available here.
    let base = Instant::now();
    let mut r = Resolvers::new(config(1), SplitMix64::new(1)).unwrap();
    r.add_srv(SVC, 2, SrvOptions {
        family_prefer: Family::Ipv4,
        net_prefer: Vec::new(),
        ignore_weight: false,
        allow_dup_ip: false,
    })
    .unwrap();
    let sent = r.poll(base);
    let id = query_id(&sent[0].1);
    let resp = response(
        id,
        0,
        false,
        SVC,
        wire::TYPE_SRV,
        &[srv(SVC, 10, 5222, "."), srv(SVC, 10, 5222, "a.example.com")],
        &[a("a.example.com", [10, 0, 0, 9])],
    );
    r.on_datagram(0, &resp, base);
    let targets: Vec<Option<String>> = r.srv_slots(SVC).into_iter().map(|s| s.target).collect();
    assert_eq!(targets, [Some("a.example.com".to_string()), None]);
}

#[test]
fn only_root_srv_target_is_no_answer() {
    let base = Instant::now();
    let mut r = Resolvers::new(config(1), SplitMix64::new(1)).unwrap();
    r.add_srv(SVC, 1, SrvOptions {
        family_prefer: Family::Ipv4,
        net_prefer: Vec::new(),
        ignore_weight: false,
        allow_dup_ip: false,
    })
    .unwrap();
    let id = query_id(&r.poll(base)[0].1);
    let resp = response(id, 0, false, SVC, TYPE_SRV, &[srv(SVC, 10, 5222, ".")], &[]);
    assert_eq!(r.on_datagram(0, &resp, base), Verdict::Failed(Failure::NoAnswer));
    assert_eq!(r.srv_count(SVC), 0);
}

#[test]
fn is_reply_compares_type_and_class_exactly() {
    // 0x0061 and 0x0041 differ in one bit and are equal once ASCII case is folded.
    let query = wire::encode_query(0x1234, &uniproxy_dns::Name::parse("app.test").unwrap(), 0x0061, 1232);
    let reply = response(0x1234, 0, false, "app.test", 0x0041, &[], &[]);
    assert!(!wire::is_reply(&query, &reply), "type 0x41 is not type 0x61");
    let answer = Rr {
        owner: "app.test".into(),
        rtype: TYPE_A,
        ttl: 60,
        rdata: vec![10, 0, 0, 1],
    };
    let plain = response(0x1234, 0, false, "APP.test", 0x0061, &[answer], &[]);
    assert!(wire::is_reply(&query, &plain), "names are compared without case");
}
