//! Resolution state machine: anti-spoofing, response handling, retries and hold timings.
//! All time is a fake clock: `Instant`s are offsets from one base.

use crate::common;

use std::net::IpAddr;
use std::time::{Duration, Instant};

use common::captured::{self, hex};
use common::{
    a, aaaa, cname, config, query_id, query_qtype, resolvers, resolvers_with, response, with_id,
};
use uniproxy_dns::{
    Accept, Config, DropReason, Failure, Family, Hold, Network, Resolvers, SplitMix64, Status, Verdict,
};

fn t(base: Instant, secs: u64) -> Instant {
    base + Duration::from_secs(secs)
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// Datagrams that `poll` returns at `now`, as (nameserver, id, qtype).
fn sent(r: &mut Resolvers<SplitMix64>, now: Instant) -> Vec<(usize, u16, u16)> {
    r.poll(now)
        .into_iter()
        .map(|(ns, bytes)| (ns, query_id(&bytes), query_qtype(&bytes)))
        .collect()
}

fn captured_a(id: u16) -> Vec<u8> {
    with_id(&hex(captured::A_EXAMPLE), id)
}

// ---- Query datagrams and anti-spoofing ---------------------------------------------

#[test]
fn every_nameserver_gets_the_query_with_the_same_id() {
    let base = Instant::now();
    let mut r = resolvers(2, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    let out = sent(&mut r, base);
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].0, 0);
    assert_eq!(out[1].0, 1);
    assert_eq!(out[0].1, out[1].1);
    assert_eq!(out[0].2, 1, "A query first when resolve-prefer is ipv4");
}

#[test]
fn prefer_ipv6_asks_for_aaaa_first() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("example.com", Family::Ipv6, &[]).unwrap();
    assert_eq!(sent(&mut r, base)[0].2, 28);
}

#[test]
fn outstanding_resolution_is_not_requeried_at_the_same_instant() {
    let base = Instant::now();
    let mut r = resolvers(2, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    assert_eq!(sent(&mut r, base).len(), 2);
    assert!(sent(&mut r, base).is_empty());
}

#[test]
fn unknown_name_has_no_status_and_no_addresses() {
    let r = resolvers(1, 1);
    let res = r.results("nothing.example");
    assert_eq!(res.status, Status::None);
    assert!(res.addrs.is_empty());
    assert_eq!(res.ttl, None);
}

#[test]
fn valid_a_answer_is_accepted_and_exposed() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    assert_eq!(r.on_datagram(0, &captured_a(id), base), Verdict::Valid);
    let res = r.results("example.com");
    assert_eq!(res.status, Status::Valid);
    assert_eq!(res.addrs, vec![ip("104.20.23.154"), ip("172.66.147.243")]);
    assert_eq!(res.ttl, Some(116));
}

#[test]
fn valid_answer_finishes_the_query_so_a_late_duplicate_is_dropped() {
    let base = Instant::now();
    let mut r = resolvers(2, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    assert_eq!(r.on_datagram(0, &captured_a(id), base), Verdict::Valid);
    assert_eq!(
        r.on_datagram(1, &captured_a(id), base),
        Verdict::Dropped(DropReason::UnknownId)
    );
}

#[test]
fn wrong_transaction_id_is_dropped_and_changes_nothing() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    let forged = captured_a(id ^ 0x0001);
    assert_eq!(
        r.on_datagram(0, &forged, base),
        Verdict::Dropped(DropReason::UnknownId)
    );
    assert_eq!(r.results("example.com").status, Status::None);
}

#[test]
fn right_id_but_wrong_question_type_is_dropped() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    let forged = with_id(&hex(captured::AAAA_EXAMPLE), id);
    assert_eq!(
        r.on_datagram(0, &forged, base),
        Verdict::Dropped(DropReason::QuestionMismatch)
    );
    assert_eq!(
        r.results("example.com").status,
        Status::None,
        "a spoof must not count as an error"
    );
}

#[test]
fn right_id_but_wrong_question_name_is_dropped() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    let forged = response(
        id,
        0,
        false,
        "example.org",
        1,
        &[a("example.org", [6, 6, 6, 6])],
        &[],
    );
    assert_eq!(
        r.on_datagram(0, &forged, base),
        Verdict::Dropped(DropReason::QuestionMismatch)
    );
}

#[test]
fn query_datagram_is_not_a_response() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    let mut bytes = captured_a(id);
    bytes[2] &= !0x80;
    assert_eq!(
        r.on_datagram(0, &bytes, base),
        Verdict::Dropped(DropReason::NotResponse)
    );
}

#[test]
fn datagram_larger_than_accepted_payload_is_dropped() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    let mut big = captured_a(id);
    big.resize(513, 0);
    assert_eq!(
        r.on_datagram(0, &big, base),
        Verdict::Dropped(DropReason::TooLarge)
    );
}

#[test]
fn datagram_shorter_than_a_header_is_malformed() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    assert_eq!(
        r.on_datagram(0, &[1, 2, 3], base),
        Verdict::Dropped(DropReason::Malformed)
    );
}

#[test]
fn answer_for_the_wrong_name_is_ignored_and_legit_records_still_count() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    let resp = response(
        id,
        0,
        false,
        "example.com",
        1,
        &[
            a("example.com", [104, 20, 23, 154]),
            a("evil.test", [6, 6, 6, 6]),
        ],
        &[],
    );
    assert_eq!(r.on_datagram(0, &resp, base), Verdict::Valid);
    assert_eq!(r.results("example.com").addrs, vec![ip("104.20.23.154")]);
}

#[test]
fn only_out_of_chain_records_means_no_answer() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    let resp = response(
        id,
        0,
        false,
        "example.com",
        1,
        &[a("evil.test", [6, 6, 6, 6])],
        &[],
    );
    assert_eq!(
        r.on_datagram(0, &resp, base),
        Verdict::Failed(Failure::NoAnswer)
    );
    assert!(r.results("example.com").addrs.is_empty());
}

#[test]
fn aaaa_answer_to_an_a_query_is_not_an_address_answer() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    let v6 = [0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let resp = response(
        id,
        0,
        false,
        "example.com",
        1,
        &[aaaa("example.com", v6)],
        &[],
    );
    assert_eq!(
        r.on_datagram(0, &resp, base),
        Verdict::Failed(Failure::NoAnswer)
    );
}

#[test]
fn truncated_answer_is_reported_as_truncated() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    let resp = response(id, 0, true, "example.com", 1, &[], &[]);
    assert_eq!(
        r.on_datagram(0, &resp, base),
        Verdict::Failed(Failure::Truncated)
    );
    // The AAAA fallback is truncated too. The report waits for the retry budget.
    for secs in 0..=2 {
        answer_due(&mut r, t(base, secs), 0, true);
    }
    assert_eq!(r.results("example.com").status, Status::Other);
}

#[test]
fn nxdomain_waits_for_every_nameserver_before_it_is_final() {
    const NAME: &str = "uniproxy-nx-test.invalid";
    let base = Instant::now();
    let mut r = resolvers(2, 1);
    r.add_name(NAME, Family::Ipv4, &[]).unwrap();
    let out = sent(&mut r, base);
    let nx = with_id(&hex(captured::NXDOMAIN), out[0].1);
    assert_eq!(r.on_datagram(0, &nx, base), Verdict::Failed(Failure::Nx));
    assert_eq!(
        r.results(NAME).status,
        Status::None,
        "not final after one nameserver"
    );
    assert_eq!(r.on_datagram(1, &nx, base), Verdict::Failed(Failure::Nx));
    // Both A answers are NXDOMAIN: AAAA is tried at once, and the NX is only
    // reported when the retry budget is spent (HAProxy's resolv_process_responses).
    assert_eq!(r.results(NAME).status, Status::None);
    for secs in 0..=2 {
        answer_due_name(&mut r, t(base, secs), NAME, 3);
        if secs < 2 {
            assert_eq!(r.results(NAME).status, Status::None, "t={secs}");
        }
    }
    assert_eq!(r.results(NAME).status, Status::Nx);
}

#[test]
fn first_valid_answer_wins_even_after_an_error_from_another_nameserver() {
    let base = Instant::now();
    let mut r = resolvers(2, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    let nx = response(id, 3, false, "example.com", 1, &[], &[]);
    assert_eq!(r.on_datagram(0, &nx, base), Verdict::Failed(Failure::Nx));
    assert_eq!(r.on_datagram(1, &captured_a(id), base), Verdict::Valid);
    assert_eq!(r.results("example.com").status, Status::Valid);
}

#[test]
fn refused_and_servfail_map_to_their_statuses() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    for secs in 0..=2 {
        answer_due(&mut r, t(base, secs), 5, false);
    }
    assert_eq!(r.results("example.com").status, Status::Refused);
    for secs in 3..=5 {
        answer_due(&mut r, t(base, secs), 2, false);
    }
    assert_eq!(r.results("example.com").status, Status::Other);
}

#[test]
fn malformed_body_after_a_good_question_is_malformed() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    let mut bytes = captured_a(id);
    bytes.truncate(40);
    assert_eq!(
        r.on_datagram(0, &bytes, base),
        Verdict::Failed(Failure::Malformed)
    );
}

#[test]
fn cname_then_a_is_followed_to_the_address() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("www.github.com", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    let resp = with_id(&hex(captured::CNAME_WWW_GITHUB), id);
    assert_eq!(r.on_datagram(0, &resp, base), Verdict::Valid);
    assert_eq!(r.results("www.github.com").addrs, vec![ip("140.82.121.3")]);
}

fn cname_chain(hops: usize) -> Vec<common::Rr> {
    let mut answers = Vec::new();
    for i in 0..hops {
        answers.push(cname(&format!("c{i}.test"), &format!("c{}.test", i + 1)));
    }
    answers.push(a(&format!("c{hops}.test"), [1, 2, 3, 4]));
    answers
}

#[test]
fn cname_chain_of_eight_is_accepted() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("c0.test", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    let resp = response(id, 0, false, "c0.test", 1, &cname_chain(8), &[]);
    assert_eq!(r.on_datagram(0, &resp, base), Verdict::Valid);
    assert_eq!(r.results("c0.test").addrs, vec![ip("1.2.3.4")]);
}

#[test]
fn cname_chain_of_nine_is_rejected() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("c0.test", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    let resp = response(id, 0, false, "c0.test", 1, &cname_chain(9), &[]);
    assert_eq!(
        r.on_datagram(0, &resp, base),
        Verdict::Failed(Failure::CnameChain)
    );
}

#[test]
fn cname_loop_is_rejected() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("x.test", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    let loops = [cname("x.test", "y.test"), cname("y.test", "x.test")];
    let resp = response(id, 0, false, "x.test", 1, &loops, &[]);
    assert_eq!(
        r.on_datagram(0, &resp, base),
        Verdict::Failed(Failure::CnameChain)
    );
}

#[test]
fn resolve_net_moves_matching_addresses_to_the_front() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    let net = Network::parse("192.168.0.0/16").unwrap();
    r.add_name("example.com", Family::Ipv4, &[net]).unwrap();
    let id = sent(&mut r, base)[0].1;
    let answers = [
        a("example.com", [10, 0, 0, 1]),
        a("example.com", [192, 168, 1, 1]),
        a("example.com", [10, 0, 0, 2]),
    ];
    let resp = response(id, 0, false, "example.com", 1, &answers, &[]);
    assert_eq!(r.on_datagram(0, &resp, base), Verdict::Valid);
    assert_eq!(
        r.results("example.com").addrs,
        vec![ip("192.168.1.1"), ip("10.0.0.1"), ip("10.0.0.2")]
    );
}

#[test]
fn falls_back_to_the_other_family_at_once_after_an_error() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("v6.example.com", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    let nx = response(id, 3, false, "v6.example.com", 1, &[], &[]);
    assert_eq!(r.on_datagram(0, &nx, base), Verdict::Failed(Failure::Nx));
    // The AAAA query is queued at once and goes out on the next poll, without using a retry.
    let next = sent(&mut r, base);
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].2, 28);
}

// ---- Retries and nameserver rotation -----------------------------------------------

#[test]
fn retries_go_to_every_nameserver_and_give_up_after_resolve_retries() {
    let base = Instant::now();
    let mut r = resolvers(2, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    let s1 = sent(&mut r, base);
    assert_eq!(s1.len(), 2);
    assert!(sent(&mut r, t(base, 0)).is_empty());
    let s2 = sent(&mut r, t(base, 1));
    assert_eq!(
        s2.len(),
        2,
        "one retry interval later, both nameservers again"
    );
    assert_ne!(s2[0].1, s1[0].1, "each send gets a new id");
    let s3 = sent(&mut r, t(base, 2));
    assert_eq!(s3.len(), 2);
    assert!(sent(&mut r, t(base, 2)).is_empty());
    // Third attempt unanswered: the next retry instant reports Timeout and sends nothing.
    assert!(sent(&mut r, t(base, 3)).is_empty());
    assert_eq!(r.results("example.com").status, Status::Timeout);
    // The next resolution starts one resolve period later.
    assert!(sent(&mut r, t(base, 3)).is_empty());
    assert_eq!(sent(&mut r, t(base, 4)).len(), 2);
}

#[test]
fn resolve_retries_one_means_a_single_query() {
    let base = Instant::now();
    let mut cfg = config(1);
    cfg.resolve_retries = 1;
    let mut r = resolvers_with(cfg, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    assert_eq!(sent(&mut r, base).len(), 1);
    assert!(sent(&mut r, t(base, 1)).is_empty());
    assert_eq!(r.results("example.com").status, Status::Timeout);
}

#[test]
fn answer_from_the_second_nameserver_after_a_retry_is_accepted_and_old_ids_are_dead() {
    let base = Instant::now();
    let mut r = resolvers(2, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    let first = sent(&mut r, base);
    let second = sent(&mut r, t(base, 1));
    // ns0 stays silent. ns1 answers the retry.
    assert_eq!(
        r.on_datagram(1, &captured_a(second[1].1), t(base, 1)),
        Verdict::Valid
    );
    assert_eq!(
        r.on_datagram(0, &captured_a(first[0].1), t(base, 1)),
        Verdict::Dropped(DropReason::UnknownId),
        "an answer to an old attempt cannot finish the new one"
    );
}

#[test]
fn query_id_comes_from_the_injected_rng() {
    let base = Instant::now();
    let mut same_seed_a = resolvers(1, 1);
    let mut same_seed_b = resolvers(1, 1);
    let mut other_seed = resolvers(1, 2);
    for r in [&mut same_seed_a, &mut same_seed_b, &mut other_seed] {
        r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    }
    let id_a = sent(&mut same_seed_a, base)[0].1;
    let id_b = sent(&mut same_seed_b, base)[0].1;
    let id_c = sent(&mut other_seed, base)[0].1;
    assert_eq!(id_a, id_b, "same seed, same id");
    assert_ne!(id_a, id_c, "another seed, another id");
}

// ---- Hold semantics with a fake clock ----------------------------------------------

/// Starts a resolution at `base` with one valid answer and returns the resolver.
fn with_valid_answer(cfg: Config, base: Instant, answers: &[common::Rr]) -> Resolvers<SplitMix64> {
    let mut r = resolvers_with(cfg, 3);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    let resp = response(id, 0, false, "example.com", 1, answers, &[]);
    assert_eq!(r.on_datagram(0, &resp, base), Verdict::Valid);
    r
}

/// Answers every query due at `now` with `rcode` (and `tc`), repeating while
/// new queries appear. That covers HAProxy's family fallback, which is sent
/// at once after an error.
fn answer_due(r: &mut Resolvers<SplitMix64>, now: Instant, rcode: u8, tc: bool) {
    for _ in 0..3 {
        let queries = sent(r, now);
        if queries.is_empty() {
            break;
        }
        for (ns, id, qtype) in queries {
            let resp = response(id, rcode, tc, "example.com", qtype, &[], &[]);
            r.on_datagram(ns, &resp, now);
        }
    }
}

/// Same as `answer_due` for an arbitrary name.
fn answer_due_name(r: &mut Resolvers<SplitMix64>, now: Instant, name: &str, rcode: u8) {
    for _ in 0..3 {
        let queries = sent(r, now);
        if queries.is_empty() {
            break;
        }
        for (ns, id, qtype) in queries {
            let resp = response(id, rcode, false, name, qtype, &[], &[]);
            r.on_datagram(ns, &resp, now);
        }
    }
}

fn one_a() -> Vec<common::Rr> {
    vec![a("example.com", [10, 0, 0, 9])]
}

#[test]
fn nx_keeps_the_last_good_answer_until_the_nx_hold_expires() {
    let base = Instant::now();
    let mut cfg = config(1);
    cfg.hold = Hold {
        nx: Duration::from_secs(5),
        ..Hold::default()
    };
    let mut r = with_valid_answer(cfg, base, &one_a());
    // Reports happen at 3s and 6s: a retry budget of 3 spans two resolve periods.
    for secs in 1..=3 {
        answer_due(&mut r, t(base, secs), 3, false);
    }
    let res = r.results("example.com");
    assert_eq!(res.status, Status::Nx);
    assert_eq!(res.addrs, vec![ip("10.0.0.9")], "3 < 0 + 5: still held");
    for secs in 4..=6 {
        answer_due(&mut r, t(base, secs), 3, false);
    }
    let res = r.results("example.com");
    assert_eq!(res.status, Status::Nx);
    assert!(res.addrs.is_empty(), "6 >= 0 + 5: hold expired");
}

#[test]
fn refused_and_other_errors_use_their_own_hold_periods() {
    let base = Instant::now();
    let mut cfg = config(1);
    cfg.hold = Hold {
        refused: Duration::from_secs(4),
        other: Duration::from_secs(7),
        ..Hold::default()
    };

    let mut r = with_valid_answer(cfg.clone(), base, &one_a());
    for secs in 1..=3 {
        answer_due(&mut r, t(base, secs), 5, false);
    }
    assert_eq!(r.results("example.com").addrs.len(), 1, "3 < 4: held");
    for secs in 4..=6 {
        answer_due(&mut r, t(base, secs), 5, false);
    }
    assert!(r.results("example.com").addrs.is_empty(), "6 >= 4: expired");

    let mut r = with_valid_answer(cfg, base, &one_a());
    for secs in 1..=6 {
        answer_due(&mut r, t(base, secs), 2, false);
    }
    assert_eq!(
        r.results("example.com").addrs.len(),
        1,
        "6 < 7: other hold still running"
    );
    for secs in 7..=9 {
        answer_due(&mut r, t(base, secs), 2, false);
    }
    assert!(r.results("example.com").addrs.is_empty(), "9 >= 7: expired");
}

#[test]
fn timeout_hold_applies_after_retries_are_exhausted() {
    let base = Instant::now();
    let mut cfg = config(1);
    cfg.hold = Hold {
        timeout: Duration::from_secs(3),
        ..Hold::default()
    };
    let mut r = with_valid_answer(cfg, base, &one_a());
    // Nobody answers: start at 1s, retries at 2s and 3s, timeout reported at 4s.
    for secs in 1..=3 {
        assert!(!sent(&mut r, t(base, secs)).is_empty(), "t={secs}");
    }
    assert!(sent(&mut r, t(base, 4)).is_empty());
    assert_eq!(r.results("example.com").status, Status::Timeout);
    assert!(
        r.results("example.com").addrs.is_empty(),
        "4 >= 0 + 3: expired"
    );

    let mut cfg2 = config(1);
    cfg2.hold = Hold {
        timeout: Duration::from_secs(10),
        ..Hold::default()
    };
    let mut r = with_valid_answer(cfg2, base, &one_a());
    for secs in 1..=4 {
        sent(&mut r, t(base, secs));
    }
    assert_eq!(r.results("example.com").status, Status::Timeout);
    assert_eq!(
        r.results("example.com").addrs.len(),
        1,
        "4 < 10: still held"
    );
}

#[test]
fn a_valid_answer_ends_any_hold_at_once() {
    let base = Instant::now();
    let mut cfg = config(1);
    cfg.hold = Hold {
        nx: Duration::from_secs(5),
        ..Hold::default()
    };
    let mut r = with_valid_answer(cfg, base, &one_a());
    for secs in 1..=6 {
        answer_due(&mut r, t(base, secs), 3, false);
    }
    assert!(r.results("example.com").addrs.is_empty());
    let id = sent(&mut r, t(base, 7))[0].1;
    let resp = response(
        id,
        0,
        false,
        "example.com",
        1,
        &[a("example.com", [10, 0, 0, 7])],
        &[],
    );
    assert_eq!(r.on_datagram(0, &resp, t(base, 7)), Verdict::Valid);
    let res = r.results("example.com");
    assert_eq!(res.status, Status::Valid);
    assert_eq!(res.addrs, vec![ip("10.0.0.7")]);
}

#[test]
fn obsolete_zero_drops_addresses_missing_from_the_newest_answer() {
    let base = Instant::now();
    let two = [
        a("example.com", [10, 0, 0, 1]),
        a("example.com", [10, 0, 0, 2]),
    ];
    let mut r = with_valid_answer(config(1), base, &two);
    let id = sent(&mut r, t(base, 1))[0].1;
    let only_2 = response(
        id,
        0,
        false,
        "example.com",
        1,
        &[a("example.com", [10, 0, 0, 2])],
        &[],
    );
    assert_eq!(r.on_datagram(0, &only_2, t(base, 1)), Verdict::Valid);
    assert_eq!(r.results("example.com").addrs, vec![ip("10.0.0.2")]);
}

#[test]
fn obsolete_period_keeps_addresses_for_its_length() {
    let base = Instant::now();
    let mut cfg = config(1);
    cfg.hold = Hold {
        obsolete: Duration::from_secs(5),
        ..Hold::default()
    };
    let two = [
        a("example.com", [10, 0, 0, 1]),
        a("example.com", [10, 0, 0, 2]),
    ];
    let mut r = with_valid_answer(cfg, base, &two);
    let id = sent(&mut r, t(base, 1))[0].1;
    let only_2 = response(
        id,
        0,
        false,
        "example.com",
        1,
        &[a("example.com", [10, 0, 0, 2])],
        &[],
    );
    r.on_datagram(0, &only_2, t(base, 1));
    assert_eq!(
        r.results("example.com").addrs.len(),
        2,
        "1 - 0 < 5: still kept"
    );
    let id = sent(&mut r, t(base, 6))[0].1;
    let only_2 = response(
        id,
        0,
        false,
        "example.com",
        1,
        &[a("example.com", [10, 0, 0, 2])],
        &[],
    );
    r.on_datagram(0, &only_2, t(base, 6));
    assert_eq!(r.results("example.com").addrs, vec![ip("10.0.0.2")]);
}

#[test]
fn ttl_is_the_smallest_answer_ttl() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    let mut x = a("example.com", [10, 0, 0, 1]);
    x.ttl = 300;
    let mut y = a("example.com", [10, 0, 0, 2]);
    y.ttl = 45;
    let resp = response(id, 0, false, "example.com", 1, &[x, y], &[]);
    r.on_datagram(0, &resp, base);
    assert_eq!(r.results("example.com").ttl, Some(45));
}

#[test]
fn resolvers_without_nameservers_send_nothing_and_time_out() {
    let base = Instant::now();
    let mut r = resolvers(0, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    assert!(sent(&mut r, base).is_empty());
    assert!(sent(&mut r, t(base, 1)).is_empty());
    assert!(sent(&mut r, t(base, 2)).is_empty());
    assert!(sent(&mut r, t(base, 3)).is_empty());
    assert_eq!(r.results("example.com").status, Status::Timeout);
}

#[test]
fn hold_and_config_defaults_match_configuration_txt() {
    let h = Hold::default();
    assert_eq!(h.valid, Duration::from_secs(10));
    assert_eq!(h.obsolete, Duration::ZERO);
    assert_eq!(h.nx, Duration::from_secs(30));
    assert_eq!(h.other, Duration::from_secs(30));
    assert_eq!(h.refused, Duration::from_secs(30));
    assert_eq!(h.timeout, Duration::from_secs(30));
    let c = Config::default();
    assert_eq!(c.accepted_payload_size, 512);
    assert_eq!(c.resolve_retries, 3);
    assert_eq!(c.timeout_resolve, Duration::from_secs(1));
    assert_eq!(c.timeout_retry, Duration::from_secs(1));
}

#[test]
fn an_answer_over_a_stream_may_be_larger_than_a_datagram() {
    let base = Instant::now();
    let mut r = resolvers(1, 5);
    r.add_name("big.example", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    let many: Vec<_> = (0..60).map(|i| common::a("big.example", [10, 0, 0, i])).collect();
    let bytes = common::response(id, 0, false, "big.example", 1, &many, &[]);
    assert!(bytes.len() > 512);
    assert_eq!(r.on_datagram(0, &bytes, base), Verdict::Dropped(DropReason::TooLarge));
    assert_eq!(r.on_message(7, &bytes, base), Verdict::Dropped(DropReason::UnknownNameserver));
    assert_eq!(r.on_message(0, &bytes, base), Verdict::Valid);
    assert_eq!(r.results("big.example").addrs.len(), 60);
}

/// The caller sleeps until `next_due`: at that moment `poll` must have something to send, and a
/// moment earlier nothing.
#[test]
fn next_due_is_when_poll_has_something_to_do() {
    let base = Instant::now();
    let ms = Duration::from_millis;
    let mut r = resolvers(1, 5);
    assert_eq!(r.next_due(), None);
    r.add_name("a.example", Family::Ipv4, &[]).unwrap();
    assert!(r.next_due().unwrap() <= Instant::now());
    let id = sent(&mut r, base)[0].1;
    assert!(!r.is_settled());

    let retry = r.next_due().unwrap();
    assert!(sent(&mut r, retry - ms(1)).is_empty());
    let id2 = sent(&mut r, retry)[0].1;
    assert_ne!(id, id2);
    let answer = common::response(id2, 0, false, "a.example", 1, &[common::a("a.example", [10, 0, 0, 1])], &[]);
    assert_eq!(r.on_datagram(0, &answer, retry), Verdict::Valid);
    assert!(r.is_settled());

    let again = r.next_due().unwrap();
    assert!(sent(&mut r, again - ms(1)).is_empty());
    r.hurry("a.example", false);
    assert_eq!(sent(&mut r, again - ms(1)).len(), 1);
}

// ---- One family only (`dns-accept-family`) ------------------------------------------------

/// A family that is not wanted is never asked for, whatever the name prefers, and the tries come to
/// their end without it.
#[test]
fn a_family_that_is_not_accepted_is_not_asked_for() {
    let base = Instant::now();
    let mut r = resolvers_with(Config { accept: Accept::Ipv4, ..config(1) }, 1);
    r.add_name("example.com", Family::Ipv6, &[]).unwrap();
    let mut asked = Vec::new();
    for secs in 0..10 {
        for (ns, id, qtype) in sent(&mut r, t(base, secs)) {
            asked.push(qtype);
            let nothing = response(id, 0, false, "example.com", qtype, &[], &[]);
            r.on_datagram(ns, &nothing, t(base, secs));
        }
        if r.results("example.com").status != Status::None {
            break;
        }
    }
    assert!(!asked.is_empty() && asked.iter().all(|q| *q == 1), "{asked:?}");
    assert_ne!(r.results("example.com").status, Status::None, "it does not ask for ever: {asked:?}");
}

/// The setting may change while names are known (`auto`): what is not wanted any more is not given.
#[test]
fn known_addresses_of_a_family_go_when_it_is_not_accepted_any_more() {
    let base = Instant::now();
    let mut r = resolvers(1, 1);
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    let id = sent(&mut r, base)[0].1;
    r.on_datagram(0, &captured_a(id), base);
    assert!(!r.results("example.com").addrs.is_empty());
    r.accept(Accept::Ipv6);
    assert!(r.results("example.com").addrs.is_empty());
    assert_eq!(sent(&mut r, base)[0].2, 28, "it is asked for the others at once");
}
