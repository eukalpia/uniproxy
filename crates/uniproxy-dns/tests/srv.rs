//! SRV resolution into server-template slots.

use crate::common;

use std::net::IpAddr;
use std::time::{Duration, Instant};

use common::captured::{self, hex};
use common::{Rr, a, aaaa, config, query_id, query_qtype, resolvers_with, response, srv, with_id};
use uniproxy_dns::wire::TYPE_SRV;
use uniproxy_dns::{
    Config, Family, Hold, Network, Resolvers, SplitMix64, SrvOptions, Status, Verdict,
};

const SVC: &str = "_xmpp._tcp.example.com";

fn t(base: Instant, secs: u64) -> Instant {
    base + Duration::from_secs(secs)
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn opts() -> SrvOptions {
    SrvOptions {
        family_prefer: Family::Ipv4,
        net_prefer: Vec::new(),
        ignore_weight: false,
        allow_dup_ip: false,
    }
}

fn srv_resolver(slots: usize, cfg: Config, o: SrvOptions) -> Resolvers<SplitMix64> {
    let mut r = resolvers_with(cfg, 5);
    r.add_srv(SVC, slots, o).unwrap();
    r
}

/// Id of the SRV query that `poll` returns at `now` (A queries for targets are ignored).
fn srv_query(r: &mut Resolvers<SplitMix64>, now: Instant) -> Option<u16> {
    r.poll(now)
        .into_iter()
        .find(|(_, b)| query_qtype(b) == TYPE_SRV)
        .map(|(_, b)| query_id(&b))
}

/// Answers the SRV query due at `now` with `records` and `additional`.
fn answer(
    r: &mut Resolvers<SplitMix64>,
    now: Instant,
    records: &[Rr],
    additional: &[Rr],
) -> Verdict {
    let id = srv_query(r, now).expect("an SRV query is due");
    let resp = response(id, 0, false, SVC, TYPE_SRV, records, additional);
    r.on_datagram(0, &resp, now)
}

fn targets(r: &Resolvers<SplitMix64>) -> Vec<Option<String>> {
    r.srv_slots(SVC).into_iter().map(|s| s.target).collect()
}

fn t_rec(target: &str) -> Rr {
    srv(SVC, 10, 5222, target)
}

#[test]
fn srv_answers_fill_slots_in_response_order() {
    let base = Instant::now();
    let mut r = srv_resolver(3, config(1), opts());
    let recs = [t_rec("a.example.com"), t_rec("b.example.com")];
    assert_eq!(answer(&mut r, base, &recs, &[]), Verdict::Valid);
    assert_eq!(
        targets(&r),
        [
            Some("a.example.com".to_string()),
            Some("b.example.com".to_string()),
            None
        ]
    );
    let slots = r.srv_slots(SVC);
    assert_eq!(slots[0].port, 5222);
    assert_eq!(slots[0].weight, Some(1));
    assert_eq!(slots[2].index, 2);
    assert_eq!(slots[2].port, 0);
    assert_eq!(r.srv_status(SVC), Status::Valid);
}

#[test]
fn captured_srv_with_five_targets_and_compressed_names() {
    let base = Instant::now();
    let mut r = resolvers_with(config(1), 5);
    r.add_srv("_xmpp-server._tcp.jitsi.org", 5, opts()).unwrap();
    let id = srv_query(&mut r, base).expect("an SRV query is due");
    let resp = with_id(&hex(captured::SRV_JITSI), id);
    assert_eq!(r.on_datagram(0, &resp, base), Verdict::Valid);
    let slots = r.srv_slots("_xmpp-server._tcp.jitsi.org");
    assert!(slots.iter().all(|s| s.target.is_some()));
    assert!(slots.iter().all(|s| s.port == 5269));
    // Captured weight is 0 for every record: HAProxy maps it to weight 0.
    assert!(slots.iter().all(|s| s.weight == Some(0)));
    // No additional records: addresses come from A queries for the targets.
    assert!(slots.iter().all(|s| s.addr.is_none()));
}

#[test]
fn existing_target_keeps_its_slot_when_answers_are_reordered() {
    let base = Instant::now();
    let mut r = srv_resolver(3, config(1), opts());
    answer(
        &mut r,
        base,
        &[
            t_rec("a.example.com"),
            t_rec("b.example.com"),
            t_rec("c.example.com"),
        ],
        &[],
    );
    let before = targets(&r);
    answer(
        &mut r,
        t(base, 1),
        &[
            t_rec("c.example.com"),
            t_rec("a.example.com"),
            t_rec("b.example.com"),
        ],
        &[],
    );
    assert_eq!(targets(&r), before);
    answer(
        &mut r,
        t(base, 2),
        &[
            t_rec("b.example.com"),
            t_rec("c.example.com"),
            t_rec("a.example.com"),
        ],
        &[],
    );
    assert_eq!(targets(&r), before);
}

#[test]
fn new_target_takes_the_first_free_slot_and_old_ones_stay() {
    let base = Instant::now();
    let mut r = srv_resolver(3, config(1), opts());
    answer(
        &mut r,
        base,
        &[t_rec("a.example.com"), t_rec("b.example.com")],
        &[],
    );
    answer(
        &mut r,
        t(base, 1),
        &[
            t_rec("b.example.com"),
            t_rec("a.example.com"),
            t_rec("c.example.com"),
        ],
        &[],
    );
    assert_eq!(
        targets(&r),
        [
            Some("a.example.com".to_string()),
            Some("b.example.com".to_string()),
            Some("c.example.com".to_string())
        ]
    );
}

#[test]
fn returning_target_goes_back_to_its_old_slot() {
    let base = Instant::now();
    let mut r = srv_resolver(3, config(1), opts());
    answer(
        &mut r,
        base,
        &[t_rec("a.example.com"), t_rec("b.example.com")],
        &[],
    );
    // b disappears: its slot (1) is freed but remembers b.
    answer(&mut r, t(base, 1), &[t_rec("a.example.com")], &[]);
    assert_eq!(targets(&r), [Some("a.example.com".to_string()), None, None]);
    // c arrives first and gets the lowest free slot, which is 1.
    answer(
        &mut r,
        t(base, 2),
        &[t_rec("a.example.com"), t_rec("c.example.com")],
        &[],
    );
    assert_eq!(targets(&r)[1].as_deref(), Some("c.example.com"));
    // b comes back: slot 1 is taken by c, so b gets slot 2.
    answer(
        &mut r,
        t(base, 3),
        &[
            t_rec("a.example.com"),
            t_rec("c.example.com"),
            t_rec("b.example.com"),
        ],
        &[],
    );
    assert_eq!(targets(&r)[2].as_deref(), Some("b.example.com"));
}

#[test]
fn freed_slot_remembers_its_target_for_a_later_return() {
    let base = Instant::now();
    let mut r = srv_resolver(2, config(1), opts());
    answer(
        &mut r,
        base,
        &[t_rec("a.example.com"), t_rec("b.example.com")],
        &[],
    );
    answer(&mut r, t(base, 1), &[t_rec("a.example.com")], &[]);
    answer(
        &mut r,
        t(base, 2),
        &[t_rec("a.example.com"), t_rec("b.example.com")],
        &[],
    );
    assert_eq!(
        targets(&r)[1].as_deref(),
        Some("b.example.com"),
        "b comes back to slot 1"
    );
}

#[test]
fn overflow_beyond_the_template_size_is_ignored() {
    let base = Instant::now();
    let mut r = srv_resolver(2, config(1), opts());
    answer(
        &mut r,
        base,
        &[
            t_rec("a.example.com"),
            t_rec("b.example.com"),
            t_rec("c.example.com"),
        ],
        &[],
    );
    assert_eq!(
        targets(&r),
        [
            Some("a.example.com".to_string()),
            Some("b.example.com".to_string())
        ]
    );
}

#[test]
fn additional_address_for_a_srv_target_is_used_without_an_address_query() {
    let base = Instant::now();
    let mut r = srv_resolver(1, config(1), opts());
    let ar = [a("a.example.com", [10, 1, 1, 1])];
    answer(&mut r, base, &[t_rec("a.example.com")], &ar);
    assert_eq!(r.srv_slots(SVC)[0].addr, Some(ip("10.1.1.1")));
    // The target needs no A query of its own, so the next poll has no datagram for it.
    let next = r.poll(t(base, 1));
    assert!(
        next.iter().all(|(_, b)| query_qtype(b) == TYPE_SRV),
        "no A query for a.example.com"
    );
}

#[test]
fn additional_record_for_an_unrelated_name_is_ignored() {
    let base = Instant::now();
    let mut r = srv_resolver(1, config(1), opts());
    let ar = [a("evil.example", [6, 6, 6, 6])];
    answer(&mut r, base, &[t_rec("a.example.com")], &ar);
    assert_eq!(r.srv_slots(SVC)[0].addr, None);
    let queries = r.poll(base);
    assert!(
        queries.iter().any(|(_, b)| query_qtype(b) == 1),
        "the target still gets its own A query"
    );
}

#[test]
fn resolve_prefer_picks_the_family_among_additional_addresses() {
    let base = Instant::now();
    let v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let ar = [aaaa("a.example.com", v6), a("a.example.com", [10, 0, 0, 1])];
    let mut o4 = opts();
    o4.family_prefer = Family::Ipv4;
    let mut r = srv_resolver(1, config(1), o4);
    answer(&mut r, base, &[t_rec("a.example.com")], &ar);
    assert_eq!(r.srv_slots(SVC)[0].addr, Some(ip("10.0.0.1")));

    let mut o6 = opts();
    o6.family_prefer = Family::Ipv6;
    let mut r = srv_resolver(1, config(1), o6);
    answer(&mut r, base, &[t_rec("a.example.com")], &ar);
    assert_eq!(r.srv_slots(SVC)[0].addr, Some(ip("2001:db8::1")));
}

#[test]
fn resolve_net_picks_the_address_in_the_preferred_network() {
    let base = Instant::now();
    let mut o = opts();
    o.net_prefer = vec![Network::parse("10.0.0.0/8").unwrap()];
    let mut r = srv_resolver(1, config(1), o);
    let ar = [
        a("a.example.com", [172, 16, 0, 5]),
        a("a.example.com", [10, 9, 0, 1]),
    ];
    answer(&mut r, base, &[t_rec("a.example.com")], &ar);
    assert_eq!(r.srv_slots(SVC)[0].addr, Some(ip("10.9.0.1")));
}

#[test]
fn prevent_dup_ip_leaves_the_second_slot_without_an_address() {
    let base = Instant::now();
    let mut r = srv_resolver(2, config(1), opts());
    let ar = [
        a("a.example.com", [10, 0, 0, 1]),
        a("b.example.com", [10, 0, 0, 1]),
    ];
    answer(
        &mut r,
        base,
        &[t_rec("a.example.com"), t_rec("b.example.com")],
        &ar,
    );
    let slots = r.srv_slots(SVC);
    assert_eq!(slots[0].addr, Some(ip("10.0.0.1")));
    assert_eq!(slots[1].addr, None);
}

#[test]
fn allow_dup_ip_lets_both_slots_use_the_same_address() {
    let base = Instant::now();
    let mut o = opts();
    o.allow_dup_ip = true;
    let mut r = srv_resolver(2, config(1), o);
    let ar = [
        a("a.example.com", [10, 0, 0, 1]),
        a("b.example.com", [10, 0, 0, 1]),
    ];
    answer(
        &mut r,
        base,
        &[t_rec("a.example.com"), t_rec("b.example.com")],
        &ar,
    );
    let slots = r.srv_slots(SVC);
    assert_eq!(slots[0].addr, Some(ip("10.0.0.1")));
    assert_eq!(slots[1].addr, Some(ip("10.0.0.1")));
}

#[test]
fn weight_is_mapped_like_haproxy_unless_ignored() {
    let base = Instant::now();
    let mut r = srv_resolver(3, config(1), opts());
    let recs = [
        srv(SVC, 0, 1, "a.example.com"),
        srv(SVC, 1, 2, "b.example.com"),
        srv(SVC, 65535, 3, "c.example.com"),
    ];
    answer(&mut r, base, &recs, &[]);
    let w: Vec<_> = r.srv_slots(SVC).iter().map(|s| s.weight).collect();
    assert_eq!(w, [Some(0), Some(1), Some(256)]);

    let mut o = opts();
    o.ignore_weight = true;
    let mut r = srv_resolver(1, config(1), o);
    answer(&mut r, base, &recs, &[]);
    assert_eq!(r.srv_slots(SVC)[0].weight, None);
}

#[test]
fn srv_error_keeps_slots_within_hold_and_releases_them_after() {
    // SRV has no family fallback, so an error is reported only when the retry
    // budget is spent: the first query at 1s, retries at 2s and 3s, report at 4s.
    let base = Instant::now();
    let mut cfg = config(1);
    cfg.hold = Hold {
        nx: Duration::from_secs(5),
        ..Hold::default()
    };
    let mut r = srv_resolver(1, cfg, opts());
    answer(&mut r, base, &[t_rec("a.example.com")], &[]);
    let nx_if_due = |r: &mut Resolvers<SplitMix64>, secs: u64| {
        if let Some(id) = srv_query(r, t(base, secs)) {
            r.on_datagram(
                0,
                &response(id, 3, false, SVC, TYPE_SRV, &[], &[]),
                t(base, secs),
            );
        }
    };
    for secs in 1..=3 {
        nx_if_due(&mut r, secs);
    }
    nx_if_due(&mut r, 4);
    assert_eq!(
        targets(&r)[0].as_deref(),
        Some("a.example.com"),
        "4 < 0 + 5: held"
    );
    for secs in 5..=7 {
        nx_if_due(&mut r, secs);
    }
    nx_if_due(&mut r, 8);
    assert_eq!(targets(&r)[0], None, "8 >= 0 + 5: released");
    assert_eq!(r.srv_status(SVC), Status::Nx);
}

#[test]
fn srv_is_resolved_again_one_resolve_period_after_each_answer() {
    let base = Instant::now();
    let mut r = srv_resolver(1, config(1), opts());
    answer(&mut r, base, &[t_rec("a.example.com")], &[]);
    assert!(srv_query(&mut r, base).is_none());
    assert!(srv_query(&mut r, t(base, 1)).is_some());
}

#[test]
fn unknown_srv_name_has_no_slots() {
    let r = srv_resolver(2, config(1), opts());
    assert!(r.srv_slots("_other._tcp.example.com").is_empty());
    assert_eq!(r.srv_status("_other._tcp.example.com"), Status::None);
}

#[test]
fn srv_name_needs_at_least_one_slot() {
    let mut r = resolvers_with(config(1), 5);
    assert!(r.add_srv(SVC, 0, opts()).is_err());
}

#[test]
fn srv_answer_with_a_non_srv_record_is_no_answer() {
    let base = Instant::now();
    let mut r = srv_resolver(1, config(1), opts());
    let id = srv_query(&mut r, base).unwrap();
    let resp = response(id, 0, false, SVC, TYPE_SRV, &[a(SVC, [1, 2, 3, 4])], &[]);
    assert_eq!(
        r.on_datagram(0, &resp, base),
        Verdict::Failed(uniproxy_dns::Failure::NoAnswer)
    );
}
