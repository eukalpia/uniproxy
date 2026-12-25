//! Query ids: an id that could not be replaced must not stay usable for a resolution that has
//! moved on, and a response to it must not reach the resolution (or panic).

use crate::common;

use std::time::{Duration, Instant};

use common::captured::{self, hex};
use common::{a, config, query_id, query_qtype, response, srv, with_id};
use uniproxy_dns::wire::{TYPE_A, TYPE_SRV};
use uniproxy_dns::{DropReason, Family, Resolvers, Rng, SrvOptions, Verdict};

/// Returns the scripted values in order, then counts up from `0x4000` so that later draws are
/// fresh.
struct Script {
    values: Vec<u32>,
    next: u32,
}

impl Script {
    fn new(values: Vec<u32>) -> Script {
        Script { values, next: 0x4000 }
    }
}

impl Rng for Script {
    fn next_u32(&mut self) -> u32 {
        if self.values.is_empty() {
            self.next += 1;
            self.next
        } else {
            self.values.remove(0)
        }
    }
}

fn t(base: Instant, secs: u64) -> Instant {
    base + Duration::from_secs(secs)
}

#[test]
fn response_to_an_id_that_could_not_be_renewed_is_dropped() {
    // Every draw gives the id of the query in flight, so the retry finds no free id.
    let base = Instant::now();
    let rng = Script::new(vec![0x1111; 101]);
    let mut r = Resolvers::new(config(1), rng).unwrap();
    r.add_name("example.com", Family::Ipv4, &[]).unwrap();
    assert_eq!(r.poll(base).len(), 1);
    assert!(r.poll(t(base, 1)).is_empty(), "no id: nothing is sent");

    let late = with_id(&hex(captured::A_EXAMPLE), 0x1111);
    assert_eq!(
        r.on_datagram(0, &late, t(base, 1)),
        Verdict::Dropped(DropReason::UnknownId)
    );
}

#[test]
fn removing_a_target_whose_id_was_lost_does_not_panic() {
    // An SRV target is resolved with id 0x2222. Its retry finds no free id, so the id is lost.
    // The SRV record then drops the target, and the resolver removes it. A late answer with
    // the lost id must be dropped, not panic.
    let base = Instant::now();
    let mut values = vec![0x1111, 0x2222];
    values.extend(std::iter::repeat_n(0x2222, 100));
    let rng = Script::new(values);
    let mut cfg = config(1);
    cfg.timeout_resolve = Duration::from_secs(10);
    cfg.hold.obsolete = Duration::from_secs(2);
    let mut r = Resolvers::new(cfg, rng).unwrap();
    const SVC: &str = "_xmpp._tcp.example.com";
    let opts = SrvOptions {
        family_prefer: Family::Ipv4,
        net_prefer: Vec::new(),
        ignore_weight: false,
        allow_dup_ip: false,
    };
    r.add_srv(SVC, 1, opts).unwrap();

    let sent = r.poll(base);
    assert_eq!(sent.len(), 1);
    let srv_id = query_id(&sent[0].1);
    assert_eq!(srv_id, 0x1111);
    let first = response(
        srv_id,
        0,
        false,
        SVC,
        TYPE_SRV,
        &[srv(SVC, 10, 5222, "t.example.com")],
        &[],
    );
    assert_eq!(r.on_datagram(0, &first, base), Verdict::Valid);
    let target_sent = r.poll(base);
    assert_eq!(target_sent.len(), 1, "the target is sent with 0x2222");
    assert_eq!(query_id(&target_sent[0].1), 0x2222);
    assert!(r.poll(t(base, 1)).is_empty(), "its retry finds no free id");

    // At ten seconds the SRV name is due again. Its answer no longer names the target, which
    // is dropped after `hold obsolete` and removed by the resolver.
    let due = r.poll(t(base, 10));
    let srv_query = due
        .iter()
        .find(|(_, b)| query_qtype(b) == TYPE_SRV)
        .expect("the SRV name is due");
    let second = response(
        query_id(&srv_query.1),
        0,
        false,
        SVC,
        TYPE_SRV,
        &[srv(SVC, 10, 5222, "b.example.com")],
        &[],
    );
    assert_eq!(r.on_datagram(0, &second, t(base, 10)), Verdict::Valid);

    let late = response(0x2222, 0, false, "t.example.com", TYPE_A, &[a("t.example.com", [1, 2, 3, 4])], &[]);
    assert_eq!(
        r.on_datagram(0, &late, t(base, 10)),
        Verdict::Dropped(DropReason::UnknownId)
    );
}
