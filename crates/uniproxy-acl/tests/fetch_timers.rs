//! The timers of section 8.4, the dates and the number of the request as fetches.

use std::time::Duration;

use crate::fetch_common::{int, run};
use uniproxy_acl::ctx::{TestCtx, Timers};
use uniproxy_acl::fetch::lookup;
use uniproxy_acl::sample::Arg;

fn with(timers: Timers) -> TestCtx {
    TestCtx { timers: Some(timers), number: Some((7 << 32) + 5), ..TestCtx::default() }
}

const ALL: Timers = Timers {
    accepted: Duration::from_micros(1_700_000_000_123_456),
    handshake: Some(1),
    idle: Some(20),
    header: Some(300),
    queue: Some(4_000),
    connect: Some(50_000),
    response: Some(600_000),
    data: Some(7_000_000),
    active: Some(7_654_300),
    total: Some(7_654_321),
};

#[test]
fn each_timer_has_its_fetch() {
    let c = with(ALL);
    for (name, ms) in [
        ("fc.timer.handshake", 1),
        ("req.timer.idle", 20),
        ("req.timer.hdr", 300),
        ("req.timer.tq", 321),
        ("req.timer.queue", 4_000),
        ("bc.timer.connect", 50_000),
        ("res.timer.hdr", 600_000),
        ("res.timer.data", 7_000_000),
        ("txn.timer.total", 7_654_300),
        ("txn.timer.user", 7_654_301),
        ("fc.timer.total", 7_654_321),
        ("txn.id32", 5),
    ] {
        assert_eq!(int(run(name, &c, &[])), Some(ms), "{name}");
    }
}

#[test]
fn what_was_not_measured_has_no_value() {
    let c = with(Timers { queue: None, connect: None, header: None, ..ALL });
    for name in ["req.timer.hdr", "req.timer.tq", "req.timer.queue", "bc.timer.connect"] {
        assert_eq!(int(run(name, &c, &[])), None, "{name}");
    }
    for name in ["fc.timer.total", "accept_date", "txn.id32"] {
        assert_eq!(int(run(name, &TestCtx::default(), &[])), None, "{name}");
    }
}

#[test]
fn the_dates_come_in_three_units() {
    let (c, unit) = (with(ALL), |u: &str| [Arg::Str(u.into())]);
    assert_eq!(int(run("accept_date", &c, &[])), Some(1_700_000_000));
    assert_eq!(int(run("accept_date", &c, &unit("ms"))), Some(1_700_000_000_123));
    // 21 ms of handshake and idle time later.
    assert_eq!(int(run("request_date", &c, &unit("us"))), Some(1_700_000_000_144_456));
    // A TCP connection has no request: the date is that of the connection.
    let tcp = with(Timers { idle: None, ..ALL });
    assert_eq!(int(run("request_date", &tcp, &unit("ms"))), Some(1_700_000_000_123));
}

#[test]
fn it_is_known_when_they_can_be_asked_for() {
    let def = |name: &str| lookup(name).unwrap_or_else(|| panic!("{name}"));
    for name in ["req.timer.queue", "bc.timer.connect", "res.timer.hdr", "bc_src", "srv_id", "ssl_bc_alpn"] {
        assert!(def(name).of_response(), "{name}");
    }
    for name in ["req.timer.hdr", "fc.timer.total", "accept_date", "txn.id32"] {
        assert!(!def(name).of_response(), "{name}");
    }
    // The log has them all.
    assert!(["req.timer.hdr", "res.timer.hdr"].iter().all(|n| !def(n).of_message()));
}
