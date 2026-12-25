//! RateLimiter decisions, retry-after, bounded overshoot under contention, and the
//! config adapter.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use uniproxy_config::model::{Period, RateKey, RateLimit};
use uniproxy_stick::{Decision, RateLimiter, StickKey, Table, TableConfig};

fn limiter(limit: u32) -> RateLimiter<StickKey> {
    let table = Table::new(TableConfig {
        threads: 1,
        max_entries: 4096,
        expire: Duration::from_secs(2),
        rate_period: Duration::from_secs(1),
    });
    RateLimiter::new(table, limit)
}

fn ip(last: u8) -> StickKey {
    StickKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)))
}

fn is_allow(d: Decision) -> bool {
    matches!(d, Decision::Allow)
}

#[test]
fn allows_100_per_second_then_denies() {
    let rl = limiter(100);
    let k = ip(1);
    for i in 0..100 {
        assert!(is_allow(rl.check(&k, 0)), "request {i} should be allowed");
    }
    let Decision::Deny { retry_after } = rl.check(&k, 0) else {
        panic!("101st request in the same instant must be denied");
    };
    // The denied request is counted, so the window holds 101 events.
    // Smallest d with (101 * (2P - d)) <= (100 - 1) * P gives d = 1020 ms.
    assert_eq!(retry_after, Duration::from_millis(1020));
}

#[test]
fn retry_after_is_honored() {
    let rl = limiter(100);
    let k = ip(2);
    for _ in 0..100 {
        assert!(is_allow(rl.check(&k, 0)));
    }
    let Decision::Deny { retry_after } = rl.check(&k, 0) else {
        panic!("expected deny");
    };
    let at = u64::try_from(retry_after.as_millis()).unwrap();
    // Nothing else is sent, so one request at the advertised time is admitted.
    assert!(is_allow(rl.check(&k, at)));
}

#[test]
fn recovers_after_full_period() {
    let rl = limiter(100);
    let k = ip(3);
    for _ in 0..100 {
        assert!(is_allow(rl.check(&k, 0)));
    }
    // At one full period the old burst still weighs 1/1 (window is 2P wide);
    // by 2P it has fully aged out and a fresh 100 are admitted.
    for _ in 0..100 {
        assert!(is_allow(rl.check(&k, 2000)), "after 2P the window is empty");
    }
    assert!(!is_allow(rl.check(&k, 2000)));
}

#[test]
fn keys_are_independent() {
    let rl = limiter(3);
    for _ in 0..3 {
        assert!(is_allow(rl.check(&ip(4), 0)));
    }
    assert!(!is_allow(rl.check(&ip(4), 0)));
    assert!(is_allow(rl.check(&ip(5), 0)));
}

#[test]
fn bytes_keys_work_like_ip_keys() {
    let rl = limiter(2);
    let k = StickKey::Bytes(b"tenant-a".to_vec().into_boxed_slice());
    assert!(is_allow(rl.check(&k, 0)));
    assert!(is_allow(rl.check(&k, 0)));
    assert!(!is_allow(rl.check(&k, 0)));
}

#[test]
fn zero_limit_always_denies_with_positive_retry() {
    let rl = limiter(0);
    match rl.check(&ip(6), 0) {
        Decision::Deny { retry_after } => assert!(retry_after > Duration::ZERO),
        Decision::Allow => panic!("limit 0 must deny"),
    }
}

#[test]
fn overshoot_is_bounded_under_contention() {
    // 8 threads hammer one key at the same instant. Each thread reads the window
    // before counting its own event, so concurrent threads can all pass the
    // check together: at most `threads - 1` extra admissions per period.
    // Lower bound: the first `limit` readers in read order always see < limit.
    const THREADS: u64 = 8;
    const LIMIT: u32 = 100;
    for iter in 0..25 {
        let rl = Arc::new(limiter(LIMIT));
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let rl = Arc::clone(&rl);
                thread::spawn(move || {
                    let k = ip(7);
                    (0..1000).filter(|_| is_allow(rl.check(&k, 5000))).count() as u64
                })
            })
            .collect();
        let allowed: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert!(
            allowed >= u64::from(LIMIT) && allowed <= u64::from(LIMIT) + THREADS,
            "iter {iter}: allowed {allowed}"
        );
    }
}

#[test]
fn from_config_per_ip_second() {
    let cfg = RateLimit {
        count: 100,
        period: Period::Second,
        key: RateKey::Ip,
    };
    let rl = RateLimiter::from_config(&cfg, 4);
    assert_eq!(rl.limit(), 100);
    assert_eq!(rl.period(), Duration::from_secs(1));
    for _ in 0..100 {
        assert!(is_allow(rl.check(&ip(8), 0)));
    }
    assert!(!is_allow(rl.check(&ip(8), 0)));
}

#[test]
fn from_config_minute_and_hour_periods() {
    let minute = RateLimit {
        count: 5,
        period: Period::Minute,
        key: RateKey::Header("x-api-key".into()),
    };
    let hour = RateLimit {
        count: 5,
        period: Period::Hour,
        key: RateKey::Ip,
    };
    assert_eq!(
        RateLimiter::from_config(&minute, 1).period(),
        Duration::from_secs(60)
    );
    assert_eq!(
        RateLimiter::from_config(&hour, 1).period(),
        Duration::from_secs(3600)
    );
}

/// `limit * period` in milliseconds does not fit in 64 bits for a large limit and a long period;
/// the decision must not overflow (a panic in a debug build, a wrong answer in a release one).
#[test]
fn a_large_limit_over_a_long_period_does_not_overflow() {
    let table = Table::new(TableConfig {
        threads: 1,
        max_entries: 16,
        expire: Duration::from_secs(2),
        rate_period: Duration::from_millis(1 << 33),
    });
    let rl = RateLimiter::new(table, 1 << 31);
    assert!(is_allow(rl.check(&ip(1), 0)));
    assert!(is_allow(rl.check(&ip(1), 1)));
}
