//! Benchmark for `RateLimiter::check`. Ignored by default; run with
//! `cargo test -p uniproxy-stick --release --test all -- bench:: --ignored --nocapture`.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use uniproxy_config::model::{Period, RateKey, RateLimit};
use uniproxy_stick::{Decision, RateLimiter, StickKey};

const OPS: u64 = 5_000_000;
const KEYS: u32 = 100_000;

fn limiter(threads: usize) -> Arc<RateLimiter<StickKey>> {
    // A generous limit keeps the hot path on the Allow branch.
    let cfg = RateLimit {
        count: u32::MAX / 2,
        period: Period::Second,
        key: RateKey::Ip,
    };
    Arc::new(RateLimiter::from_config(&cfg, threads))
}

fn xorshift(mut x: u64) -> u64 {
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    x
}

fn run(rl: &Arc<RateLimiter<StickKey>>, threads: usize, keys: u32) -> f64 {
    let per_thread = OPS / threads as u64;
    let start = Instant::now();
    let handles: Vec<_> = (0..threads)
        .map(|t| {
            let rl = Arc::clone(rl);
            thread::spawn(move || {
                let mut seed = 0x9E37_79B9_7F4A_7C15u64 ^ (t as u64 + 1);
                let mut allowed = 0u64;
                for i in 0..per_thread {
                    seed = xorshift(seed);
                    let k = if keys == 1 {
                        StickKey::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
                    } else {
                        StickKey::Ip(IpAddr::V4(Ipv4Addr::from((seed % u64::from(keys)) as u32)))
                    };
                    // Time advances slowly so buckets rotate during the run.
                    let now = 1_000 + i / 1_000;
                    if matches!(rl.check(&k, now), Decision::Allow) {
                        allowed += 1;
                    }
                }
                allowed
            })
        })
        .collect();
    let allowed: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
    assert_eq!(allowed, per_thread * threads as u64);
    // Aggregate: wall time divided by all checks across threads.
    start.elapsed().as_nanos() as f64 / OPS as f64
}

#[test]
#[ignore = "benchmark; run in --release with --ignored --nocapture"]
fn bench_check_ns_per_op() {
    let _ = Duration::ZERO;
    let one = limiter(1);
    let hot_1 = run(&one, 1, 1);
    let hot_8 = run(&limiter(8), 8, 1);
    let rnd_1 = run(&limiter(1), 1, KEYS);
    let rnd_8 = run(&limiter(8), 8, KEYS);
    println!("ns/check hot key, 1 thread      : {hot_1:.1}");
    println!("ns/check hot key, 8 threads     : {hot_8:.1} (aggregate wall ns per check)");
    println!("ns/check 100k random, 1 thread  : {rnd_1:.1}");
    println!("ns/check 100k random, 8 threads : {rnd_8:.1} (aggregate wall ns per check)");
}
