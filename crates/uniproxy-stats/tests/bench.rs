//! Benchmarks, run on demand:
//!
//! ```text
//! cargo test --release -p uniproxy-stats --test all -- bench:: --ignored --nocapture
//! ```
//!
//! They are `#[ignore]` so the normal test run stays fast. Numbers depend on the
//! machine. Compare runs on the same machine only.

use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use std::sync::Arc;
use uniproxy_stats::{FrontendId, Registry, RegistryBuilder, ServerState, Tally};

const HOT_ITERS: u64 = 50_000_000;

/// Runs `per_thread` on `threads` threads, each with its own claimed handle, and
/// returns the wall time per iteration seen by one thread.
fn per_iteration(threads: usize, iters: u64, per_thread: impl Fn(usize, u64) + Sync) -> f64 {
    let start = Instant::now();
    std::thread::scope(|s| {
        for t in 0..threads {
            let per_thread = &per_thread;
            s.spawn(move || per_thread(t, iters));
        }
    });
    start.elapsed().as_secs_f64() * 1e9 / iters as f64
}

fn hot_registry(threads: usize) -> (Registry, FrontendId, Arc<Tally>) {
    let mut b = RegistryBuilder::new();
    let fe = b.frontend("site");
    let be = b.backend("pool");
    let reg = b.build(threads).expect("registry");
    let srv = reg.add_server(be, "srv", false, ServerState::default()).unwrap();
    (reg, fe, srv)
}

#[test]
#[ignore = "benchmark: run with --release --ignored --nocapture"]
fn bench_hot_path_ns_per_increment() {
    for threads in [1usize, 8] {
        let (reg, fe, srv) = hot_registry(threads);
        let ns_bytes = per_iteration(threads, HOT_ITERS, |t, n| {
            let ts = reg.thread(t).expect("claim");
            let f = ts.frontend(fe);
            for i in 0..n {
                f.bytes_in(black_box(i & 7));
            }
        });
        let ns_req = per_iteration(threads, HOT_ITERS, |t, n| {
            let ts = reg.thread(t).expect("claim");
            let f = ts.frontend(fe);
            for i in 0..n {
                f.request(black_box(i >> 10));
            }
        });
        let ns_hist = per_iteration(threads, HOT_ITERS / 10, |t, n| {
            let ts = reg.thread(t).expect("claim");
            let sv = ts.server(&srv);
            for i in 0..n {
                sv.total_time(black_box(Duration::from_micros(i & 0xffff)));
            }
        });
        println!(
            "hot path, {threads} thread(s), distinct per-thread blocks: \
             bytes_in = {ns_bytes:.2} ns, request(now) with rate window = {ns_req:.2} ns, \
             histogram observe = {ns_hist:.2} ns (per call, wall, per thread)"
        );
    }

    // Reference: one shared atomic that every thread increments. This is what the
    // per-thread blocks avoid.
    let shared = AtomicU64::new(0);
    for threads in [1usize, 8] {
        let ns = per_iteration(threads, HOT_ITERS, |_, n| {
            for _ in 0..n {
                shared.fetch_add(black_box(1), Ordering::Relaxed);
            }
        });
        println!("reference, {threads} thread(s), ONE shared AtomicU64 fetch_add: {ns:.2} ns");
    }
    black_box(shared.load(Ordering::Relaxed));
}

fn populated_registry(sites: usize, threads: usize) -> Registry {
    let mut b = RegistryBuilder::new();
    let mut fes = Vec::new();
    let mut bes = Vec::new();
    for i in 0..sites {
        fes.push(b.frontend(format!("site-{i}")));
        bes.push(b.backend(format!("pool-{i}")));
    }
    let reg = b.build(threads).expect("registry");
    let add = |be, name, backup| reg.add_server(be, name, backup, ServerState::default()).unwrap();
    let srvs: Vec<_> = bes.into_iter().map(|be| (add(be, "a", false), add(be, "b", true)).0).collect();
    let ts = reg.thread(0).expect("claim");
    for (i, fe) in fes.iter().enumerate() {
        let f = ts.frontend(*fe);
        f.request(0);
        f.response(200);
        f.bytes_in(512);
        let s = ts.server(&srvs[i]);
        s.connect_time(Duration::from_micros(900));
        s.total_time(Duration::from_millis(12));
    }
    reg
}

fn median_ms(mut samples: Vec<f64>) -> f64 {
    samples.sort_by(f64::total_cmp);
    samples[samples.len() / 2]
}

#[test]
#[ignore = "benchmark: run with --release --ignored --nocapture"]
fn bench_snapshot_500_sites_2_servers() {
    let reg = populated_registry(500, 8);
    let now = reg.now_ms();
    let runs = 30;

    let snap_ms = median_ms(
        (0..runs)
            .map(|_| {
                let t = Instant::now();
                black_box(reg.snapshot(black_box(now)));
                t.elapsed().as_secs_f64() * 1e3
            })
            .collect(),
    );
    let snap = reg.snapshot(now);

    let prom_ms = median_ms(
        (0..runs)
            .map(|_| {
                let mut out = String::new();
                let t = Instant::now();
                snap.prometheus(&mut out);
                black_box(&out);
                t.elapsed().as_secs_f64() * 1e3
            })
            .collect(),
    );
    let mut prom = String::new();
    snap.prometheus(&mut prom);

    let json_ms = median_ms(
        (0..runs)
            .map(|_| {
                let t = Instant::now();
                black_box(snap.to_json());
                t.elapsed().as_secs_f64() * 1e3
            })
            .collect(),
    );
    let csv_ms = median_ms(
        (0..runs)
            .map(|_| {
                let t = Instant::now();
                black_box(snap.csv());
                t.elapsed().as_secs_f64() * 1e3
            })
            .collect(),
    );

    println!(
        "snapshot, 500 sites x 2 servers, 8 blocks (median of {runs}): \
         snapshot() = {snap_ms:.3} ms, prometheus() = {prom_ms:.3} ms ({} bytes), \
         to_json() = {json_ms:.3} ms, csv() = {csv_ms:.3} ms",
        prom.len()
    );
}

/// 100 frontends, 100 backends of 10 servers each: 1000 servers, with traffic on every one.
fn thousand_server_registry() -> Registry {
    let mut b = RegistryBuilder::new();
    let mut bes = Vec::new();
    for i in 0..100 {
        b.frontend(format!("site-{i}"));
        bes.push(b.backend(format!("pool-{i}")));
    }
    let reg = b.build(8).expect("registry");
    let ts = reg.thread(0).expect("claim");
    for i in 0..1000 {
        let state = ServerState { up: i % 17 != 0, weight: 1 + (i % 5) as u32, last_change_ms: 1_000, ..ServerState::default() };
        let s = reg.add_server(bes[i / 10], &format!("srv-{}", i % 10), i % 10 == 9, state).unwrap();
        let sv = ts.server(&s);
        sv.request(0);
        sv.response(200);
        sv.connect_time(Duration::from_micros(800 + i as u64));
        sv.total_time(Duration::from_millis(12));
    }
    reg
}

#[test]
#[ignore = "benchmark: run with --release --ignored --nocapture"]
fn bench_prometheus_1000_servers() {
    let reg = thousand_server_registry();
    let now = reg.now_ms();
    let runs = 30;

    let snap_ms = median_ms(
        (0..runs)
            .map(|_| {
                let t = Instant::now();
                black_box(reg.snapshot(black_box(now)));
                t.elapsed().as_secs_f64() * 1e3
            })
            .collect(),
    );
    let snap = reg.snapshot(now);

    // One buffer for every scrape, as the admin endpoint does: `clear` keeps capacity.
    let mut out = String::new();
    snap.prometheus(&mut out);
    let lines = out.lines().count();
    let bytes = out.len();
    let prom_ms = median_ms(
        (0..runs)
            .map(|_| {
                out.clear();
                let t = Instant::now();
                snap.prometheus(&mut out);
                black_box(&out);
                t.elapsed().as_secs_f64() * 1e3
            })
            .collect(),
    );

    println!(
        "1000 servers (100 backends x 10), 100 frontends (median of {runs}): \
         snapshot() = {snap_ms:.3} ms, prometheus() into a reused String = {prom_ms:.3} ms \
         ({lines} lines, {bytes} bytes, {:.0} ns per line)",
        prom_ms * 1e6 / lines as f64
    );
}
