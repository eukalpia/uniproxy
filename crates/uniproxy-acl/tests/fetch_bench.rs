//! Rough per-call cost of two hot fetches. Ignored by default; run with
//! `cargo test -p uniproxy-acl --release --test all -- fetch_bench:: --ignored --nocapture`.

use crate::fetch_common;

use std::hint::black_box;
use std::time::Instant;

use fetch_common::{run, s};
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::sample::Sample;

fn request() -> TestCtx {
    TestCtx::get("/api/items?id=42&lang=en&id=7")
        .header("Host", "shop.example.com")
        .header("Accept", "text/html, application/json;q=0.9")
        .header("User-Agent", "bench/1.0 (a, b)")
        .header("Cookie", "sid=abc123; theme=dark")
}

fn per_call(label: &str, iterations: u64, mut f: impl FnMut() -> usize) {
    // Warm up, then measure.
    for _ in 0..iterations / 10 {
        black_box(f());
    }
    let start = Instant::now();
    let mut sink = 0usize;
    for _ in 0..iterations {
        sink = sink.wrapping_add(black_box(f()));
    }
    let elapsed = start.elapsed();
    black_box(sink);
    println!(
        "{label}: {:.1} ns/fetch over {iterations} calls",
        elapsed.as_nanos() as f64 / iterations as f64
    );
}

#[test]
#[ignore]
fn bench_hdr_host_and_url_param_id() {
    let c = request();
    let n = 2_000_000;
    // Length of the borrowed value; no conversion or allocation in the measured closure.
    per_call("hdr(host)", n, || match run("hdr", &c, &[s("host")]) {
        Some(Sample::Str(v)) => v.len(),
        _ => 0,
    });
    per_call("url_param(id)", n, || {
        match run("url_param", &c, &[s("id")]) {
            Some(Sample::Str(v)) => v.len(),
            _ => 0,
        }
    });
}
