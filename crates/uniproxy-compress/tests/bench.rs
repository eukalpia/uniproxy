//! Micro benchmark, not a correctness test. Run with:
//! `cargo test -p uniproxy-compress --release --test all -- bench:: --ignored --nocapture`

use crate::common;

use std::time::{Duration, Instant};

use common::{compress_in_chunks, json_body};
use uniproxy_compress::Algo;

const BODY_LEN: usize = 1024 * 1024;
const MIN_RUN: Duration = Duration::from_millis(400);

fn measure(algo: Algo, level: u32, body: &[u8]) -> (f64, f64) {
    let mut total = 0usize;
    let mut out_len = 0usize;
    let start = Instant::now();
    let mut runs = 0u32;
    while start.elapsed() < MIN_RUN || runs < 3 {
        let out = compress_in_chunks(algo, level, body, 16 * 1024);
        out_len = out.len();
        total += body.len();
        runs += 1;
    }
    let secs = start.elapsed().as_secs_f64();
    let mb_per_s = total as f64 / secs / (1024.0 * 1024.0);
    let ratio = body.len() as f64 / out_len as f64;
    (mb_per_s, ratio)
}

#[test]
#[ignore = "benchmark: run with --ignored --nocapture in release"]
fn throughput_per_algo_and_level() {
    let body = json_body(BODY_LEN, 42);
    println!("body: {} bytes JSON-like, chunks of 16 KiB", body.len());
    println!(
        "{:<10} {:>5} {:>12} {:>8}",
        "algo", "level", "MiB/s", "ratio"
    );
    let mut configs: Vec<(Algo, u32)> = Vec::new();
    for level in 1..=6 {
        configs.push((Algo::Gzip, level));
    }
    for level in 0..=5 {
        configs.push((Algo::Brotli, level));
    }
    for (algo, level) in configs {
        let (mbps, ratio) = measure(algo, level, &body);
        println!(
            "{:<10} {:>5} {:>12.1} {:>8.2}",
            format!("{algo:?}"),
            level,
            mbps,
            ratio
        );
    }
}
