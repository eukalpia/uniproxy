//! Micro-benchmark: cost of one `LogHandle::log` call for a typical access line.
//! Run with: cargo test -p uniproxy-log --release --test all -- bench:: --ignored --nocapture

use std::net::SocketAddr;
use std::time::{Duration, Instant, UNIX_EPOCH};

use uniproxy_log::{AccessRecord, LineBuf, LogOptions, Logger, Request, Sink, format_default};

#[test]
#[ignore]
fn log_call_cost_default_format() {
    const N: u64 = 2_000_000;
    let logger = Logger::start(Sink::Discard, LogOptions::default());
    let h = logger.handle();
    let rec = AccessRecord {
        ts: UNIX_EPOCH + Duration::from_millis(1_700_000_000_123),
        client: "192.0.2.7:40000".parse::<SocketAddr>().unwrap(),
        frontend: "https-in",
        backend: "api",
        server: Some("10.1.2.3:8080".parse().unwrap()),
        request: Some(Request { method: "GET", path: "/v1/items?id=7&page=2", status: 200 }),
        bytes_in: 123,
        bytes_out: 4567,
        duration: Duration::from_micros(12_345),
        termination: "--",
    };
    let start = Instant::now();
    for _ in 0..N {
        h.log(|lb| format_default(&rec, lb));
    }
    let elapsed = start.elapsed();
    println!(
        "uniproxy-log: {:.1} ns per log call (default format, {} calls, {} dropped)",
        elapsed.as_nanos() as f64 / N as f64,
        N,
        h.dropped()
    );

    // Formatting alone into an in-memory buffer, for comparison.
    let mut lb = LineBuf::new();
    let start = Instant::now();
    for _ in 0..N {
        lb.clear();
        format_default(&rec, &mut lb);
    }
    println!(
        "uniproxy-log: {:.1} ns per format_default into memory (no ring)",
        start.elapsed().as_nanos() as f64 / N as f64
    );
}
