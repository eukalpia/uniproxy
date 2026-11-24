//! Micro-benchmark. Run with:
//! `cargo test -p uniproxy-h1 --release -- --ignored --nocapture`
mod common;

use std::hint::black_box;
use std::time::Instant;
use uniproxy_h1::{Header, Limits, parse_request};

const BROWSER_GET: &[u8] = b"GET /static/css/app.bundle.css?v=2026.11.25 HTTP/1.1\r\n\
Host: www.example.com\r\n\
User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15\r\n\
Accept: text/css,*/*;q=0.1\r\n\
Accept-Encoding: gzip, deflate, br\r\n\
Accept-Language: en-US,en;q=0.9\r\n\
Cache-Control: max-age=0\r\n\
Cookie: session=0123456789abcdef0123456789abcdef; theme=dark; lang=en\r\n\
Referer: https://www.example.com/dashboard/overview?tab=metrics\r\n\
Sec-Fetch-Dest: style\r\n\
Sec-Fetch-Mode: no-cors\r\n\
\r\n";

#[test]
#[ignore]
fn bench_parse_browser_get_ns_per_parse() {
    assert!(
        BROWSER_GET.len() > 450 && BROWSER_GET.len() < 650,
        "fixture size {}",
        BROWSER_GET.len()
    );
    let limits = Limits::default();
    let mut slots = [Header::default(); 16];
    // Warm up.
    for _ in 0..100_000 {
        black_box(parse_request(black_box(BROWSER_GET), &limits, &mut slots).ok());
    }
    let iterations: u32 = 2_000_000;
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(parse_request(black_box(BROWSER_GET), &limits, &mut slots).ok());
    }
    let elapsed = start.elapsed();
    let ns = elapsed.as_nanos() as f64 / f64::from(iterations);
    println!(
        "uniproxy-h1 parse_request: {} bytes, 10 headers, {:.1} ns/parse ({} iterations)",
        BROWSER_GET.len(),
        ns,
        iterations
    );
}
