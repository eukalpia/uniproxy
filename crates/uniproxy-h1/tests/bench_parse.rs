//! `cargo test --release -p uniproxy-h1 --test all -- bench_parse:: --ignored --nocapture`

use uniproxy_h1::{Header, Limits, Status, parse_request};

#[test]
#[ignore]
fn bench_parse_request() {
    let mut head = b"GET /api/v1/items?id=42&sort=desc HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.5\r\nAccept-Encoding: gzip, deflate, br\r\nCookie: session=0123456789abcdef0123456789abcdef; theme=dark; lang=en\r\n".to_vec();
    for i in 0..8 {
        head.extend_from_slice(format!("X-Request-Header-{i}: some-reasonably-long-value-{i}-abcdefghijklmnop\r\n").as_bytes());
    }
    head.extend_from_slice(b"\r\n");
    let limits = Limits::default();
    let n = 2_000_000;
    let t = std::time::Instant::now();
    let mut sum = 0usize;
    for _ in 0..n {
        let mut hs = [Header::default(); 64];
        if let Ok(Status::Complete { value, .. }) = parse_request(std::hint::black_box(&head), &limits, &mut hs) {
            sum += value.headers.len();
        }
    }
    println!("parse_request: {:.1} ns per {}-byte head ({sum})", t.elapsed().as_nanos() as f64 / n as f64, head.len());
}
