//! Micro-benchmark, not a correctness test. Run with:
//! `cargo test -p uniproxy-h2 --release -- --ignored --nocapture`

use std::hint::black_box;
use std::time::Instant;

use uniproxy_h2::hpack::{DecodeLimits, Decoder, Encoder, Indexing};

/// A typical desktop-browser request header block: about 15 fields, long values.
const BROWSER_REQUEST: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "www.example.com"),
    (":path", "/search?q=uniproxy&lang=en"),
    (
        "sec-ch-ua",
        "\"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"",
    ),
    ("sec-ch-ua-mobile", "?0"),
    ("sec-ch-ua-platform", "\"macOS\""),
    ("upgrade-insecure-requests", "1"),
    (
        "user-agent",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    ),
    (
        "accept",
        "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
    ),
    ("sec-fetch-site", "same-origin"),
    ("sec-fetch-mode", "navigate"),
    ("sec-fetch-user", "?1"),
    ("sec-fetch-dest", "document"),
    ("accept-encoding", "gzip, deflate, br, zstd"),
    ("accept-language", "en-US,en;q=0.9,de;q=0.8"),
    ("cookie", "session=8f3a2c9e7b1d4f6a; theme=dark; consent=1"),
];

#[test]
#[ignore]
fn decode_browser_request_ns_per_op() {
    let fields = BROWSER_REQUEST;

    // Literal, never-inserted fields keep the dynamic table constant, so every
    // iteration does identical work. Huffman is on (the default).
    let mut enc = Encoder::new(4096);
    let mut block = Vec::new();
    enc.encode(
        fields
            .iter()
            .map(|(n, v)| (n.as_bytes(), v.as_bytes(), Indexing::Without)),
        &mut block,
    );

    let raw: usize = fields.iter().map(|(n, v)| n.len() + v.len()).sum();
    println!(
        "fields: {}, raw bytes: {raw}, encoded block: {} bytes",
        fields.len(),
        block.len()
    );

    let limits = DecodeLimits::default();
    let mut dec = Decoder::new(4096);
    let mut sink = 0usize;
    let run = |dec: &mut Decoder, sink: &mut usize| {
        dec.decode(&block, &limits, &mut |n: &[u8], v: &[u8], _| {
            *sink += n.len() + v.len()
        })
        .unwrap();
    };

    for _ in 0..20_000 {
        run(&mut dec, &mut sink);
    }
    let iters: u32 = 500_000;
    let start = Instant::now();
    for _ in 0..iters {
        run(black_box(&mut dec), &mut sink);
    }
    let elapsed = start.elapsed();
    black_box(sink);

    let ns_per_op = elapsed.as_nanos() as f64 / f64::from(iters);
    println!(
        "HPACK decode, browser request ({} fields): {ns_per_op:.0} ns/op ({iters} iterations)",
        fields.len()
    );
    println!(
        "  throughput over raw header bytes: {:.0} MB/s",
        raw as f64 / ns_per_op * 1000.0
    );
}
