//! Throughput benchmark, not a correctness test. Run with:
//! `cargo test -p uniproxy-h2conn --release -- --ignored --nocapture bench_get`

use crate::support;
use support::*;

use std::hint::black_box;
use std::time::Instant;

const REQUESTS: u32 = 200_000;

#[test]
#[ignore]
fn bench_get_flood_requests_per_second() {
    // Batches of BATCH requests: a real client never has more streams open
    // than the advertised SETTINGS_MAX_CONCURRENT_STREAMS (100).
    const BATCH: u32 = 100;
    let mut client = Client::new();
    let mut conn = Connection::server(Settings::default());
    feed_all(&mut conn, &Client::preface()).unwrap();
    take_raw(&mut conn);

    // Frames are built before the clock starts: only the server is timed.
    let mut batches = Vec::new();
    let mut next = 0u32;
    while next < REQUESTS {
        let end = (next + BATCH).min(REQUESTS);
        let mut wire = Vec::new();
        for i in next..end {
            wire.extend(client.headers(1 + 2 * i, GET, true));
        }
        batches.push(wire);
        next = end;
    }

    let started = Instant::now();
    let mut answered = 0u32;
    for wire in &batches {
        let mut pos = 0;
        while pos < wire.len() {
            let n = conn.feed(&wire[pos..], 0).expect("flood is valid");
            pos += n;
            while let Some(ev) = conn.poll_event() {
                if let Event::Request {
                    stream, headers, ..
                } = ev
                {
                    black_box(headers.len());
                    conn.send_headers(stream, RESPONSE_200, true).unwrap();
                    answered += 1;
                }
            }
            let out = conn.pending_output().len();
            black_box(conn.pending_output().first().copied());
            conn.consume_output(out);
            assert!(n > 0, "no progress: the loop would spin");
        }
    }
    let elapsed = started.elapsed();
    assert_eq!(answered, REQUESTS);
    let rps = f64::from(answered) / elapsed.as_secs_f64();
    println!(
        "bench_get: {answered} GET requests in {:.3} s, {rps:.0} req/s (1 connection, 1 thread)",
        elapsed.as_secs_f64()
    );
}
