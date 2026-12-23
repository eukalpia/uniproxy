//! Benchmark-style test: `cargo test -p uniproxy-rules --test all -- bench:: --ignored --nocapture`.

use crate::common;

use std::time::Instant;

use common::*;
use uniproxy_rules::Phase;

#[test]
#[ignore]
fn ten_rules_on_a_typical_request() {
    let rs = parse(
        Phase::Request,
        &[
            "del-header X-Forwarded-For",
            "set-header X-Forwarded-For %[src]",
            "set-header X-Forwarded-Proto http",
            "set-var(txn.tenant) req.hdr(host),lower",
            "deny if { src 203.0.113.0/24 }",
            "deny if { path_beg /admin } !{ src 192.0.2.0/24 }",
            "redirect scheme https if { ssl_fc 1 }",
            "set-header X-Trace %[uuid]",
            "replace-header User-Agent ^curl/(.*)$ curl-\\1",
            "allow if { req.hdr(user-agent) -m found }",
        ],
    );
    let rs = rs.expect("parses");
    let ctx = request()
        .header("X-Forwarded-For", "10.0.0.1")
        .header("Cookie", "a=b; c=d");
    let iterations = 200_000u32;
    let start = Instant::now();
    let mut sink = 0usize;
    for _ in 0..iterations {
        let (verdict, edits) = run(&rs, &ctx);
        // All ten rules must run: a final action would end the loop early.
        assert_eq!(verdict, uniproxy_rules::Verdict::Continue);
        sink += edits.request_headers().map_or(0, <[_]>::len);
    }
    let elapsed = start.elapsed();
    println!(
        "ten rules, typical request: {:.0} ns/eval over {iterations} evals (sink {sink})",
        elapsed.as_nanos() as f64 / f64::from(iterations)
    );
}
