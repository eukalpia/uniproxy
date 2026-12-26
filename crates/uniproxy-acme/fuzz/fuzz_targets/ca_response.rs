#![no_main]

//! ACME CA HTTP responses, JSON objects (order, authorization, problem), Retry-After backoff,
//! and PEM chain checks.

use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use uniproxy_acme::fuzz;

const MAX_BODY: usize = 1 << 20;

fuzz_target!(|data: &[u8]| {
    for (method, eof, clean) in [("GET", false, false), ("GET", true, true), ("GET", true, false), ("HEAD", true, true)] {
        if let Ok(Some((_, headers, body))) = fuzz::parse_message(data, method, eof, clean) {
            assert!(body.len() <= MAX_BODY);
            let has_cl = headers.iter().any(|(n, _)| n == "content-length");
            let has_te = headers.iter().any(|(n, _)| n == "transfer-encoding");
            assert!(!(has_cl && has_te), "ambiguous CL+TE response must be rejected");
            if method == "HEAD" {
                assert!(body.is_empty());
            }
        }
    }

    if let Some((order_authzs, authz_challs, _)) = fuzz::parse_ca_json(data) {
        if let Some(n) = order_authzs {
            assert!(n <= 200);
        }
        if let Some(n) = authz_challs {
            assert!(n <= 32);
        }
    }

    if let Ok(s) = std::str::from_utf8(data) {
        assert!(fuzz::poll_wait(Some(s), Duration::from_secs(2)) >= Duration::from_secs(1));
        if let Some(wait) = fuzz::backoff(0, Some(s)) {
            assert!(wait >= Duration::from_secs(1) && wait <= Duration::from_secs(300));
        }
    }

    let _ = fuzz::check_chain(data, &[String::from("example.com")], b"");
});
