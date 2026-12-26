#![no_main]

//! `split_target`: origin-form and `*` stay untouched, every split absolute-form target produces
//! an idempotent origin-form starting with `/`, and every valid HTTP/1 request-target splits into
//! a valid origin-form target.

use libfuzzer_sys::fuzz_target;
use uniproxy_h1::check_request_line;
use uniproxy_http::head::split_target;

fuzz_target!(|data: &[u8]| {
    let (auth, origin) = split_target(data);

    if data.starts_with(b"/") || data == b"*" {
        assert!(auth.is_none(), "origin-form or asterisk must never yield an authority");
        assert_eq!(origin.as_ref(), data);
    }

    if let Some(authority) = auth {
        assert!(origin.starts_with(b"/"), "split absolute-form target must start with '/'");
        assert!(
            !authority.contains(&b'/') && !authority.contains(&b'?'),
            "authority must stop before path or query"
        );
        let (auth2, origin2) = split_target(&origin);
        assert!(auth2.is_none(), "origin output of split_target must be idempotent");
        assert_eq!(origin2.as_ref(), origin.as_ref());
    }

    if check_request_line(b"GET", data).is_ok() {
        assert!(
            check_request_line(b"GET", &origin).is_ok(),
            "valid GET request-target must split into a valid GET target"
        );
    }
    if check_request_line(b"OPTIONS", data).is_ok() {
        assert!(
            check_request_line(b"OPTIONS", &origin).is_ok(),
            "valid OPTIONS request-target must split into a valid OPTIONS target"
        );
    }
});
