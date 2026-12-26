#![no_main]

//! ACME URL and DNS name validation: every accepted `https://` URL must carry a DNS host,
//! non-zero port, origin-form target, and build a valid HTTP/1.1 request head.

use libfuzzer_sys::fuzz_target;
use uniproxy_acme::fuzz;
use uniproxy_h1::{Header, Limits, Status, parse_request};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };

    if let Ok(url) = fuzz::parse_url(s) {
        assert!(url.port > 0);
        assert!(!url.host.is_empty() && url.host.len() <= 253);
        assert!(url.host.bytes().any(|b| b.is_ascii_lowercase()));
        assert!(url.target.starts_with('/'));
        assert!(!url.target.bytes().any(|b| b.is_ascii_control() || b == b' ' || b == b'#'));

        let req = fuzz::build_get_request(s).expect("accepted URL must build a valid request");
        let mut headers = [Header::default(); 32];
        let limits = Limits { max_head_bytes: usize::MAX, max_target_len: usize::MAX, ..Limits::default() };
        match parse_request(&req, &limits, &mut headers) {
            Ok(Status::Complete { head_len, .. }) => assert_eq!(head_len, req.len()),
            other => panic!("built ACME request failed to parse: {other:?}"),
        }
    }

    if fuzz::check_dns_name(s, false) {
        assert!(s.len() <= 253 && s.contains('.') && !s.contains('*'));
    }
    let _ = fuzz::check_dns_name(s, true);
});
