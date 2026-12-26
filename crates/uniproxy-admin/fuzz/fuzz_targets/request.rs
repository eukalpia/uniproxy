#![no_main]

//! Admin HTTP request parser: accepted heads respect the 8 KiB head and 64 KiB body limits,
//! re-parse identically when sliced to `head_len`, are incomplete on any strict prefix, and
//! strip query strings from GET paths.

use libfuzzer_sys::fuzz_target;
use uniproxy_admin::fuzz::{Parsed, parse_request};

const MAX_HEAD: usize = 8 * 1024;
const MAX_BODY: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    let Parsed::Complete { head_len, body_len, get_path, is_commands } = parse_request(data) else {
        return;
    };

    assert!(head_len > 0 && head_len <= data.len() && head_len <= MAX_HEAD);
    assert!(body_len.is_none_or(|n| n <= MAX_BODY));
    if let Some(path) = &get_path {
        assert!(!path.contains(&b'?'), "GET path must have query stripped");
    }
    if is_commands {
        assert!(body_len.is_some(), "POST /api commands must have a bounded Content-Length");
    }

    // Slicing to `head_len` parses identically.
    match parse_request(&data[..head_len]) {
        Parsed::Complete { head_len: h2, body_len: b2, .. } => {
            assert_eq!(h2, head_len);
            assert_eq!(b2, body_len);
        }
        other => panic!("request cut to head_len did not re-parse cleanly: {}", matches!(other, Parsed::Partial)),
    }

    // Any strict prefix is never a complete request.
    assert!(
        !matches!(parse_request(&data[..head_len - 1]), Parsed::Complete { .. }),
        "strict prefix of a complete head must not parse as complete"
    );
});
