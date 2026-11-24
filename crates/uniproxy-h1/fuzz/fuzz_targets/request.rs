#![no_main]

use libfuzzer_sys::fuzz_target;
use uniproxy_h1::{Header, Limits, Status, parse_request, request_body};

fuzz_target!(|data: &[u8]| {
    let limits = Limits::default();
    let mut headers = [Header::default(); 128];
    let whole = parse_request(data, &limits, &mut headers).map(|s| match s {
        Status::Complete { head_len, .. } => Some(head_len),
        Status::Partial => None,
    });
    if let Ok(Status::Complete { value, .. }) = parse_request(data, &limits, &mut headers) {
        let _ = request_body(&value);
    }
    // Prefixes must be Partial or fail with the whole input's error. Bounded to keep it linear-ish.
    if data.len() <= 1024 {
        for k in 0..data.len() {
            let mut slots = [Header::default(); 128];
            let prefix = parse_request(&data[..k], &limits, &mut slots).map(|s| match s {
                Status::Complete { head_len, .. } => Some(head_len),
                Status::Partial => None,
            });
            match (&prefix, &whole) {
                (Ok(None), _) => {}
                // A prefix that already holds the whole head gives the same head length.
                (Ok(Some(a)), Ok(Some(b))) if a == b => {}
                (Err(a), Err(b)) => assert_eq!(a, b, "prefix error differs from whole error"),
                _ => panic!("prefix {k} produced a result the whole input does not"),
            }
        }
    }
});
