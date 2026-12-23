#![no_main]

use libfuzzer_sys::fuzz_target;
use uniproxy_fcgi::{Header, Status, parse_cgi_head};

fuzz_target!(|data: &[u8]| {
    let mut slots = [Header::default(); 16];
    if let Ok(Status::Complete { head_len, value }) = parse_cgi_head(data, 4096, &mut slots) {
        assert!(head_len <= data.len());
        assert!(value.headers.iter().all(|h| !h.name.is_empty()));
    }
});
