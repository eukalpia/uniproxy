#![no_main]

//! The line parser must never panic, whatever the bytes. Inputs are fed as UTF-8 (the socket
//! layer decodes lines before parsing), and the payload form is exercised as well.

use libfuzzer_sys::fuzz_target;
use uniproxy_api::{parse_line, parse_line_with_payload, payload_pattern};

fuzz_target!(|data: &[u8]| {
    let Ok(line) = std::str::from_utf8(data) else {
        return;
    };
    let _ = parse_line(line);
    if payload_pattern(line).is_some() {
        let _ = parse_line_with_payload(line, Some("payload\n"));
    }
});
