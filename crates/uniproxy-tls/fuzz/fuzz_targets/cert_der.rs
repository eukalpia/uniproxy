#![no_main]

//! Certificate DER parsing and display: canonical DER elements must round-trip cleanly and
//! every certificate fingerprint is 40 uppercase hex digits.

use libfuzzer_sys::fuzz_target;
use uniproxy_tls::{fuzz, key_algorithm};

fuzz_target!(|data: &[u8]| {
    let details = fuzz::describe_cert(data);
    assert_eq!(details.sha1.len(), 40);
    assert!(details.sha1.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase()));

    let _ = key_algorithm(data);

    if let Some((tag, value, raw)) = fuzz::read_der(data) {
        assert!(data.starts_with(raw));
        assert_eq!(fuzz::encode_der(tag, value), raw, "canonical DER TLV must round-trip");
    }

    if let Some((tbs_len, serial_len, _)) = fuzz::parse_der_cert(data) {
        assert!(tbs_len <= data.len());
        assert!(serial_len <= data.len());
    }
});
