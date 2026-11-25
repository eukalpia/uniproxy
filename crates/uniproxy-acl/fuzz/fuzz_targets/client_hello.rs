#![no_main]

//! Arbitrary bytes into the TLS ClientHello and handshake-type parsers. Nothing may panic, and
//! a prefix of the input must either be partial or decide what the whole input decides (a
//! complete prefix gives the same hello, an invalid prefix means the whole input is invalid).

use libfuzzer_sys::fuzz_target;
use uniproxy_acl::tls;
use uniproxy_acl::wire::Parse;

fuzz_target!(|data: &[u8]| {
    let whole = tls::client_hello(data);
    let whole_type = tls::handshake_type(data);
    // Bounded so the prefix loop stays linear in practice.
    for k in 0..data.len().min(1024) {
        match tls::client_hello(&data[..k]) {
            Parse::Partial => {}
            Parse::Invalid => assert!(
                matches!(whole, Parse::Invalid),
                "prefix of {k} bytes is invalid but the whole input is not"
            ),
            Parse::Complete(p) => assert_eq!(Parse::Complete(p), whole, "prefix {k}"),
        }
        match tls::handshake_type(&data[..k]) {
            Parse::Partial => {}
            Parse::Invalid => assert!(
                matches!(whole_type, Parse::Invalid),
                "handshake type: prefix of {k} bytes is invalid but the whole input is not"
            ),
            Parse::Complete(t) => assert_eq!(Parse::Complete(t), whole_type, "prefix {k}"),
        }
    }
});
