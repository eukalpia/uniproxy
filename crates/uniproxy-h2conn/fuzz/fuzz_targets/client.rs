#![no_main]

//! The client side with a few requests on their way. The fuzzed bytes are what the server sends.

use libfuzzer_sys::fuzz_target;
use uniproxy_h2conn::{Connection, Settings};

fuzz_target!(|data: &[u8]| {
    let mut conn = Connection::client(Settings::client());
    for (method, end) in [(&b"GET"[..], true), (b"POST", false), (b"HEAD", true)] {
        let fields: &[(&[u8], &[u8])] = &[(b":method", method), (b":scheme", b"http"), (b":path", b"/"), (b":authority", b"a")];
        conn.open(fields, end).expect("a new connection takes requests");
    }
    // An empty SETTINGS frame first: without it every input ends at once.
    let mut input = vec![0, 0, 0, 4, 0, 0, 0, 0, 0];
    input.extend_from_slice(data);
    uniproxy_h2conn_fuzz::drive(conn, &input);
});
