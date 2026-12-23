#![no_main]

//! The client side with a request on its way. The fuzzed bytes are what the server sends on the
//! request stream, after a valid control stream with SETTINGS.

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use uniproxy_h3::{Connection, Settings};

fuzz_target!(|data: &[u8]| {
    let mut conn = Connection::client(Settings::client());
    let fields: &[(&[u8], &[u8])] = &[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"a"),
        (b":path", b"/"),
    ];
    let _ = conn.open(fields, true);
    // Server control stream: type 0x00, then an empty SETTINGS frame.
    let _ = conn.recv(3, &mut Bytes::from_static(&[0x00, 0x04, 0x00]), false, 0);
    uniproxy_h3_fuzz::drive(conn, 0, data);
});
