#![no_main]

//! The server side. The fuzzed bytes are what a client sends on one request stream, after a
//! valid control stream with SETTINGS.

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use uniproxy_h3::{Connection, Settings};

fuzz_target!(|data: &[u8]| {
    let mut conn = Connection::server(Settings::default());
    // Client control stream: type 0x00, then an empty SETTINGS frame.
    let _ = conn.recv(2, &mut Bytes::from_static(&[0x00, 0x04, 0x00]), false, 0);
    uniproxy_h3_fuzz::drive(conn, 0, data);
});
