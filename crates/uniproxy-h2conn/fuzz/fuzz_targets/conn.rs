#![no_main]

//! The server side after a valid client preface. The fuzzed bytes are the frames that follow it.

use libfuzzer_sys::fuzz_target;
use uniproxy_h2conn::{Connection, Settings};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fuzz_target!(|data: &[u8]| {
    let mut input = PREFACE.to_vec();
    input.extend_from_slice(data);
    uniproxy_h2conn_fuzz::drive(Connection::server(Settings::default()), &input);
});
