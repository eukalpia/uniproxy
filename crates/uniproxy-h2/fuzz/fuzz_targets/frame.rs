#![no_main]

use libfuzzer_sys::fuzz_target;
use uniproxy_h2::frame::{DEFAULT_MAX_FRAME_SIZE, decode_frame};

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    while let Ok(Some((_frame, used))) = decode_frame(rest, DEFAULT_MAX_FRAME_SIZE) {
        rest = &rest[used..];
    }
    let _ = uniproxy_h2::preface::check_client_preface(data);
});
