#![no_main]

use libfuzzer_sys::fuzz_target;
use uniproxy_h1::{Header, Limits, Method, Status, parse_response, response_body};

fuzz_target!(|data: &[u8]| {
    let mut headers = [Header::default(); 128];
    if let Ok(Status::Complete { value, .. }) = parse_response(data, &Limits::default(), &mut headers) {
        let _ = response_body(&value, &Method::Get);
        let _ = response_body(&value, &Method::Connect);
    }
});
