#![no_main]

//! What a CA says of the time to renew, and what a name server answers to an update of a zone.

use libfuzzer_sys::fuzz_target;
use uniproxy_acme::fuzz;

fuzz_target!(|data: &[u8]| {
    let _ = fuzz::renewal_window(data);
    assert!(!fuzz::takes_update_answer(data), "nobody signs without the key");
});
