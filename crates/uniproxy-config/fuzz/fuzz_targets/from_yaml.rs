#![no_main]

use libfuzzer_sys::fuzz_target;

// Config files are text. Invalid UTF-8 is replaced so that the parser still sees the bytes.
// Run with `-timeout=1`: libFuzzer only checks whole seconds, so the ~50 ms budget is enforced
// there in coarse form. A slow input shows up as a timeout artifact.
fuzz_target!(|data: &[u8]| {
    let src = String::from_utf8_lossy(data);
    let _ = uniproxy_config::from_yaml(&src, "fuzz.yaml");
});
