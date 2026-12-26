#![no_main]

//! QUIC reload handoff wire format (`Word`) and generation environment specification parser.

use libfuzzer_sys::fuzz_target;
use uniproxy_quic::fuzz;

fuzz_target!(|data: &[u8]| {
    if let Some((first, Some((second, encoded_len)))) = fuzz::word_roundtrip(data) {
        assert_eq!(first, second, "decoded reload Word must round-trip identically");
        assert!(encoded_len <= fuzz::MAX_WORD);
    }

    if let Ok(text) = std::str::from_utf8(data)
        && let Some(((first_gen, _), older)) = fuzz::parse_env(text)
    {
        assert!(first_gen < fuzz::GENERATION_COUNT);
        assert!(older.iter().all(|(g, _)| *g < fuzz::GENERATION_COUNT));
    }
});
