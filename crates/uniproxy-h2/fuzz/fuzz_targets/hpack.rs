#![no_main]

use libfuzzer_sys::fuzz_target;
use uniproxy_h2::hpack::{DecodeLimits, Decoder};

fuzz_target!(|data: &[u8]| {
    // The first two bytes choose small limits so that limit paths are reached often.
    let (limits, block) = match data {
        [a, b, rest @ ..] => (
            DecodeLimits {
                max_header_list_size: usize::from(*a) * 64,
                max_header_size: usize::from(*b) * 16,
                max_headers: 64,
            },
            rest,
        ),
        _ => return,
    };
    let mut decoder = Decoder::new(4096);
    let _ = decoder.decode(block, &limits, &mut |_name: &[u8], _value: &[u8], _sensitive: bool| {});
    // A second block against the same state exercises the dynamic table.
    let _ = decoder.decode(block, &DecodeLimits::default(), &mut |_: &[u8], _: &[u8], _: bool| {});
});
