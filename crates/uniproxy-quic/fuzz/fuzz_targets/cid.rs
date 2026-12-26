#![no_main]

//! QUIC connection identifier extraction and masked generation/thread routing.

use libfuzzer_sys::fuzz_target;
use uniproxy_quic::fuzz;

const KEY: [u8; 16] = [0x42; 16];

fuzz_target!(|data: &[u8]| {
    if let Some(id) = fuzz::cid_of(data) {
        assert!(id.len() <= data.len());
        if data[0] & 0x80 == 0 {
            assert_eq!(id.len(), fuzz::CID_LEN);
        } else {
            assert_eq!(id.len(), usize::from(data[5]));
        }
        if let Some((generation, thread)) = fuzz::cid_read(&KEY, id) {
            assert!(generation < fuzz::GENERATION_COUNT);
            assert!(thread < fuzz::THREADS);
        }
    }

    if data.len() >= 3 {
        let generation = data[0] % fuzz::GENERATION_COUNT;
        let thread = usize::from(u16::from_be_bytes([data[1], data[2]])) % fuzz::THREADS;
        assert_eq!(fuzz::cid_roundtrip(&KEY, generation, thread), Some((generation, thread)));
    }
});
