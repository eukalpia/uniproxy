//! The decoder of bodies: it never panics, no step gives more than its measure, it does not matter how the
//! input is cut, and what it takes for whole is what flate2 reads as well.
#![no_main]

use std::io::Read;

use libfuzzer_sys::fuzz_target;
use uniproxy_compress::{Algo, DecodeError, Decoder, STEP};

/// Enough for any input of the fuzzer to say what it has to say.
const MOST: usize = 4 << 20;

fn decoded(algo: Algo, body: &[u8], size: usize) -> Option<Result<Vec<u8>, DecodeError>> {
    let (mut decoder, mut all) = (Decoder::new(algo).unwrap(), Vec::new());
    for piece in body.chunks(size) {
        let mut at = 0;
        loop {
            let mut out = Vec::new();
            let step = match decoder.decode(&piece[at..], &mut out) {
                Ok(step) => step,
                Err(e) => return Some(Err(e)),
            };
            assert!(out.len() <= STEP && (step.used > 0 || !out.is_empty() || !step.more));
            all.extend_from_slice(&out);
            if all.len() > MOST {
                return None;
            }
            at += step.used;
            if !step.more && at == piece.len() {
                break;
            }
        }
    }
    Some(decoder.finish().map(|()| all))
}

fuzz_target!(|input: &[u8]| {
    let [how, size, body @ ..] = input else { return };
    let algo = if how & 1 == 0 { Algo::Gzip } else { Algo::Deflate };
    let whole = decoded(algo, body, body.len().max(1));
    let cut = decoded(algo, body, usize::from(*size) + 1);
    let (Some(whole), Some(cut)) = (whole, cut) else { return };
    assert_eq!(whole, cut);
    if let (Algo::Gzip, Ok(ours), false) = (algo, whole, body.is_empty()) {
        let mut theirs = Vec::new();
        flate2::read::MultiGzDecoder::new(body).read_to_end(&mut theirs).expect("we took it");
        assert!(ours == theirs);
    }
});
