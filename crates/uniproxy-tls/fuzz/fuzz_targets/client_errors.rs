#![no_main]

//! Client certificates that were refused and may pass with an error (`ignore_errors`). Whatever a client sends: with
//! nothing ignored nobody passes, what passes with some errors passes with all of them, and what was found is
//! among what is ignored.

use libfuzzer_sys::fuzz_target;
use uniproxy_tls::{CertErrors, Ignored, fuzz};

fuzz_target!(|data: &[u8]| {
    // The certificates one after the other, each with its length before it.
    let mut chain = Vec::new();
    let mut rest = data;
    while let Some((len, more)) = rest.split_first_chunk::<2>() {
        let len = usize::from(u16::from_be_bytes(*len)).min(more.len());
        chain.push(&more[..len]);
        rest = &more[len..];
    }
    let Some((leaf, others)) = chain.split_first() else { return };
    let now = 1_800_000_000;
    let pardon = |leaf_errors, ca| fuzz::pardon(leaf, others, now, Ignored { leaf: leaf_errors, ca });
    assert!(pardon(CertErrors::NONE, CertErrors::NONE).is_none());
    let expired = CertErrors::read("CERT_HAS_EXPIRED").expect("a known name");
    if let Some(found) = pardon(expired, CertErrors::NONE) {
        assert_eq!((found.leaf, found.ca, found.last), (10, 0, 10));
        assert!(pardon(CertErrors::ALL, CertErrors::ALL).is_some());
    }
});
