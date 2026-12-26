#![no_main]

//! OCSP DER response parsing and verification: accepted responses must carry an RFC 6960
//! CertStatus in `0..=2` and valid, current update bounds.

use libfuzzer_sys::fuzz_target;
use uniproxy_tls::fuzz;

const NOW: i64 = 1_700_000_000;

fuzz_target!(|data: &[u8]| {
    if let Some((status, _, _, _)) = fuzz::parse_ocsp_response(data) {
        assert!(status <= 2, "OCSP CertStatus outside 0..=2: {status}");
    }

    if data.len() >= 4 {
        let split1 = usize::from(u16::from_be_bytes([data[0], data[1]])) % (data.len() - 3);
        let rest = &data[4..];
        let (resp, certs) = rest.split_at(split1.min(rest.len()));
        let split2 = usize::from(data[2]) % (certs.len().max(1));
        let (leaf, issuer) = certs.split_at(split2.min(certs.len()));
        if let Some((this_update, next_update)) = fuzz::check_ocsp(resp, leaf, issuer, NOW) {
            assert!(next_update >= this_update);
            assert!(next_update - 300 >= NOW);
        }
    }
});
