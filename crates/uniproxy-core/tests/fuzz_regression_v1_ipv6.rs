//! Regression test from the fuzzer (target `proxy_protocol`).
//!
//! Reproducer: `fuzz/artifacts-kept/proxy_protocol/v1_ipv6_partial_min.bin`.
//!
//! The whole line is a valid PROXY v1 header: the source `::8:8:8:2:2:0:0` is seven groups with
//! one `::`, so it has eight colons. Every prefix of a valid header must be "need more bytes"
//! (`Ok(None)`), but the partial-token check in `check_v1_partial` rejects a compressed IPv6
//! token with more than seven colons. A header that arrives in pieces then fails, while the
//! same bytes in one read are accepted.
//!
//! Fixed: the partial check now allows eight colons when the token contains `::`.

use uniproxy_core::proxy_protocol::{ProxyInfo, parse};

const LINE: &[u8] = b"PROXY TCP6 ::8:8:8:2:2:0:0 :: 1 2\r\n";

#[test]
fn whole_line_is_accepted() {
    assert!(matches!(
        parse(LINE),
        Ok(Some((ProxyInfo::Proxied(_), n))) if n == LINE.len()
    ));
}

#[test]
fn partial_v1_line_with_compressed_ipv6_is_partial_not_an_error() {
    for k in 0..LINE.len() {
        assert_eq!(
            parse(&LINE[..k]),
            Ok(None),
            "prefix of {k} bytes must ask for more input (the 8th colon is at byte index 24)"
        );
    }
}

#[test]
fn nine_colons_or_eight_without_double_colon_still_fail_fast() {
    assert!(parse(b"PROXY TCP6 1:2:3:4:5:6:7:8:9").is_err());
    assert!(parse(b"PROXY TCP6 1:2:3:4:5:6:7:8:").is_err());
    assert_eq!(parse(b"PROXY TCP6 1:2:3:4:5:6:7:"), Ok(None));
    assert_eq!(parse(b"PROXY TCP6 1:2:3:4:5:6:7::"), Ok(None));
}
