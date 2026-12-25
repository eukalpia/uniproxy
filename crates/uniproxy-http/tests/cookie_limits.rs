//! A long `Cookie` field over HTTP/1.1 meets `limits.max_header`, and a request over it is answered
//! (431), not cut. The request is answered by a redirect, so that no server is asked.

use crate::support;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

fn redirecting(max_header: &str) -> String {
    format!("limits:\n  max_header: {max_header}\nsites:\n  a.test:\n    routes:\n      - redirect: {{ to: \"https://c.test\" }}\n")
}

fn with_cookie(len: usize) -> Vec<u8> {
    format!("GET / HTTP/1.1\r\nHost: a.test\r\nCookie: s={}\r\nConnection: close\r\n\r\n", "c".repeat(len)).into_bytes()
}

#[test]
fn a_cookie_over_max_header_is_answered_431_not_cut() {
    rt::block_on(async {
        let p = proxy(&redirecting("16k"), HttpOptions::default());
        let r = client(move || one(p, &with_cookie(20_000)).unwrap()).await;
        assert_eq!(r.status, 431);
    });
}

/// Today the value limit of HTTP/1.1 is 8 KiB whatever `max_header` says (`service/build.rs` builds
/// the limits and leaves `max_header_value_len` at its default), so this request is refused. It
/// should pass once the limits of the head follow `max_header`.
#[test]
fn a_cookie_of_9_kib_is_within_the_default_max_header() {
    rt::block_on(async {
        let p = proxy(&redirecting("16k"), HttpOptions::default());
        let r = client(move || one(p, &with_cookie(9_000)).unwrap()).await;
        assert_eq!(r.status, 302);
    });
}
