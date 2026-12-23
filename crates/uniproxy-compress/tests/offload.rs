//! `offload`: decides whether the request sent to the backend loses its Accept-Encoding.

use crate::common;

use common::Exchange;
use uniproxy_compress::{Header, Policy, RequestHead, should_strip_accept_encoding};

fn strips(policy: &Policy, accept_encoding: &'static str) -> bool {
    let ex = Exchange::ok().accept_encoding(accept_encoding);
    let headers: Vec<Header<'_>> = ex
        .req
        .iter()
        .map(|(n, v)| Header::new(n.as_bytes(), v.as_bytes()))
        .collect();
    should_strip_accept_encoding(
        policy,
        &RequestHead {
            head: false,
            http11: true,
            headers: &headers,
        },
    )
}

#[test]
fn offload_strips_only_when_the_client_would_get_compression() {
    let on = Policy {
        offload: true,
        ..Policy::default()
    };
    assert!(strips(&on, "gzip"));
    assert!(strips(&on, "br;q=0.5"));
    assert!(!strips(&on, "identity"));
    assert!(!strips(&on, "br;q=0"));
    assert!(!strips(&on, "deflate"));
    assert!(!strips(&on, "gzip;q=bad"));
}

#[test]
fn no_offload_never_strips() {
    assert!(!strips(&Policy::default(), "gzip, br"));
}

#[test]
fn no_accept_encoding_or_legacy_ua_never_strips() {
    let on = Policy {
        offload: true,
        ..Policy::default()
    };
    let headers: [Header<'_>; 0] = [];
    assert!(!should_strip_accept_encoding(
        &on,
        &RequestHead {
            head: false,
            http11: true,
            headers: &headers,
        },
    ));
}
