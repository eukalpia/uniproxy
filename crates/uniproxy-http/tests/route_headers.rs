//! A route that is chosen by a header sees every field of that name, as the one the proxy
//! forwards: a client cannot get past a route by sending the field twice.

use crate::support;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

#[test]
fn a_route_by_header_value_is_chosen_whichever_field_carries_it() {
    rt::block_on(async {
        let protected = backend(|_| ok("protected"));
        let open = backend(|_| ok("open"));
        let yaml = format!(
            "sites:\n  a.test:\n    routes:\n      - path: /*\n        header: {{ x-tenant: acme }}\n        to: [\"{}\"]\n      - to: [\"{}\"]\n",
            protected.addr, open.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        let (twice, plain) = client(move || {
            (
                one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Tenant: other\r\nX-Tenant: acme\r\n\r\n").unwrap(),
                one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Tenant: other\r\n\r\n").unwrap(),
            )
        })
        .await;
        assert_eq!(twice.body, b"protected");
        assert_eq!(plain.body, b"open");
    });
}
