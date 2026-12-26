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

/// What the configuration says of the fields that the proxy writes itself counts, and there is one of each.
#[test]
fn a_route_may_set_or_remove_the_fields_about_the_client() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let of = |s: &Seen, name: &str| s.head.lines().filter_map(|l| l.split_once(": ")).filter(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.to_owned()).collect::<Vec<_>>();
        let names = ["x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"];
        for (headers, want) in [
            ("", [vec!["127.0.0.1"], vec!["http"], vec!["a.test"]]),
            ("{ set: { X-Forwarded-Proto: https, x-forwarded-host: www.test } }", [vec!["127.0.0.1"], vec!["https"], vec!["www.test"]]),
            ("{ remove: [X-Forwarded-For, X-Forwarded-Host] }", [vec![], vec!["http"], vec![]]),
            ("{ set: { X-Forwarded-For: 192.0.2.1 }, remove: [x-forwarded-for] }", [vec!["192.0.2.1"], vec!["http"], vec!["a.test"]]),
        ] {
            let headers = if headers.is_empty() { String::new() } else { format!("        headers: {headers}\n") };
            let p = proxy(&format!("sites:\n  a.test:\n    routes:\n      - to: [\"{}\"]\n{headers}", b.addr), HttpOptions::default());
            client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-For: 6.6.6.6\r\nX-Forwarded-Proto: gopher\r\n\r\n").unwrap()).await;
            let seen = b.seen.borrow().last().unwrap().clone();
            assert_eq!(names.map(|n| of(&seen, n)), want.map(|w| w.into_iter().map(str::to_owned).collect::<Vec<_>>()), "{headers}{}", seen.head);
        }
    });
}
