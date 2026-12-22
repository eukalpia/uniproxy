//! `balance uri` options, `url_param` and `hdr(...) use_domain_only`, end to end: requests whose
//! keys match go to the same backend.

mod support;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

fn opts() -> HttpOptions {
    HttpOptions::default()
}

fn three() -> (Vec<Backend>, String) {
    let bs: Vec<Backend> = (0..3).map(|i| backend(move |_| ok(&format!("b{i}")))).collect();
    let to: Vec<String> = bs.iter().map(|b| format!("\"{}\"", b.addr)).collect();
    (bs, to.join(", "))
}

#[test]
fn uri_len_ignores_the_part_after_the_length() {
    rt::block_on(async {
        let (_bs, to) = three();
        let cfg = format!("sites:\n  a.test:\n    to: [{to}]\n    balance: \"uri len 6\"\n    health: off\n");
        let p = proxy(&cfg, opts());
        let (a, b) = client(move || {
            let get = |path: &str| one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap().body;
            (get("/abcdef/1"), get("/abcdef/2"))
        })
        .await;
        assert_eq!(a, b, "the first 6 bytes of the path are the key");
    });
}

#[test]
fn url_param_hashes_the_named_parameter_only() {
    rt::block_on(async {
        let (_bs, to) = three();
        let cfg = format!("sites:\n  a.test:\n    to: [{to}]\n    balance: \"url_param:user\"\n    health: off\n");
        let p = proxy(&cfg, opts());
        let (a, b, c) = client(move || {
            let get = |q: &str| one(p, format!("GET /x?{q} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap().body;
            (get("user=alice&t=1"), get("t=2&user=alice"), get("user=alice&t=9"))
        })
        .await;
        assert_eq!(a, b, "the other parameters do not matter");
        assert_eq!(a, c);
    });
}

#[test]
fn hdr_use_domain_only_sends_one_domain_to_one_backend() {
    rt::block_on(async {
        let (_bs, to) = three();
        let cfg = format!("sites:\n  a.test:\n    to: [{to}]\n    balance: \"hdr(X-Tenant) use_domain_only\"\n    health: off\n");
        let p = proxy(&cfg, opts());
        let (a, b) = client(move || {
            let get = |t: &str| one(p, format!("GET / HTTP/1.1\r\nHost: a.test\r\nX-Tenant: {t}\r\n\r\n").as_bytes()).unwrap().body;
            (get("shop.acme.test"), get("api.acme.test"))
        })
        .await;
        assert_eq!(a, b, "the domain acme.test is the key");
    });
}
