//! `balance uri` options, `url_param` and `hdr(...) use_domain_only`, end to end: requests whose
//! keys match go to the same backend.

use crate::support;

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

/// `hash-type map-based none`: the key is a number and names the server's slot itself, which no
/// other method or function would do.
#[test]
fn hash_method_and_function_decide_the_server() {
    rt::block_on(async {
        let (_bs, to) = three();
        let cfg = format!(
            "sites:\n  a.test:\n    to: [{to}]\n    balance: \"url_param:n\"\n    hash: {{method: map-based, function: none}}\n    health: off\n"
        );
        let p = proxy(&cfg, opts());
        let got = client(move || {
            let get = |n: usize| one(p, format!("GET /?n={n} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap().body;
            (0..7).map(get).collect::<Vec<_>>()
        })
        .await;
        let want: Vec<Vec<u8>> = (0..7).map(|n| format!("b{}", n % 3).into_bytes()).collect();
        assert_eq!(got, want);
    });
}

/// `hash-balance-factor`: a key that everybody asks for does not pile up on one server.
#[test]
fn a_popular_key_spills_over_when_its_server_has_more_than_its_share() {
    rt::block_on(async {
        // Every answer waits for its connection to be counted against the server.
        let bs: Vec<Backend> = (0..3)
            .map(|i| {
                backend(move |_| {
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    ok(&format!("b{i}"))
                })
            })
            .collect();
        let to = bs.iter().map(|b| format!("\"{}\"", b.addr)).collect::<Vec<_>>().join(", ");
        let servers = |hash: &str| {
            let cfg = format!("sites:\n  a.test:\n    to: [{to}]\n    balance: uri\n{hash}    health: off\n");
            let p = proxy(&cfg, opts());
            client(move || {
                let all: Vec<_> = (0..6)
                    .map(|_| std::thread::spawn(move || one(p, b"GET /hot HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().body))
                    .collect();
                all.into_iter().map(|t| t.join().unwrap()).collect::<std::collections::BTreeSet<_>>().len()
            })
        };
        assert_eq!(servers("").await, 1);
        assert_eq!(servers("    hash: {balance_factor: 110}\n").await, 3);
        assert_eq!(servers("    hash: {method: consistent, balance_factor: 110}\n").await, 3);
    });
}
