//! `stick:` rules of an HTTP route (`stick match`, `on`, `store-request`, `store-response`), over
//! real sockets, and their load-time errors.

use crate::support;

use support::*;
use uniproxy_config::from_yaml;
use uniproxy_http::{HttpOptions, HttpService};
use uniproxy_config::model::Address;
use uniproxy_rt as rt;

/// Two live backends answering `A` and `B`, with `balance: round-robin`, which alone would
/// alternate between them.
fn two_backends_yaml(extra: &str, a: &str, b: &str) -> String {
    format!(
        "stick_tables:\n  clients: {{ type: ip, size: 1k, expire: 1m, store: [server_id] }}\n  sessions: {{ type: string, len: 32, size: 1k, expire: 1m, store: [server_id] }}\nsites:\n  a.test:\n    to:\n      - addr: \"{a}\"\n        name: s0\n        cookie: a\n      - addr: \"{b}\"\n        name: s1\n        cookie: b\n    balance: round-robin\n    health: off\n    cookie: {{ name: SRV }}\n{extra}"
    )
}

fn get(extra: &str) -> Vec<u8> {
    format!("GET / HTTP/1.1\r\nHost: a.test\r\n{extra}\r\n").into_bytes()
}

#[test]
fn stick_on_src_keeps_a_client_on_the_server_that_first_answered() {
    rt::block_on(async {
        let a = backend(|_| ok("A"));
        let b = backend(|_| ok("B"));
        let yaml = two_backends_yaml("    stick:\n      - \"on src table clients\"\n", &a.addr.to_string(), &b.addr.to_string());
        let p = proxy(&yaml, HttpOptions::default());
        let bodies = client(move || (0..4).map(|_| one(p, &get("")).unwrap().body).collect::<Vec<_>>()).await;
        // Without the rule, round robin alternates: A, B, A, B.
        let first = bodies[0].clone();
        assert!(bodies.iter().all(|b| *b == first), "every request goes to the server that answered first: {bodies:?}");
        let (seen_a, seen_b) = (a.seen.borrow().len(), b.seen.borrow().len());
        assert_eq!(seen_a + seen_b, 4);
        assert!(seen_a == 0 || seen_b == 0, "one server gets all four requests");
    });
}

#[test]
fn a_cookie_has_precedence_over_a_stick_match() {
    rt::block_on(async {
        let a = backend(|_| ok("A"));
        let b = backend(|_| ok("B"));
        let yaml = two_backends_yaml("    stick:\n      - \"on src table clients\"\n", &a.addr.to_string(), &b.addr.to_string());
        let p = proxy(&yaml, HttpOptions::default());
        let (first, with_cookie) = client(move || {
            let first = one(p, &get("")).unwrap().body; // stores the server that answered
            let with_cookie = one(p, &get("Cookie: SRV=b\r\n")).unwrap().body;
            (first, with_cookie)
        })
        .await;
        assert_eq!(first, b"A");
        assert_eq!(with_cookie, b"B", "the cookie names s1, and the stick entry is not used");
    });
}

#[test]
fn store_response_keeps_the_server_that_sent_the_cookie() {
    rt::block_on(async {
        // The first server sets SID on its answer. Round robin would send the second request to B.
        let a = backend(|seen| {
            if seen.header("cookie").is_some_and(|c| c.contains("SID=xyz")) {
                ok("A")
            } else {
                b"HTTP/1.1 200 OK\r\nSet-Cookie: SID=xyz\r\ncontent-length: 1\r\n\r\nA".to_vec()
            }
        });
        let b = backend(|_| ok("B"));
        let mut yaml = two_backends_yaml("    stick:\n      - \"match req.cook(SID) table sessions\"\n      - \"store-response res.cook(SID) table sessions\"\n", &a.addr.to_string(), &b.addr.to_string());
        yaml = yaml.replace("    cookie: { name: SRV }\n", "");
        let p = proxy(&yaml, HttpOptions::default());
        let (first, second, third) = client(move || {
            let first = one(p, &get("")).unwrap();
            let second = one(p, &get("Cookie: SID=xyz\r\n")).unwrap().body;
            let third = one(p, &get("Cookie: SID=xyz\r\n")).unwrap().body;
            (first, second, third)
        })
        .await;
        assert_eq!(first.body, b"A", "the balancer picks s0 first");
        assert_eq!(second, b"A", "SID names s0 by its response");
        assert_eq!(third, b"A");
    });
}

#[test]
fn the_entry_holds_the_server_that_answered_after_a_retry() {
    rt::block_on(async {
        // s0 refuses connections, so the first request is answered by s1 after a retry. Round robin
        // alone would send the second request to s2.
        let b = backend(|_| ok("B"));
        let c = backend(|_| ok("C"));
        let yaml = format!(
            "stick_tables:\n  clients: {{ type: ip, size: 1k, expire: 1m, store: [server_id] }}\nsites:\n  a.test:\n    to:\n      - addr: \"127.0.0.1:9\"\n        name: s0\n      - addr: \"{}\"\n        name: s1\n      - addr: \"{}\"\n        name: s2\n    balance: round-robin\n    health: off\n    stick:\n      - \"on src table clients\"\n",
            b.addr, c.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        let bodies = client(move || (0..3).map(|_| one(p, &get("")).unwrap().body).collect::<Vec<_>>()).await;
        assert_eq!(bodies, vec![b"B".to_vec(), b"B".to_vec(), b"B".to_vec()]);
    });
}

#[test]
fn a_stick_rule_with_a_condition_only_applies_when_it_holds() {
    rt::block_on(async {
        let a = backend(|_| ok("A"));
        let b = backend(|_| ok("B"));
        let yaml = two_backends_yaml(
            "    stick:\n      - \"on src table clients if { path_beg /app }\"\n",
            &a.addr.to_string(),
            &b.addr.to_string(),
        );
        let p = proxy(&yaml, HttpOptions::default());
        let bodies = client(move || (0..2).map(|_| one(p, b"GET /x HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().body).collect::<Vec<_>>()).await;
        assert_eq!(bodies, vec![b"A".to_vec(), b"B".to_vec()], "outside /app nothing is stored: round robin");
        let bodies = client(move || (0..3).map(|_| one(p, b"GET /app HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().body).collect::<Vec<_>>()).await;
        assert_eq!(bodies, vec![b"A".to_vec(); 3], "inside it the first answer decides");
    });
}

#[test]
fn at_most_eight_entries_are_stored_per_request() {
    rt::block_on(async {
        let a = backend(|_| ok("A"));
        let b = backend(|_| ok("B"));
        // Nine tables, each stored from the request. The ninth is past HAProxy's limit of eight, so
        // the match on it finds nothing, and round robin sends the second request to B.
        let tables: String = (0..9).map(|i| format!("  t{i}: {{ type: ip, size: 1k, expire: 1m, store: [server_id] }}\n")).collect();
        let stores: String = (0..9).map(|i| format!("      - \"store-request src table t{i}\"\n")).collect();
        let yaml = format!(
            "stick_tables:\n{tables}sites:\n  a.test:\n    to:\n      - addr: \"{}\"\n        name: s0\n        cookie: a\n      - addr: \"{}\"\n        name: s1\n        cookie: b\n    balance: round-robin\n    health: off\n    stick:\n{stores}      - \"match src table t8\"\n",
            a.addr, b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        let bodies = client(move || (0..2).map(|_| one(p, &get("")).unwrap().body).collect::<Vec<_>>()).await;
        assert_eq!(bodies, vec![b"A".to_vec(), b"B".to_vec()], "t8 was not stored");
    });
}

/// A rule for a table that already has a key from this request does nothing: the first that has
/// a key wins, and the later ones are what is left when it has none.
#[test]
fn the_first_key_for_a_table_is_the_one_kept() {
    rt::block_on(async {
        let (a, b) = (backend(|_| ok("A")), backend(|_| ok("B")));
        let rules = "    stick:\n      - \"store-request req.hdr(x-user) table sessions\"\n      - \"store-request req.hdr(x-device) table sessions\"\n      - \"match req.hdr(x-look) table sessions\"\n";
        let p = proxy(&two_backends_yaml(rules, &a.addr.to_string(), &b.addr.to_string()), HttpOptions::default());
        let bodies = client(move || {
            let ask = |headers: &str| one(p, &get(headers)).unwrap().body;
            // To A with two keys, of which `u` is kept; to B with one.
            [ask("X-User: u\r\nX-Device: d\r\n"), ask("X-Device: e\r\n"), ask("X-Look: e\r\n"), ask("X-Look: e\r\n"), ask("X-Look: u\r\n"), ask("X-Look: u\r\n")]
        })
        .await;
        assert_eq!(bodies.concat(), b"ABBBAA");
    });
}

// Load-time errors: each names the line.

fn build_err(yaml: &str) -> String {
    let cfg = from_yaml(yaml, "t.yaml").unwrap();
    match HttpService::build(&cfg, HttpOptions::default(), |a| match a {
        Address::Ip(sa) => Ok(*sa),
        other => Err(format!("{other:?}")),
    }) {
        Ok(_) => panic!("the configuration should not load"),
        Err(e) => e,
    }
}

fn site_with(stick: &str, tables: &str) -> String {
    format!(
        "stick_tables:\n{tables}sites:\n  a.test:\n    to:\n      - addr: \"127.0.0.1:9\"\n        name: s0\n    health: off\n    stick:\n      - \"{stick}\"\n"
    )
}

const SESSIONS: &str = "  sessions: { type: string, len: 32, size: 1k, expire: 1m, store: [server_id] }\n";
const NO_ID: &str = "  plain: { type: ip, size: 1k, expire: 1m, store: [conn_cnt] }\n";
const IPS: &str = "  ips: { type: ip, size: 1k, expire: 1m, store: [server_id] }\n";

#[test]
fn an_unknown_table_is_an_error() {
    let e = build_err(&site_with("on src table nope", SESSIONS));
    assert!(e.contains("nope"), "{e}");
}

#[test]
fn a_table_without_server_id_is_an_error() {
    let e = build_err(&site_with("on src table plain", NO_ID));
    assert!(e.contains("server_id"), "{e}");
}

#[test]
fn a_key_that_the_table_type_cannot_take_is_an_error() {
    let e = build_err(&site_with("on ssl_c_sha1 table ips", IPS));
    assert!(e.contains("ips") || e.contains("ключ"), "{e}");
}

#[test]
fn a_response_fetch_in_a_request_rule_is_an_error() {
    let e = build_err(&site_with("on res.cook(SID) table sessions", SESSIONS));
    assert!(e.contains("res.cook"), "{e}");
}

#[test]
fn a_bad_stick_action_is_an_error() {
    let e = build_err(&site_with("keep src table sessions", SESSIONS));
    assert!(e.contains("keep"), "{e}");
}

#[test]
fn a_non_stick_server_leaves_no_entry_behind() {
    rt::block_on(async {
        let a = backend(|_| ok("A"));
        let b = backend(|_| ok("B"));
        let yaml = two_backends_yaml("    stick:\n      - \"on src table clients\"\n", &a.addr.to_string(), &b.addr.to_string())
            .replace("cookie: a\n", "cookie: a\n        non_stick: true\n");
        let p = proxy(&yaml, HttpOptions::default());
        let bodies = client(move || (0..4).map(|_| one(p, &get("")).unwrap().body).collect::<Vec<_>>()).await;
        // A leaves no entry, so round robin goes on to B, whose answer is the one that is kept.
        assert_eq!(bodies, [b"A", b"B", b"B", b"B"]);
    });
}
