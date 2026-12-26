//! `cache:` on a site: hits skip the backend, the poisoning and privacy rules hold.

use crate::support;

use std::io::Read;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

fn resp(extra: &str, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n{extra}content-length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

fn get(p: std::net::SocketAddr, path: &str, extra: &str) -> Resp {
    one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n{extra}\r\n").as_bytes()).unwrap()
}

fn cached_site(b: std::net::SocketAddr, extra: &str) -> String {
    format!("sites:\n  a.test:\n    to: [\"{b}\"]\n    cache: {{ size: 4m }}\n{extra}")
}

#[test]
fn fresh_responses_are_served_from_the_cache() {
    rt::block_on(async {
        let b = backend(|s| {
            let path = s.head.split(' ').nth(1).unwrap().to_string();
            match path.as_str() {
                "/nostore" => resp("cache-control: no-store\r\n", "secret"),
                "/cookie" => resp("cache-control: max-age=60\r\nset-cookie: sid=1\r\n", "mine"),
                "/etag" => resp("cache-control: max-age=60\r\netag: \"e1\"\r\n", "tagged"),
                _ => resp("cache-control: max-age=60\r\n", &format!("body {path}")),
            }
        });
        let p = proxy(&cached_site(b.addr, ""), HttpOptions::default());
        let r = client(move || {
            let first = get(p, "/a", "");
            let second = get(p, "/a", "");
            let other = get(p, "/a?x=1", "");
            let ns1 = get(p, "/nostore", "");
            let ns2 = get(p, "/nostore", "");
            let c1 = get(p, "/cookie", "");
            let c2 = get(p, "/cookie", "");
            let e1 = get(p, "/etag", "");
            let e2 = get(p, "/etag", "If-None-Match: \"e1\"\r\n");
            let auth = get(p, "/a", "Authorization: Basic eDp5\r\n");
            (first, second, other, ns1, ns2, c1, c2, e1, e2, auth)
        })
        .await;
        let (first, second, other, ns1, ns2, c1, c2, e1, e2, auth) = r;
        assert_eq!(first.body, b"body /a");
        assert_eq!(second.body, b"body /a");
        assert!(second.header("age").is_some(), "a hit carries Age");
        assert_eq!(other.body, b"body /a?x=1", "the query is part of the key");
        assert_eq!((ns1.body.as_slice(), ns2.body.as_slice()), (&b"secret"[..], &b"secret"[..]));
        assert_eq!(c2.header("set-cookie").as_deref(), Some("sid=1"));
        assert_eq!(e1.body, b"tagged");
        assert_eq!(e2.status, 304);
        assert!(e2.body.is_empty());
        assert_eq!(auth.status, 200);
        let seen: Vec<String> = b.seen.borrow().iter().map(|s| s.head.lines().next().unwrap().to_string()).collect();
        let count = |p: &str| seen.iter().filter(|l| l.starts_with(&format!("GET {p} "))).count();
        assert_eq!(count("/a"), 2, "one miss plus the Authorization request: {seen:?}");
        assert_eq!(count("/nostore"), 2, "no-store is never cached");
        assert_eq!(count("/cookie"), 2, "Set-Cookie responses are never cached (privacy)");
        assert_eq!(count("/etag"), 1);
        drop((c1, first));
    });
}

#[test]
fn unsafe_requests_invalidate_and_vary_keeps_codings_apart() {
    rt::block_on(async {
        let b = backend(|s| {
            if s.head.starts_with("POST") {
                resp("", "posted")
            } else {
                let body: String = (0..200).map(|i| format!("line {i} {}\n", s.head.len())).collect();
                resp("cache-control: max-age=60\r\n", &body)
            }
        });
        let p = proxy(&cached_site(b.addr, "    compress: on\n"), HttpOptions::default());
        let r = client(move || {
            let gz = get(p, "/doc", "Accept-Encoding: gzip\r\n");
            let plain = get(p, "/doc", "");
            let gz2 = get(p, "/doc", "Accept-Encoding: gzip\r\n");
            let post = one(p, b"POST /doc HTTP/1.1\r\nHost: a.test\r\nContent-Length: 1\r\n\r\nx").unwrap();
            let after = get(p, "/doc", "");
            (gz, plain, gz2, post, after)
        })
        .await;
        let (gz, plain, gz2, post, after) = r;
        assert_eq!(gz.header("content-encoding").as_deref(), Some("gzip"));
        assert_eq!(plain.header("content-encoding"), None, "an identity client never gets the gzip entry");
        assert_eq!(gz2.header("content-encoding").as_deref(), Some("gzip"));
        assert!(gz2.header("age").is_some(), "the gzip variant was cached");
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(&gz2.body[..]).read_to_end(&mut out).unwrap();
        assert!(out.starts_with(b"line 0 "));
        assert_eq!(post.body, b"posted");
        assert!(after.header("age").is_none(), "POST invalidated the cached URL");
        let gets = b.seen.borrow().iter().filter(|s| s.head.starts_with("GET")).count();
        assert_eq!(gets, 3, "gzip miss, identity miss, then a miss after the POST");
    });
}

#[test]
fn cache_config_errors_are_reported() {
    let c = uniproxy_config::from_yaml(
        "sites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n    cache: { size: 1m, max_object: 900k }\n",
        "t.yaml",
    );
    assert!(c.is_err(), "max_object above half of size");
}

fn on(p: std::net::SocketAddr, head: &str) -> Resp {
    one(p, format!("{head}\r\n\r\n").as_bytes()).unwrap()
}

/// Whether the second of two requests gets what was stored for the first.
async fn is_shared(yaml_of: impl Fn(std::net::SocketAddr) -> String, answer: &'static str, opts: HttpOptions, first: &'static str, second: &'static str) -> (Resp, Resp, bool) {
    let b = backend(move |_| answer.as_bytes().to_vec());
    let p = proxy(&yaml_of(b.addr), opts);
    let (a, b) = client(move || (on(p, first), on(p, second))).await;
    let shared = b.header("age").is_some();
    (a, b, shared)
}

const FRESH: &str = "HTTP/1.1 200 OK\r\ncache-control: max-age=60\r\ncontent-length: 2\r\n\r\nok";

/// What the server is told of the address may stand in its answer: nobody else gets that.
#[test]
fn an_answer_is_for_the_address_that_the_server_was_told() {
    rt::block_on(async {
        let trusted = |b| cached_site(b, "") + "trusted_proxies: [127.0.0.1]\n";
        for (first, second, shared) in [
            ("GET /x HTTP/1.1\r\nHost: a.test", "GET /x HTTP/1.1\r\nHost: A.test", true),
            ("GET /x HTTP/1.1\r\nHost: a.test", "GET http://a.test/x HTTP/1.1\r\nHost: a.test", true),
            ("GET /x HTTP/1.1\r\nHost: a.test:1337", "GET /x HTTP/1.1\r\nHost: a.test", false),
            ("GET /x HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-Host: evil.test", "GET /x HTTP/1.1\r\nHost: a.test", false),
            ("GET /x HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-Proto: https", "GET /x HTTP/1.1\r\nHost: a.test", false),
            ("GET /x HTTP/1.1\r\nHost: a.test\r\nX-Original-URL: /admin", "GET /x HTTP/1.1\r\nHost: a.test", false),
            ("GET /x HTTP/1.1\r\nHost: a.test\r\nX-Any: 1", "GET /x HTTP/1.1\r\nHost: a.test", true),
        ] {
            assert_eq!(is_shared(trusted, FRESH, HttpOptions::default(), first, second).await.2, shared, "{first} / {second}");
        }
    });
}

/// Two routes of a site have servers of their own: a path does not say which of them has answered.
#[test]
fn an_answer_is_for_its_route_and_a_change_is_for_all_of_them() {
    rt::block_on(async {
        let (old, new) = (backend(|_| resp("cache-control: max-age=60\r\n", "old")), backend(|_| resp("cache-control: max-age=60\r\n", "new")));
        let yaml = format!(
            "sites:\n  a.test:\n    cache: {{ size: 4m }}\n    routes:\n      - header: {{ x-beta: \"1\" }}\n        to: [\"{}\"]\n      - path: /*\n        to: [\"{}\"]\n",
            new.addr, old.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            let beta = "x-beta: 1\r\n";
            for (extra, body, hit) in [(beta, "new", false), ("", "old", false), (beta, "new", true), ("", "old", true)] {
                let r = get(p, "/x", extra);
                assert_eq!((r.body.as_slice(), r.header("age").is_some()), (body.as_bytes(), hit), "{extra}");
            }
            assert_eq!(on(p, "DELETE /x HTTP/1.1\r\nHost: a.test").status, 200);
            for extra in [beta, ""] {
                assert!(get(p, "/x", extra).header("age").is_none(), "{extra}");
            }
        })
        .await;
    });
}

/// However many routes there are: the number of one does not look like that of another.
#[test]
fn every_one_of_many_routes_has_answers_of_its_own() {
    rt::block_on(async {
        let b = backend(|s| resp("cache-control: max-age=60\r\n", &s.header("x-r").unwrap()));
        let routes: String = (0..130).map(|n| format!("      - header: {{ x-r: \"{n}\" }}\n        to: [\"{}\"]\n", b.addr)).collect();
        let p = proxy(&format!("sites:\n  a.test:\n    cache: {{ size: 4m }}\n    routes:\n{routes}"), HttpOptions::default());
        client(move || {
            for hit in [false, true] {
                for n in 0..130 {
                    let r = get(p, "/x", &format!("x-r: {n}\r\n"));
                    assert_eq!((String::from_utf8(r.body.clone()).unwrap(), r.header("age").is_some()), (n.to_string(), hit));
                }
            }
        })
        .await;
    });
}

/// A server that dies looks like one that is done, when only the end of the connection ends its answer.
/// And what `Connection` names is gone behind this proxy: a `private` there is not to be overlooked.
#[test]
fn what_may_be_cut_or_hides_its_rules_is_not_stored() {
    const GET: &str = "GET /x HTTP/1.1\r\nHost: a.test";
    rt::block_on(async {
        for (answer, shared) in [
            (FRESH, true),
            ("HTTP/1.1 200 OK\r\ncache-control: max-age=60\r\nconnection: close\r\n\r\nhalf of", false),
            ("HTTP/1.1 200 OK\r\ncache-control: private\r\netag: \"e\"\r\nconnection: cache-control\r\ncontent-length: 2\r\n\r\nmy", false),
            ("HTTP/1.1 200 OK\r\ncache-control: max-age=60\r\nset-cookie: a=b\r\nconnection: set-cookie\r\ncontent-length: 2\r\n\r\nmy", false),
        ] {
            assert_eq!(is_shared(|b| cached_site(b, ""), answer, HttpOptions::default(), GET, GET).await.2, shared, "{answer}");
        }
    });
}

/// Whatever is said of `Vary`, nobody gets a coding that he does not take: not from this cache, nor
/// from one behind it.
#[test]
fn a_compressed_answer_varies_whatever_the_rules_say() {
    rt::block_on(async {
        for rules in ["", "    response_headers: { set: { Vary: Origin } }\n", "    response_headers: { remove: [Vary] }\n"] {
            let text = "a line of text\n".repeat(200);
            let b = backend(move |_| resp("cache-control: max-age=60\r\n", &text));
            let p = proxy(&cached_site(b.addr, &format!("    compress: on\n{rules}")), HttpOptions::default());
            client(move || {
                let zipped = get(p, "/x", "Accept-Encoding: gzip\r\n");
                assert_eq!(zipped.header("content-encoding").as_deref(), Some("gzip"));
                let plain = get(p, "/x", "");
                assert_eq!(plain.header("content-encoding"), None, "{rules}");
                for r in [zipped, plain] {
                    let head = r.head.to_ascii_lowercase();
                    assert!(head.contains("vary: accept-encoding"), "{rules}: {head}");
                }
            })
            .await;
        }
    });
}

/// Whether an answer is compressed hangs on all that the client says of codings: nobody gets the one of somebody else for
/// whom it was decided in another way.
#[test]
fn an_answer_is_for_those_who_say_the_same_of_codings() {
    rt::block_on(async {
        let text = "a line of text\n".repeat(200);
        let b = backend(move |_| resp("cache-control: max-age=60\r\nvary: accept-encoding\r\n", &text));
        let p = proxy(&cached_site(b.addr, "    compress: on\n"), HttpOptions::default());
        client(move || {
            let coding = |list: &str| get(p, "/x", &format!("Accept-Encoding: {list}\r\n")).header("content-encoding");
            // The odd ones come first, and get it as it is.
            for list in ["gzip;level=1", "gzip;q=1;x", "gzip; q = 1", "gzip;q=1;q=1", "br;x, gzip", ""] {
                assert_eq!(coding(list), None, "{list}");
            }
            for list in ["gzip", "gzip;q=1.0", "GZIP", "br;q=0, gzip;q=0.5"] {
                assert_eq!(coding(list).as_deref(), Some("gzip"), "{list}");
            }
            for list in ["gzip;q=0", "gzip; q = 0", "gzip;level=1"] {
                assert_eq!(coding(list), None, "{list}");
            }
        })
        .await;
    });
}

/// A rule makes a HEAD of a GET: the client still waits for what `Content-Length` says.
#[test]
fn a_method_that_a_rule_has_changed_does_not_mix_up_the_answers() {
    rt::block_on(async {
        let b = backend(|s| if s.head.starts_with("HEAD") { b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n".to_vec() } else { FRESH.as_bytes().to_vec() });
        let rules = "    http_request:\n      - set-method HEAD if { req.hdr(x-m) h }\n      - set-method GET if { req.hdr(x-m) g }\n";
        let p = proxy(&cached_site(b.addr, rules), HttpOptions::default());
        client(move || {
            assert_eq!(get(p, "/x", "").body, b"ok");
            let as_head = get(p, "/x", "x-m: h\r\n");
            assert!(as_head.header("age").is_none() && as_head.body.is_empty());
            let as_get = on(p, "HEAD /x HTTP/1.1\r\nHost: a.test\r\nx-m: g\r\nconnection: close");
            assert!(as_get.header("age").is_none() && as_get.body.is_empty());
        })
        .await;
    });
}

#[test]
fn unsafe_method_invalidates_same_origin_location_and_content_location() {
    rt::block_on(async {
        let b = backend(|s| {
            if s.head.starts_with("POST /items ") {
                resp(
                    "location: /items/1#frag\r\ncontent-location: http://a.test/summary\r\n",
                    "created",
                )
            } else if s.head.starts_with("POST /cross ") {
                resp(
                    "location: https://a.test/items/2\r\ncontent-location: http://other.test/items/3\r\n",
                    "cross",
                )
            } else {
                resp("cache-control: max-age=60\r\n", "v")
            }
        });
        // (Two addresses may share a mark by chance, once in a thousand times, and that costs a miss: another proxy has other chances.)
        let proxies = [(); 3].map(|()| proxy(&cached_site(b.addr, ""), HttpOptions::default()));
        let spares_others = move |p| {
            // Prime all target entries.
            for path in ["/items", "/items/1", "/summary", "/items/2", "/items/3"] {
                assert!(get(p, path, "").header("age").is_none(), "prime {path}");
                assert!(get(p, path, "").header("age").is_some(), "hit {path}");
            }
            // Same-origin Location and Content-Location must be invalidated alongside /items.
            let r = one(p, b"POST /items HTTP/1.1\r\nHost: a.test\r\nContent-Length: 0\r\n\r\n").unwrap();
            assert_eq!(r.status, 200);
            for path in ["/items", "/items/1", "/summary"] {
                assert!(get(p, path, "").header("age").is_none(), "{path} must be invalidated");
            }
            // Cross-scheme and cross-host URIs must NOT invalidate entries of this origin.
            let r = one(p, b"POST /cross HTTP/1.1\r\nHost: a.test\r\nContent-Length: 0\r\n\r\n").unwrap();
            assert_eq!(r.status, 200);
            let [scheme, host] = ["/items/2", "/items/3"].map(|path| get(p, path, "").header("age").is_some());
            scheme && host
        };
        client(move || assert!(proxies.into_iter().any(spares_others), "another scheme or host must not invalidate")).await;
    });
}
