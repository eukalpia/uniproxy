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
