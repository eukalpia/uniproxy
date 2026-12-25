//! `publish backend` and `unpublish backend`, `be-unpublished` and `force-be-switch`: a route that
//! is not published is passed over when a request is routed, and a `force_be_switch` condition
//! lets it take the requests that match it.

use crate::support;

use std::net::SocketAddr;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// Route `ra` (`/a/*`) starts unpublished; route `rb` takes every other request. `extra` adds keys
/// to `ra`.
fn yaml(extra: &str, a: SocketAddr, b: SocketAddr) -> String {
    format!(
        "api: {{ token: \"{TOKEN}\" }}\n\
         sites:\n\
         \x20 a.test:\n\
         \x20   acls:\n\
         \x20     admin: \"hdr(x-admin) -m found\"\n\
         \x20   routes:\n\
         \x20     - name: ra\n\
         \x20       path: /a/*\n\
         \x20       be_unpublished: true\n\
         {extra}\
         \x20       to:\n\
         \x20         - addr: {a}\n\
         \x20           name: s1\n\
         \x20     - name: rb\n\
         \x20       to:\n\
         \x20         - addr: {b}\n\
         \x20           name: s2\n"
    )
}

/// Runs `cmd` through `POST /api`, with or without the admin token.
fn api(admin: SocketAddr, cmd: &str, token: Option<&str>) -> String {
    let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    let req = format!("POST /api HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Length: {}\r\n\r\n{cmd}", cmd.len());
    String::from_utf8(one(admin, req.as_bytes()).unwrap().body).unwrap()
}

/// The body of the answer to `GET <path>` for a.test, with the extra header lines.
fn answer(front: SocketAddr, path: &str, extra: &str) -> Vec<u8> {
    let req = format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n{extra}\r\n");
    one(front, req.as_bytes()).unwrap().body
}

/// The status cell of the backend row (`svname` BACKEND) of `backend` in `show stat`.
fn backend_status(stat: &str, backend: &str) -> Option<String> {
    let mut lines = stat.lines();
    let header: Vec<&str> = lines.next()?.trim_start_matches("# ").split(',').collect();
    let px = header.iter().position(|h| *h == "pxname")?;
    let sv = header.iter().position(|h| *h == "svname")?;
    let st = header.iter().position(|h| *h == "status")?;
    lines
        .map(|l| l.split(',').collect::<Vec<_>>())
        .find(|c| c.get(px) == Some(&backend) && c.get(sv) == Some(&"BACKEND"))
        .and_then(|c| c.get(st).map(|s| (*s).to_string()))
}

#[test]
fn an_unpublished_route_is_passed_over_until_it_is_published() {
    rt::block_on(async {
        let a = backend(|_| ok("A"));
        let b = backend(|_| ok("B"));
        let svc = service(&yaml("", a.addr, b.addr), HttpOptions::default());
        let front = support::front(&svc, None);
        let admin = admin_of(&svc, Some(TOKEN));
        let (before, stat_before, published, after_publish, stat_published, unpublished, after_unpublish, unknown) = client(move || {
            let before = answer(front, "/a/x", "");
            let stat_before = api(admin, "show stat", None);
            let published = api(admin, "publish backend ra", Some(TOKEN));
            let after_publish = answer(front, "/a/x", "");
            let stat_published = api(admin, "show stat", None);
            let unpublished = api(admin, "unpublish backend ra", Some(TOKEN));
            let after_unpublish = answer(front, "/a/x", "");
            let unknown = api(admin, "publish backend nope", Some(TOKEN));
            (before, stat_before, published, after_publish, stat_published, unpublished, after_unpublish, unknown)
        })
        .await;
        assert_eq!(before, b"B", "an unpublished route is passed over for the next one");
        assert!(backend_status(&stat_before, "ra").is_some_and(|s| s.ends_with(" (UNPUB)")), "{stat_before}");
        assert_eq!(published, "");
        assert_eq!(after_publish, b"A", "a published route takes its requests again");
        assert!(backend_status(&stat_published, "ra").is_some_and(|s| !s.contains("UNPUB")), "{stat_published}");
        assert_eq!(unpublished, "");
        assert_eq!(after_unpublish, b"B");
        assert_eq!(unknown, "No such backend.\n");
    });
}

#[test]
fn when_no_other_route_matches_the_answer_is_503_and_not_404() {
    rt::block_on(async {
        let a = backend(|_| ok("A"));
        let yaml = format!("sites:\n  a.test:\n    routes:\n      - path: /a/*\n        be_unpublished: true\n        to: [\"{}\"]\n", a.addr);
        let svc = service(&yaml, HttpOptions::default());
        let front = support::front(&svc, None);
        let status = move |path: &str| one(front, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap().status;
        let statuses = client(move || (status("/a/x"), status("/b"))).await;
        assert_eq!(statuses, (503, 404));
    });
}

#[test]
fn publish_and_unpublish_are_refused_without_the_token() {
    rt::block_on(async {
        let a = backend(|_| ok("A"));
        let b = backend(|_| ok("B"));
        let svc = service(&yaml("", a.addr, b.addr), HttpOptions::default());
        let admin = admin_of(&svc, Some(TOKEN));
        let (publish, unpublish, still) = client(move || {
            let publish = api(admin, "publish backend ra", None);
            let unpublish = api(admin, "unpublish backend ra", None);
            let still = api(admin, "show stat", None);
            (publish, unpublish, still)
        })
        .await;
        assert!(publish.contains("Permission denied"), "{publish}");
        assert!(unpublish.contains("Permission denied"), "{unpublish}");
        assert!(backend_status(&still, "ra").is_some_and(|s| s.ends_with(" (UNPUB)")), "a refused command changes nothing: {still}");
    });
}

#[test]
fn force_be_switch_lets_an_unpublished_route_take_the_matching_requests() {
    rt::block_on(async {
        let a = backend(|_| ok("A"));
        let b = backend(|_| ok("B"));
        let extra = "        force_be_switch: [\"if admin\"]\n";
        let svc = service(&yaml(extra, a.addr, b.addr), HttpOptions::default());
        let front = support::front(&svc, None);
        let (plain, forced) = client(move || (answer(front, "/a/x", ""), answer(front, "/a/x", "X-Admin: 1\r\n"))).await;
        assert_eq!(plain, b"B", "without the condition the route stays out");
        assert_eq!(forced, b"A", "with force_be_switch the unpublished route takes the request");
    });
}
