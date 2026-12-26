//! Features that meet: each of them works alone, and here one is put beside the other.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

use crate::support::*;

fn ask(p: SocketAddr, path: &str, fields: &str) -> Resp {
    one(p, format!("GET {path} HTTP/1.1\r\nhost: a.test\r\n{fields}\r\n").as_bytes()).unwrap_or_else(|| panic!("no answer for {path}"))
}

fn text(r: &Resp) -> &str {
    std::str::from_utf8(&r.body).unwrap()
}

fn path_of(s: &Seen) -> &str {
    s.head.split(' ').nth(1).unwrap()
}

/// `n` clients at once.
fn crowd(n: usize, each: impl Fn(usize) + Send + Sync + 'static) {
    let each = Arc::new(each);
    let all: Vec<_> = (0..n).map(|i| (each.clone(), i)).map(|(each, i)| std::thread::spawn(move || each(i))).collect();
    all.into_iter().for_each(|one| one.join().unwrap());
}

/// What makes an answer one for its client alone: the name, the keys of the site, and the field that says who asks.
const MAKERS: [(&str, &str, &str); 7] = [
    ("ssi", "    ssi: on\n", "cookie: who=ME\r\n"),
    ("a text", "    replace: [{ from: WHO, to: \"%[req.cook(who)]\" }]\n", "cookie: who=ME\r\n"),
    ("a text before", "    replace: { before: \"%[req.cook(who)] \" }\n", "cookie: who=ME\r\n"),
    ("a text after", "    replace: { after: \" %[req.cook(who)]\" }\n", "cookie: who=ME\r\n"),
    ("a login", "", "authorization: Bearer ME\r\n"),
    ("a login for a proxy", "    options: { proxy_headers: true }\n", "proxy-authorization: Bearer ME\r\n"),
    ("a service", "    forward_auth: { route: sso, copy_headers: [Remote-User] }\n", "cookie: who=ME\r\n"),
];

/// What gives the answer to one request to others.
const SHARERS: [(&str, &str); 4] = [
    ("memory", "cache: { size: 8m, max_object: 2m }"),
    ("one fetch for all", "cache: { size: 8m, max_object: 2m, coalesce: true }"),
    ("pieces", "cache: { size: 8m, max_object: 2m, coalesce: true, slice: 1m }"),
    ("old answers", "cache: { size: 8m, max_object: 2m, stale: { while_revalidate: 60s, if_error: 60s, max: 1h } }"),
];

#[test]
fn nobody_gets_what_was_made_for_another() {
    rt::block_on(async {
        // (The service knows everybody by their cookie.)
        let sso = backend(|s| format!("HTTP/1.1 200 OK\r\nremote-user: {}\r\ncontent-length: 0\r\n\r\n", s.header("cookie").unwrap_or_default().replace("who=", "")).into_bytes());
        let mut all = Vec::new();
        for (maker, site, field) in MAKERS {
            for (sharer, cache) in SHARERS {
                let b = backend(move |s| {
                    let fields = "cache-control: max-age=1\r\netag: \"1\"\r\n";
                    if path_of(s) == "/css" {
                        return format!("HTTP/1.1 200 OK\r\ncontent-type: text/css\r\n{fields}content-length: 7\r\n\r\nfor WHO").into_bytes();
                    }
                    let me = ["authorization", "proxy-authorization"].iter().find_map(|name| s.header(name)).map(|v| v.replace("Bearer ", "")).or_else(|| s.header("remote-user"));
                    let page = match maker {
                        "ssi" => "<!--# echo var=\"cookie_who\" -->".to_owned(),
                        "a text" => "WHO".to_owned(),
                        "a text before" | "a text after" => "is here".to_owned(),
                        _ => me.expect("the server hears who it is"),
                    };
                    format!("HTTP/1.1 200 OK\r\ncontent-type: text/html\r\n{fields}content-length: {}\r\n\r\n{page}", page.len()).into_bytes()
                });
                let yaml = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    {cache}\n{site}  login.test:\n    routes:\n      - {{ name: sso, to: [\"{}\"] }}\n", b.addr, sso.addr);
                all.push((maker, sharer, field, proxy(&yaml, HttpOptions::default()), b));
            }
        }
        let asked: Vec<_> = all.iter().map(|(maker, sharer, field, p, _)| (*maker, *sharer, *field, *p)).collect();
        client(move || {
            for round in 0..2 {
                for &(maker, sharer, field, p) in &asked {
                    crowd(6, move |i| {
                        for again in 0..2 {
                            let me = format!("v{i}");
                            let got = ask(p, "/page", &field.replace("ME", &me));
                            let page = match maker {
                                "a text before" => format!("{me} is here"),
                                "a text after" => format!("is here {me}"),
                                _ => me,
                            };
                            assert_eq!((got.status, text(&got)), (200, page.as_str()), "{maker}, {sharer}, round {round}, {again}");
                        }
                    });
                    // What is the same for everybody is still given to everybody.
                    crowd(3, move |_| assert_eq!(text(&ask(p, "/css", "")), "for WHO", "{maker}, {sharer}"));
                }
                // The answers are old by then.
                std::thread::sleep(Duration::from_millis(1_200));
            }
        })
        .await;
        for (maker, sharer, .., b) in &all {
            let css = b.seen.borrow().iter().filter(|s| path_of(s) == "/css").count();
            let shared = if maker.contains("service") { 0 } else { 6 };
            assert!(shared == 0 || css <= shared, "{maker}, {sharer}: {css}");
        }
    });
}

/// The first client after a page has grown old has no cookie, and gets one from the servers of the route when they
/// answer. The word that the page is still good is for all.
#[test]
fn a_cookie_for_one_client_does_not_keep_a_page_from_being_renewed() {
    rt::block_on(async {
        let b = backend(|s| match s.header("if-none-match") {
            Some(_) => b"HTTP/1.1 304 Not Modified\r\ncache-control: max-age=60\r\netag: \"1\"\r\n\r\n".to_vec(),
            None => b"HTTP/1.1 200 OK\r\ncache-control: max-age=1\r\netag: \"1\"\r\ncontent-length: 4\r\n\r\npage".to_vec(),
        });
        let yaml = format!("sites:\n  a.test:\n    cookie: {{ name: SRV, indirect: true, nocache: true }}\n    cache: {{ size: 4m, keep: 1h }}\n    to: [{{ addr: \"{}\", cookie: s1 }}]\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            // Who has the cookie of the server gets no other one, and that answer is stored.
            assert_eq!(ask(p, "/", "cookie: SRV=s1\r\n").header("set-cookie"), None);
            std::thread::sleep(Duration::from_millis(1_200));
            for _ in 0..3 {
                let r = ask(p, "/", "");
                assert_eq!((r.status, text(&r), r.header("set-cookie")), (200, "page", None));
            }
            assert!(ask(p, "/other", "").header("set-cookie").is_some());
        })
        .await;
        let asked: Vec<_> = b.seen.borrow().iter().map(|s| (path_of(s).to_owned(), s.header("if-none-match").is_some())).collect();
        assert_eq!(asked, [("/".to_owned(), false), ("/".to_owned(), true), ("/other".to_owned(), false)], "once for the page, and once whether it is still good");
    });
}
