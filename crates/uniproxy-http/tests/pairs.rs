//! Features that meet: each of them works alone, and here one is put beside the other.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::hmac;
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

const KEY: &str = "0123456789abcdef0123456789abcdef";
const OTHER_KEY: &str = "fedcba9876543210fedcba9876543210";

/// `path` with a signature of `key` in the parameter `name`.
fn signed(path: &str, name: &str, key: &str) -> String {
    let mac = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes()), format!("link\n4102444800\n{path}").as_bytes());
    let mark = if path.contains('?') { '&' } else { '?' };
    format!("{path}{mark}{name}=4102444800-{}", URL_SAFE_NO_PAD.encode(mac))
}

/// `a.test` has a route that takes the route `app` of `b.test`, by a name that is known or by one that the request
/// gives. The blocks of the two sites and of the route go on as it is said.
struct Two {
    known: SocketAddr,
    named: SocketAddr,
    app: Backend,
    sso: [Backend; 2],
}

fn two(a: &str, b: &str, route: &str) -> Two {
    let app = backend(|s| ok(&format!("{}|{}|{}", path_of(s), s.header("remote-user").unwrap_or_default(), s.header("remote-team").unwrap_or_default())));
    // One knows users, and the other one teams.
    let sso = ["remote-user", "remote-team"].map(|says| {
        backend(move |s| match s.header("cookie") {
            Some(c) if c.contains(says) => format!("HTTP/1.1 200 OK\r\n{says}: known\r\ncontent-length: 0\r\n\r\n").into_bytes(),
            _ => b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\n\r\n".to_vec(),
        })
    });
    let start = |name: &str| {
        proxy(
            &format!(
                "sites:\n  a.test:\n{a}    routes:\n      - {{ use_route: \"{name}\" }}\n  b.test:\n{b}    routes:\n      - {{ name: app, by_name: only, to: [\"{}\"]{route} }}\n  login.test:\n    routes:\n      - {{ name: users, to: [\"{}\"] }}\n      - {{ name: teams, to: [\"{}\"] }}\n",
                app.addr, sso[0].addr, sso[1].addr
            ),
            HttpOptions::default(),
        )
    };
    Two { known: start("app"), named: start("%[req.hdr(x-to)]"), app, sso }
}

impl Two {
    /// The answer, which has to be the same whichever way the route was found.
    async fn ask(&self, path: &str, fields: &str) -> (u16, String) {
        let (known, named, path, fields) = (self.known, self.named, path.to_owned(), fields.to_owned());
        client(move || {
            let [one, other] = [known, named].map(|p| {
                let r = ask(p, &path, &format!("x-to: app\r\n{fields}"));
                (r.status, text(&r).to_owned())
            });
            assert_eq!(one, other, "by a known name and by one of the request");
            one
        })
        .await
    }

    async fn status(&self, path: &str, fields: &str) -> u16 {
        self.ask(path, fields).await.0
    }
}

#[test]
fn the_links_of_a_site_are_signed_whoever_sends_requests_to_its_routes() {
    rt::block_on(async {
        let [ours, theirs] = [KEY, OTHER_KEY].map(|key| format!("    signed: {{ keys: {key} }}\n"));
        let link = signed("/x", "sign", KEY);

        let t = two("", &ours, "");
        assert_eq!((t.status("/x", "").await, t.status(&signed("/x", "sign", OTHER_KEY), "").await), (403, 403));
        assert_eq!(t.ask(&link, "").await, (200, "/x||".into()));
        // The route has the last word.
        let t = two(&theirs, &ours, ", signed: off");
        assert_eq!(t.status("/x", "").await, 200);
        let t = two(&theirs, &theirs, &format!(", signed: {{ keys: {KEY} }}"));
        assert_eq!((t.status("/x", "").await, t.status(&link, "").await), (403, 200));
        // That of the site that was asked holds as well, and one signature is enough for the same key.
        let t = two(&ours, "", "");
        assert_eq!((t.status("/x", "").await, t.status(&link, "").await), (403, 200));
        let t = two(&ours, &ours, "");
        assert_eq!((t.status("/x", "").await, t.status(&link, "").await), (403, 200));
        let t = two(&ours, &format!("    signed: {{ keys: {OTHER_KEY}, name: other }}\n"), "");
        let inner = signed("/x", "other", OTHER_KEY);
        assert_eq!((t.status(&link, "").await, t.status(&inner, "").await), (403, 403));
        assert_eq!(t.ask(&signed(&inner, "sign", KEY), "").await, (200, "/x||".into()));
        assert!(t.app.seen.borrow().iter().all(|s| !s.head.contains("sign=") && !s.head.contains("other=")));
    });
}

#[test]
fn the_service_of_a_site_is_asked_whoever_sends_requests_to_its_routes() {
    rt::block_on(async {
        let users = "    forward_auth: { route: users, copy_headers: [Remote-User] }\n";
        let teams = "    forward_auth: { route: teams, copy_headers: [Remote-Team] }\n";
        let forged = "remote-user: forged\r\nremote-team: forged\r\n";

        let t = two("", users, "");
        assert_eq!(t.status("/x", forged).await, 401);
        assert_eq!(t.ask("/x", "cookie: remote-user\r\nremote-user: forged\r\n").await, (200, "/x|known|".into()));
        let t = two(users, "", "");
        assert_eq!((t.status("/x", "").await, t.status("/x", "cookie: remote-user\r\n").await), (401, 200));
        // Both are asked, each once for a request.
        let t = two(users, teams, "");
        assert_eq!((t.status("/x", "cookie: remote-user\r\n").await, t.status("/x", "cookie: remote-team\r\n").await), (401, 401));
        assert_eq!(t.ask("/x", &format!("cookie: remote-user; remote-team\r\n{forged}")).await, (200, "/x|known|known".into()));
        assert_eq!(t.sso.each_ref().map(|s| s.seen.borrow().len()), [6, 4]);
        let t = two(users, users, "");
        assert_eq!(t.status("/x", "cookie: remote-user\r\n").await, 200);
        assert_eq!(t.sso[0].seen.borrow().len(), 2, "the same question is not asked twice");
        // Where the route asks nobody, nobody may speak for the services.
        let t = two(users, teams, ", forward_auth: off");
        assert_eq!(t.ask("/x", forged).await, (200, "/x||".into()));
        let t = two(users, users, ", forward_auth: { route: teams, copy_headers: [Remote-Team] }");
        assert_eq!(t.ask("/x", &format!("cookie: remote-team\r\n{forged}")).await, (200, "/x||known".into()));
    });
}

/// A page hears of a visitor what a service has said, and nothing of a signature that was good.
#[test]
fn a_page_believes_no_visitor() {
    rt::block_on(async {
        let page = "<!--# if expr=\"$http_remote_user = admin\" -->all secrets<!--# endif --><!--# echo var=\"http_remote_user\" default=\"nobody\" -->|<!--# echo var=\"args\" -->|<!--# echo var=\"cookie_sign\" default=\"-\" -->";
        let html = |body: &str| format!("HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\n\r\n{body}", body.len()).into_bytes();
        let b = backend(move |_| html(page));
        let sso = backend(|s| format!("HTTP/1.1 200 OK\r\n{}content-length: 0\r\n\r\n", if s.header("cookie").is_some_and(|c| c.contains("anna")) { "remote-user: anna\r\n" } else { "" }).into_bytes());
        let yaml = format!(
            "sites:\n  a.test:\n    ssi: on\n    forward_auth: {{ route: sso, copy_headers: [Remote-User] }}\n    routes:\n      - {{ path: /link, to: [\"{b}\"], signed: {{ keys: {KEY} }} }}\n      - {{ path: /cookie, to: [\"{b}\"], signed: {{ keys: {KEY}, place: cookie }} }}\n      - {{ path: /own, to: [\"{b}\"], forward_auth: off }}\n      - {{ to: [\"{b}\"] }}\n  login.test:\n    routes:\n      - {{ name: sso, to: [\"{}\"] }}\n",
            sso.addr,
            b = b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            let of = |path: &str, fields: &str| text(&ask(p, path, &format!("remote-user: admin\r\nremote_user: admin\r\n{fields}"))).to_owned();
            assert_eq!(of("/?a=1", ""), "nobody|a=1|-");
            assert_eq!(of("/", "cookie: who=anna\r\n"), "anna||-");
            assert_eq!(of("/own", ""), "nobody||-");
            assert_eq!(of(&signed("/link?a=1", "sign", KEY), ""), "nobody|a=1|-");
            let cookie = signed("/cookie", "sign", KEY).replace("/cookie?", "");
            assert_eq!(of("/cookie", &format!("cookie: {cookie}; b=2\r\n")), "nobody||-");
        })
        .await;
    });
}

#[test]
fn a_body_is_as_large_as_both_sites_take() {
    rt::block_on(async {
        for (a, b, route, most) in [("", "10b", "", 10), ("20b", "10b", "", 10), ("10b", "20b", "", 10), ("off", "10b", "", 10), ("10b", "off", "", 10), ("10b", "", "", 10), ("10b", "10b", ", max_body: 30b", 30), ("", "", "", 40)] {
            let site = |most: &str| if most.is_empty() { String::new() } else { format!("    max_body: {most}\n") };
            let mut t = two(&site(a), &site(b), route);
            if most == 40 {
                // Nobody says anything: it is the common limit.
                let yaml = format!("limits: {{ max_body: 40b }}\nsites:\n  a.test:\n    routes:\n      - {{ use_route: app }}\n  b.test:\n    routes:\n      - {{ name: app, by_name: only, to: [\"{}\"] }}\n", t.app.addr);
                (t.known, t.named) = (proxy(&yaml, HttpOptions::default()), proxy(&yaml, HttpOptions::default()));
            }
            let doors = [t.known, t.named];
            client(move || {
                for p in doors {
                    for (n, status) in [(most, 200), (most + 1, 413)] {
                        let body = "x".repeat(n);
                        let head = "POST /x HTTP/1.1\r\nhost: a.test\r\nx-to: app\r\n";
                        let length = one(p, format!("{head}content-length: {n}\r\n\r\n{body}").as_bytes()).unwrap().status;
                        let chunks = one(p, format!("{head}transfer-encoding: chunked\r\n\r\n{n:x}\r\n{body}\r\n0\r\n\r\n").as_bytes()).unwrap().status;
                        assert_eq!((length, chunks), (status, status), "{a} and {b}{route}: {n} bytes");
                    }
                }
            })
            .await;
        }
    });
}

/// The servers of a `mirror` are for copies.
#[test]
fn nobody_can_name_the_servers_of_a_mirror() {
    rt::block_on(async {
        let (app, copies) = (backend(|_| ok("app")), backend(|_| ok("copy")));
        let yaml = format!(
            "sites:\n  a.test:\n    routes:\n      - {{ use_route: \"%[req.hdr(x-to)]\", if: \"{{ req.hdr(x-to) -m found }}\" }}\n      - {{ name: app, by_name: true, to: [\"{}\"], mirror: {{ to: [\"{}\"] }} }}\n",
            app.addr, copies.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            for name in ["app", "app.mirror", "a.test.mirror", "nobody"] {
                assert_eq!(text(&ask(p, "/", &format!("x-to: {name}\r\n"))), "app", "{name}");
            }
        })
        .await;
        rt::sleep(Duration::from_millis(100)).await;
        assert!(copies.seen.borrow().iter().all(|s| s.header("x-mirrored").as_deref() == Some("1")));
        assert_eq!(copies.seen.borrow().len(), 4);
    });
}
