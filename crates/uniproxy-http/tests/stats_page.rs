//! `stats` of a route: the statistics page that a site serves, over real connections.

use crate::support;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use support::h2c::Client as H2Client;
use support::*;
use uniproxy_core::lb::AdminState;
use uniproxy_core::stats_page::{Act, Keeper, Page, Told, TooLarge, View};
use uniproxy_http::{HttpOptions, HttpService};
use uniproxy_rt as rt;

/// A site with a page at `/haproxy?stats` and a backend `api` with two servers. `stats` goes into the
/// block of the page. The page wants a login: `ops:pw`, who is an admin, or `eve:pw`, who is none.
fn yaml(b: SocketAddr, stats: &str) -> String {
    format!(
        "userlists:
  ops:
    ops: {{ insecure_password: pw, groups: [admin] }}
    eve: {{ insecure_password: pw }}
sites:
  a.test:
    tls: off
    routes:
      - http_request: [\"auth realm Statistics unless {{ http_auth(ops) }}\"]
        stats: {{ uri: \"/haproxy?stats\"{stats} }}
      - name: api
        path: /*
        health: off
        to: [{{ addr: \"{b}\", name: web1 }}, {{ addr: \"127.0.0.1:1\", name: web2, disabled: true }}]
      - {{ name: other, path: /other, health: off, to: [{{ addr: \"127.0.0.1:2\", name: far1 }}] }}
"
    )
}

const ADMIN: &str = ", admin: [\"if { http_auth_group(ops) admin }\"]";

struct Running {
    p: SocketAddr,
    svc: Arc<HttpService>,
}

fn start(yaml: &str) -> Running {
    let svc = service(yaml, HttpOptions::default());
    assert!(svc.has_statistics());
    svc.show_statistics(Arc::new(uniproxy_admin::StatsKeeper::new(vec![svc.overview()], 1))).unwrap();
    Running { p: front(&svc, None), svc }
}

impl Running {
    /// The state of a server of a backend.
    fn state(&self, backend: &str, server: &str) -> AdminState {
        let o = self.svc.overview();
        let b = o.backends.iter().find(|b| b.name == backend).unwrap();
        b.pool.servers().iter().find(|s| s.name() == server).unwrap().admin_state()
    }
}

fn login(who: &str) -> String {
    format!("Authorization: Basic {}\r\n", base64::engine::general_purpose::STANDARD.encode(format!("{who}:pw")))
}

fn ask(p: SocketAddr, line: &str, who: &str, fields: &str, body: &str) -> Resp {
    let auth = if who.is_empty() { String::new() } else { login(who) };
    one(p, format!("{line} HTTP/1.1\r\nHost: a.test\r\n{auth}{fields}\r\n{body}").as_bytes()).expect("a response")
}

fn get(p: SocketAddr, path: &str, who: &str) -> Resp {
    ask(p, &format!("GET {path}"), who, "", "")
}

fn post(p: SocketAddr, who: &str, fields: &str, body: &str) -> Resp {
    ask(p, "POST /haproxy?stats", who, &format!("{fields}Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n", body.len()), body)
}

fn text(r: &Resp) -> String {
    String::from_utf8(r.body.clone()).expect("UTF-8")
}

/// The token in the forms of the page.
fn token(page: &str) -> String {
    let (_, rest) = page.split_once("name=\"token\" value=\"").expect("a form with a token");
    rest.split_once('"').unwrap().0.to_owned()
}

fn cell<'a>(csv: &'a str, server: &str, column: &str) -> &'a str {
    let at = csv.lines().next().unwrap().trim_start_matches("# ").split(',').position(|c| c == column).unwrap();
    let row = csv.lines().find(|l| l.split(',').nth(1) == Some(server)).unwrap_or_else(|| panic!("no {server} in {csv}"));
    row.split(',').nth(at).unwrap()
}

#[test]
fn the_page_and_its_other_forms_show_the_numbers_of_show_stat() {
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        let run = start(&yaml(b.addr, ", title: Edge, node: eu-1, description: \"Master node\", refresh: 7s"));
        let (p, admin) = (run.p, admin_of(&run.svc, None));
        client(move || {
            for _ in 0..3 {
                assert_eq!(get(p, "/x", "").status, 200);
            }
            let r = get(p, "/haproxy?stats", "ops");
            assert_eq!((r.status, r.header("content-type").as_deref()), (200, Some("text/html; charset=utf-8")));
            let policy = r.header("content-security-policy").unwrap();
            assert!(policy.starts_with("default-src 'none'; style-src 'sha256-") && policy.contains("frame-ancestors 'none'") && !policy.contains("unsafe"), "{policy}");
            for (name, value) in [("cache-control", "no-store"), ("x-frame-options", "DENY"), ("x-content-type-options", "nosniff"), ("refresh", "7")] {
                assert_eq!(r.header(name).as_deref(), Some(value), "{name}");
            }
            let page = text(&r);
            for part in ["<title>Edge on eu-1</title>", "Master node", ">web1<", ">web2<", ">MAINT", "href=\"/haproxy?stats;csv\"", ";norefresh"] {
                assert!(page.contains(part), "no {part} in {page}");
            }
            // It needs nothing from elsewhere, and nobody without the right gets a form.
            for part in ["<script", "http://", "https://", "<form method=\"post\"", "token", "version "] {
                assert!(!page.contains(part), "{part} in {page}");
            }

            // The same rows as the runtime API gives.
            let csv = text(&get(p, "/haproxy?stats;csv", "ops"));
            let body = "show stat";
            let own = one(admin, format!("POST /api HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).unwrap();
            let own = text(&own);
            assert_eq!(csv.lines().next(), own.lines().next());
            for (server, column) in [("web1", "stot"), ("web1", "hrsp_2xx"), ("web2", "status"), ("web1", "bout"), ("web1", "weight")] {
                assert_eq!(cell(&csv, server, column), cell(&own, server, column), "{server} {column}");
            }
            assert_eq!((cell(&csv, "web1", "stot"), cell(&csv, "web2", "status")), ("3", "MAINT"));

            for (form, kind, begins) in [(";csv", "text/plain", "# pxname,svname,"), (";json", "application/json", "[[{\"objType\":"), (";typed", "text/plain", "F."), (";json-schema", "application/json", "{\"$schema\"")] {
                let r = get(p, &format!("/haproxy?stats{form}"), "ops");
                assert!(r.header("content-type").unwrap().starts_with(kind) && text(&r).starts_with(begins), "{form}: {r:?}");
                assert_eq!((r.header("refresh"), r.header("cache-control").as_deref()), (None, Some("no-store")));
            }
            // What the options of the address do.
            assert!(!text(&get(p, "/haproxy?stats;up", "ops")).contains(">web2<"));
            assert_eq!(get(p, "/haproxy?stats;norefresh", "ops").header("refresh"), None);
            let found = text(&get(p, "/haproxy?stats=&scope=OTH", "ops"));
            assert!(found.contains(">far1<") && !found.contains(">web1<"), "{found}");
        })
        .await;
        // The page is not a request for a server.
        assert_eq!(b.seen.borrow().len(), 3);
    });
}

#[test]
fn the_page_wants_its_login_and_everything_else_does_not() {
    rt::block_on(async {
        let b = backend(|_| ok("site"));
        let run = start(&yaml(b.addr, ""));
        let p = run.p;
        client(move || {
            let r = get(p, "/haproxy?stats", "");
            assert_eq!((r.status, r.header("www-authenticate").as_deref()), (401, Some("Basic realm=\"Statistics\"")));
            assert!(!text(&r).contains("web1"));
            for (who, path) in [("nobody", "/haproxy?stats"), ("", "/haproxy?stats;csv"), ("", "/haproxy?statsanything")] {
                assert_eq!(get(p, path, who).status, 401, "{who} {path}");
            }
            // The address is a prefix of path and query, as in HAProxy: these are for the site.
            for path in ["/haproxy", "/haproxy?x=1&stats", "/HAProxy?stats", "/x?y=/haproxy?stats"] {
                let r = get(p, path, "");
                assert_eq!((r.status, text(&r).as_str()), (200, "site"), "{path}");
            }
            // And so is another method.
            assert_eq!(text(&ask(p, "DELETE /haproxy?stats", "", "", "")), "site");
        })
        .await;
    });
}

#[test]
fn head_and_http2_get_the_same_page() {
    rt::block_on(async {
        let b = backend(|_| ok("site"));
        let run = start(&yaml(b.addr, ADMIN));
        let p = run.p;
        client(move || {
            // On one connection: a body that nobody asked for would be read as the next answer.
            let mut s = connect(p);
            let head = format!("HEAD /haproxy?stats HTTP/1.1\r\nHost: a.test\r\n{}\r\n", login("eve"));
            use std::io::Write as _;
            s.write_all(head.as_bytes()).unwrap();
            let mut pending = Vec::new();
            let h = read_resp(&mut s, &mut pending, true).unwrap();
            s.write_all(head.replace("HEAD", "GET").as_bytes()).unwrap();
            let g = read_resp(&mut s, &mut pending, false).unwrap();
            assert_eq!((h.status, h.header("content-length")), (200, Some(g.body.len().to_string())));
            assert_eq!(h.header("content-type"), g.header("content-type"));

            let auth = login("ops").trim_end().split_once(' ').unwrap().1.to_owned();
            let mut c = H2Client::connect(p);
            c.grant_everything();
            let sid = c.send("GET", "a.test", "/haproxy?stats", &[("authorization", &auth)], None);
            let r = c.read(sid);
            let page = String::from_utf8(r.body.clone()).unwrap();
            assert!(r.status == 200 && page.contains("value=\"web1\"") && r.header("x-frame-options") == Some("DENY"), "{page}");
            let sid = c.send("HEAD", "a.test", "/haproxy?stats;csv", &[("authorization", &auth)], None);
            assert_eq!((c.read(sid).status, c.read(sid).body.len()), (200, 0));
            // The form, too.
            let body = format!("s=web1&action=drain&b=api&token={}", token(&page));
            let sid = c.send("POST", "a.test", "/haproxy?stats", &[("authorization", &auth), ("origin", "http://a.test")], Some(body.as_bytes()));
            let r = c.read(sid);
            assert_eq!((r.status, r.header("location")), (303, Some("/haproxy?stats;st=DONE")));
        })
        .await;
        assert_eq!(run.state("api", "web1"), AdminState::Drain);
    });
}

#[test]
fn an_admin_changes_servers_and_sees_what_has_become_of_it() {
    rt::block_on(async {
        let b = backend(|_| ok("site"));
        let run = start(&yaml(b.addr, ADMIN));
        let p = run.p;
        client(move || {
            let page = text(&get(p, "/haproxy?stats;up", "ops"));
            assert!(page.contains("<form method=\"post\" action=\"/haproxy?stats;up\">"), "{page}");
            let t = token(&page);
            let r = post(p, "ops", "Origin: http://a.test\r\nSec-Fetch-Site: same-origin\r\n", &format!("s=web1&b=api&action=maint&token={t}"));
            assert_eq!((r.status, r.header("location").as_deref()), (303, Some("/haproxy?stats;st=DONE")));
            // At once, also when a page was just made.
            let after = text(&get(p, "/haproxy?stats;st=DONE", "ops"));
            assert!(after.contains("role=\"status\"") && after.contains("carried out"), "{after}");
            assert_eq!(cell(&text(&get(p, "/haproxy?stats;csv", "ops")), "web1", "status"), "MAINT");
            assert_eq!(get(p, "/", "").status, 503, "no server is left");
            for (body, told) in [
                ("s=web1&s=web2&b=api&action=ready", "DONE"),
                ("s=web1&s=nobody&b=api&action=drain", "PART"),
                ("s=nobody&b=api&action=drain", "ERRP"),
                ("s=web1&b=nothing&action=drain", "ERRP"),
                ("s=web1&b=api&action=reboot", "ERRP"),
                ("b=api&action=drain", "NONE"),
                // web2 is ready: nothing to enable.
                ("s=web2&b=api&action=enable", "NONE"),
                ("s=web1&b=api&action=ready", "DONE"),
            ] {
                let r = post(p, "ops", "", &format!("{body}&token={t}"));
                assert_eq!((r.status, r.header("location")), (303, Some(format!("/haproxy?stats;st={told}"))), "{body}");
            }
            // In pieces, with the options of the page.
            let body = format!("s=web2&b=api&action=drain&token={t}");
            let (one, two) = body.split_at(10);
            let chunks = format!("{:x}\r\n{one}\r\n{:x}\r\n{two}\r\n0\r\n\r\n", one.len(), two.len());
            let r = ask(p, "POST /haproxy?stats;up;scope=api", "ops", "Transfer-Encoding: chunked\r\n", &chunks);
            assert_eq!(r.header("location").as_deref(), Some("/haproxy?stats;st=DONE;up;scope=api"));
        })
        .await;
        assert_eq!((run.state("api", "web1"), run.state("api", "web2")), (AdminState::Ready, AdminState::Drain));
    });
}

#[test]
fn a_form_that_is_not_from_the_page_changes_nothing() {
    rt::block_on(async {
        let b = backend(|_| ok("site"));
        let run = start(&yaml(b.addr, ADMIN));
        let p = run.p;
        client(move || {
            let t = token(&text(&get(p, "/haproxy?stats", "ops")));
            let form = |t: &str| format!("s=web1&b=api&action=maint&token={t}");
            let refused = |r: Resp, why: &str| assert_eq!((r.status, r.header("location").as_deref()), (303, Some("/haproxy?stats;st=DENY")), "{why}");
            refused(post(p, "ops", "", "s=web1&b=api&action=maint"), "no token");
            refused(post(p, "ops", "", &form("")), "an empty one");
            refused(post(p, "ops", "", &form(&"0".repeat(64))), "a wrong one");
            refused(post(p, "ops", "Origin: http://evil.test\r\n", &form(&t)), "another origin");
            refused(post(p, "ops", "Origin: null\r\n", &form(&t)), "no origin that one could name");
            refused(post(p, "ops", "Referer: http://evil.test/haproxy?stats\r\n", &form(&t)), "another referer");
            refused(post(p, "ops", "Sec-Fetch-Site: cross-site\r\n", &form(&t)), "another site");
            // eve may look, and sees no form; the token of another user is of no use.
            let page = text(&get(p, "/haproxy?stats", "eve"));
            assert!(page.contains(">web1<") && !page.contains("token"), "{page}");
            refused(post(p, "eve", "", &form(&t)), "no admin");
            assert_eq!(post(p, "", "", &form(&t)).status, 401);
        })
        .await;
        assert_eq!(run.state("api", "web1"), AdminState::Ready);
    });
}

#[test]
fn a_token_is_for_the_user_and_the_page_that_it_was_made_for() {
    rt::block_on(async {
        let b = backend(|_| ok("site"));
        let two = yaml(b.addr, ", admin: [\"if { http_auth(ops) }\"]").replace(
            "      - name: api\n",
            "      - http_request: [\"auth unless { http_auth(ops) }\"]\n        stats: { uri: /second, scope: [other], admin: [\"if { http_auth(ops) }\"] }\n      - name: api\n",
        );
        let run = start(&two);
        let p = run.p;
        client(move || {
            let of_ops = token(&text(&get(p, "/haproxy?stats", "ops")));
            let of_second = token(&text(&get(p, "/second", "ops")));
            assert_ne!(of_ops, of_second);
            for (who, t, told) in [("eve", &of_ops, "DENY"), ("ops", &of_second, "DENY"), ("ops", &of_ops, "DONE")] {
                let r = post(p, who, "", &format!("s=web1&b=api&action=drain&token={t}"));
                assert_eq!(r.header("location"), Some(format!("/haproxy?stats;st={told}")), "{who}");
            }
        })
        .await;
    });
}

#[test]
fn a_page_without_admin_takes_no_form() {
    rt::block_on(async {
        let b = backend(|_| ok("site"));
        let run = start(&yaml(b.addr, ""));
        let p = run.p;
        client(move || {
            assert!(!text(&get(p, "/haproxy?stats", "ops")).contains("<form method=\"post\""));
            let r = post(p, "ops", "", "s=web1&b=api&action=maint&token=x");
            assert_eq!((r.status, r.header("location").as_deref()), (303, Some("/haproxy?stats;st=DENY")));
        })
        .await;
        assert_eq!(run.state("api", "web1"), AdminState::Ready);
        assert_eq!(b.seen.borrow().len(), 0, "the form is not for a server");
    });
}

#[test]
fn a_form_larger_than_a_buffer_is_not_read() {
    rt::block_on(async {
        let b = backend(|_| ok("site"));
        let run = start(&yaml(b.addr, ADMIN));
        let p = run.p;
        client(move || {
            let t = token(&text(&get(p, "/haproxy?stats", "ops")));
            // As many servers as fit are fine.
            let some = "s=web1&".repeat(2200);
            let body = format!("{some}b=api&action=drain&token={t}");
            assert!(body.len() > 15_000 && body.len() < 16 * 1024);
            assert_eq!(post(p, "ops", "", &body).header("location").as_deref(), Some("/haproxy?stats;st=DONE"));
            assert_eq!(post(p, "ops", "", &body.replace("drain", "ready")).header("location").as_deref(), Some("/haproxy?stats;st=DONE"));
            let body = format!("{}b=api&action=maint&token={t}", "s=web1&".repeat(4000));
            assert_eq!(post(p, "ops", "", &body).header("location").as_deref(), Some("/haproxy?stats;st=EXCD"));
            let chunked = format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len());
            assert_eq!(ask(p, "POST /haproxy?stats", "ops", "Transfer-Encoding: chunked\r\n", &chunked).header("location").as_deref(), Some("/haproxy?stats;st=EXCD"));
            // One that never sends what it has announced holds nobody up.
            let mut s = connect(p);
            use std::io::Write as _;
            s.write_all(format!("POST /haproxy?stats HTTP/1.1\r\nHost: a.test\r\n{}Content-Length: 1000000000\r\n\r\n", login("ops")).as_bytes()).unwrap();
            assert_eq!(read_resp(&mut s, &mut Vec::new(), false).unwrap().header("location").as_deref(), Some("/haproxy?stats;st=EXCD"));
        })
        .await;
        assert_eq!(run.state("api", "web1"), AdminState::Ready);
    });
}

#[test]
fn a_scope_hides_the_rest_and_keeps_hands_off_it() {
    rt::block_on(async {
        let b = backend(|_| ok("site"));
        let run = start(&yaml(b.addr, &format!(", scope: [other]{ADMIN}")));
        let p = run.p;
        client(move || {
            for form in ["", ";csv", ";json", ";typed", ";scope=api"] {
                let shown = text(&get(p, &format!("/haproxy?stats{form}"), "ops"));
                assert!(!shown.contains("web1") && !shown.contains("api<") && !shown.contains("http,FRONTEND"), "{form}: {shown}");
            }
            let page = text(&get(p, "/haproxy?stats", "ops"));
            assert!(page.contains("value=\"far1\""));
            let t = token(&page);
            // One that is there and one that is not are the same to it.
            for (backend, server, told) in [("api", "web1", "DENY"), ("nothing", "web1", "DENY"), ("other", "far1", "DONE")] {
                let r = post(p, "ops", "", &format!("s={server}&b={backend}&action=maint&token={t}"));
                assert_eq!(r.header("location"), Some(format!("/haproxy?stats;st={told}")), "{backend}");
            }
        })
        .await;
        assert_eq!((run.state("api", "web1"), run.state("other", "far1")), (AdminState::Ready, AdminState::Maint));
        let number = run.svc.overview().backends.iter().find(|b| b.name == "api").unwrap().number;
        let p = run.p;
        client(move || {
            let t = token(&text(&get(p, "/haproxy?stats", "ops")));
            let r = post(p, "ops", "", &format!("s=web1&b=%23{number}&action=maint&token={t}"));
            assert_eq!(r.header("location").as_deref(), Some("/haproxy?stats;st=DENY"), "by its number either");
        })
        .await;
    });
}

#[test]
fn whatever_the_texts_say_they_are_only_text() {
    rt::block_on(async {
        let b = backend(|_| ok("site"));
        let evil = "\\\"><script>alert(1)</script>'&";
        let run = start(&yaml(b.addr, &format!(", title: \"{evil}\", node: \"{evil}\", description: \"{evil}\"{ADMIN}")));
        let p = run.p;
        client(move || {
            let page = text(&get(p, "/haproxy?stats", "ops"));
            assert!(!page.contains("<script") && page.contains("&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;&#39;&amp;"), "{page}");
            // What the address says does not come back but as one of the known words.
            for rest in [";st=<b>x", ";scope=\"><b>", ";scope=%22%3E%3Cb%3E", ";up<b>"] {
                let r = get(p, &format!("/haproxy?stats{rest}"), "ops");
                assert!(r.status == 400 || !text(&r).contains("<b>"), "{rest}: {r:?}");
            }
        })
        .await;
    });
}

/// Two hundred at once, as when a wall of screens and the exporters reload: each gets its page.
#[test]
fn many_who_look_at_once_are_all_served() {
    rt::block_on(async {
        let b = backend(|_| ok("site"));
        let run = start(&yaml(b.addr, ""));
        let p = run.p;
        let good = client(move || {
            let all: Vec<_> = (0..200)
                .map(|i| {
                    std::thread::spawn(move || {
                        let form = ["", ";csv", ";up", ";json"][i % 4];
                        get(p, &format!("/haproxy?stats{form}"), if i % 2 == 0 { "ops" } else { "eve" }).status
                    })
                })
                .collect();
            all.into_iter().map(|t| t.join().unwrap()).filter(|s| *s == 200).count()
        })
        .await;
        assert_eq!(good, 200);
    });
}

#[test]
fn rules_of_the_site_and_after_the_response_hold_for_the_page_too() {
    rt::block_on(async {
        let b = backend(|_| ok("site"));
        let y = yaml(b.addr, "").replace(
            "    tls: off\n",
            "    tls: off\n    http_request: [\"deny if { req.hdr(x-bad) -m found }\"]\n    http_after_response: [\"set-header x-by edge\"]\n",
        );
        let run = start(&y);
        let p = run.p;
        client(move || {
            let r = get(p, "/haproxy?stats", "ops");
            assert_eq!((r.status, r.header("x-by").as_deref(), r.header("content-length")), (200, Some("edge"), Some(r.body.len().to_string())));
            assert_eq!(ask(p, "GET /haproxy?stats", "ops", "X-Bad: 1\r\n", "").status, 403);
        })
        .await;
    });
}

/// Takes a second for each page.
struct Slow;

impl Keeper for Slow {
    fn style(&self) -> &'static str {
        ""
    }
    fn write(&self, _: &Page, _: &View, _: usize) -> Result<String, TooLarge> {
        std::thread::sleep(Duration::from_secs(1));
        Ok("made".into())
    }
    fn act(&self, _: &Page, _: &Act) -> Told {
        Told::Nothing
    }
    fn unknown<'p>(&self, _: &'p Page) -> Vec<&'p str> {
        Vec::new()
    }
}

#[test]
fn nobody_waits_for_the_page_but_who_asks_for_it() {
    rt::block_on(async {
        let b = backend(|_| ok("site"));
        let svc = service(&yaml(b.addr, ""), HttpOptions::default());
        svc.show_statistics(Arc::new(Slow)).unwrap();
        let p = front(&svc, None);
        client(move || {
            let page = std::thread::spawn(move || (text(&get(p, "/haproxy?stats", "ops")), Instant::now()));
            std::thread::sleep(Duration::from_millis(100));
            // (All of this is one thread of the proxy.)
            for _ in 0..50 {
                assert_eq!(get(p, "/", "").status, 200);
            }
            let served = Instant::now();
            let (page, made) = page.join().unwrap();
            assert!(page == "made" && served < made, "the site waited for the page");
        })
        .await;
    });
}

/// Without anybody who knows the servers (a mistake of the program) there is an error and no page.
#[test]
fn a_page_that_nobody_makes_is_an_error() {
    rt::block_on(async {
        let b = backend(|_| ok("site"));
        let svc = service(&yaml(b.addr, ""), HttpOptions::default());
        let p = front(&svc, None);
        client(move || {
            assert_eq!(get(p, "/haproxy?stats", "ops").status, 503);
            assert_eq!(get(p, "/", "").status, 200);
        })
        .await;
    });
}
