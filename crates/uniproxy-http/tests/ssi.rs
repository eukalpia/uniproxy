//! `ssi`: pages that include others of their site.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::support::*;
use flate2::read::GzDecoder;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

const ERROR: &str = "[an error occurred while processing the directive]";

fn answer(status: &str, fields: &str, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status}\r\ncontent-type: text/html\r\ncontent-length: {}\r\n{fields}\r\n{body}", body.len()).into_bytes()
}

fn html(body: &str) -> Vec<u8> {
    answer("200 OK", "", body)
}

fn include(path: &str) -> String {
    format!("<!--#include virtual=\"{path}\" -->")
}

fn path_of(s: &Seen) -> &str {
    s.head.split(' ').nth(1).unwrap()
}

/// A server whose pages are `pages`, by their paths; the others are not there.
fn app(pages: Vec<(&'static str, Vec<u8>)>) -> Backend {
    backend(move |s| pages.iter().find(|(path, _)| *path == path_of(s)).map_or_else(|| answer("404 Not Found", "", "no such page"), |(_, page)| page.clone()))
}

/// A site in front of `b` that goes on with `rest`.
fn start(b: &Backend, rest: &str) -> SocketAddr {
    proxy(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n{rest}", b.addr), HttpOptions::default())
}

fn ask(p: SocketAddr, path: &str, fields: &str) -> Resp {
    one(p, format!("GET {path} HTTP/1.1\r\nhost: a.test\r\n{fields}\r\n").as_bytes()).unwrap()
}

fn text(r: &Resp) -> &str {
    std::str::from_utf8(&r.body).unwrap()
}

#[test]
fn a_page_is_put_together_from_others() {
    rt::block_on(async {
        let page = format!("<h1>{}</h1>{}<!--# echo var=\"arg_q\" -->{}", include("/top?x=1"), include("side/menu"), include("/top"));
        let b = app(vec![
            ("/dir/page?q=%3Cb%3E&x", answer("200 OK", "etag: \"1\"\r\nlast-modified: Sat, 26 Dec 2026 10:00:00 GMT\r\naccept-ranges: bytes\r\nx-page: 1\r\n", &page)),
            ("/top?x=1", html("Top 1")),
            ("/top", answer("200 OK", "set-cookie: of=include\r\nx-include: 1\r\n", "")),
            ("/dir/side/menu", html(&format!("(menu {})", include("/deep")))),
            ("/deep", html("deep")),
        ]);
        let p = start(&b, "    ssi: on\n");
        client(move || {
            let (mut s, mut rest) = (connect(p), Vec::new());
            for _ in 0..2 {
                s.write_all(b"GET /dir/page?q=%3Cb%3E&x HTTP/1.1\r\nhost: a.test\r\ncookie: c=1\r\nif-none-match: \"0\"\r\naccept-encoding: gzip\r\naccept-language: de\r\n\r\n").unwrap();
                let r = read_resp(&mut s, &mut rest, false).unwrap();
                assert_eq!((r.status, text(&r)), (200, "<h1>Top 1</h1>(menu deep)%3Cb%3E"));
                assert_eq!((r.header("x-page").as_deref(), r.header("transfer-encoding").as_deref()), (Some("1"), Some("chunked")));
                for name in ["etag", "last-modified", "accept-ranges", "content-length", "set-cookie", "x-include"] {
                    assert!(r.header(name).is_none(), "{name}: {}", r.head);
                }
            }
            s.write_all(b"HEAD /dir/page?q=%3Cb%3E&x HTTP/1.1\r\nhost: a.test\r\n\r\n").unwrap();
            let head = read_resp(&mut s, &mut rest, true).unwrap();
            assert_eq!((head.status, head.header("content-length"), head.header("etag")), (200, None, None));
        })
        .await;
        let seen = b.seen.borrow();
        assert_eq!(seen[..5].iter().map(path_of).collect::<Vec<_>>(), ["/dir/page?q=%3Cb%3E&x", "/top?x=1", "/dir/side/menu", "/deep", "/top"]);
        assert_eq!(seen.len(), 11, "a HEAD includes nothing");
        // The fields of the visitor go along, but for those that are about the page itself.
        for s in &seen[1..5] {
            assert_eq!((s.header("cookie").as_deref(), s.header("accept-language").as_deref(), s.header("host").as_deref()), (Some("c=1"), Some("de"), Some("a.test")), "{}", s.head);
            assert_eq!((s.header("if-none-match"), s.header("x-forwarded-for").as_deref()), (None, Some("127.0.0.1")), "{}", s.head);
        }
        assert!(seen.iter().all(|s| s.header("accept-encoding").as_deref() == Some("identity")));
    });
}

#[test]
fn an_include_that_cannot_be_had_leaves_a_mark_and_the_page_goes_on() {
    rt::block_on(async {
        let paths = ["/none", "/moved", "/broken", "/coded", "/large", "/cut"];
        let all: String = paths.iter().map(|path| include(path) + "|").collect();
        let quiet = format!("<!--# config errmsg=\"-\" -->{all}");
        let b = app(vec![
            ("/", html(&all)),
            ("/quiet", html(&quiet)),
            ("/moved", answer("302 Found", "location: /top\r\n", "moved")),
            ("/broken", b"HTTP/1.1 nonsense\r\n\r\n".to_vec()),
            ("/coded", answer("200 OK", "content-encoding: br\r\n", "xx")),
            ("/large", html(&"x".repeat(1025))),
            ("/cut", b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\nconnection: close\r\n\r\nhalf".to_vec()),
        ]);
        let p = start(&b, "    ssi: { max_size: 1k }\n");
        client(move || {
            assert_eq!(text(&ask(p, "/", "")), format!("{ERROR}|").repeat(paths.len()));
            assert_eq!(text(&ask(p, "/quiet", "")), "-|".repeat(paths.len()));
        })
        .await;
        let p = start(&b, "    ssi: { silent: true, max_size: 1025b }\n");
        client(move || assert_eq!(text(&ask(p, "/", "")), format!("||||{}||", "x".repeat(1025)))).await;
    });
}

/// A page that includes itself, twice: without limits that would never end.
#[test]
fn what_one_answer_may_include_is_bounded() {
    rt::block_on(async {
        let own = format!("<{}{}>", include("/"), include("/"));
        let b = app(vec![("/", html(&own)), ("/many", html(&include("/one").repeat(20))), ("/one", html("1"))]);
        let p = start(&b, "    ssi: { max_includes: 10, silent: true }\n");
        client(move || {
            let r = ask(p, "/", "");
            assert_eq!((r.status, text(&r).matches('<').count()), (200, 11));
            assert_eq!(text(&ask(p, "/many", "")), "1".repeat(10));
        })
        .await;
        assert_eq!(b.seen.borrow().len(), 11 + 11);
        // Not even with many includes it goes deeper than that.
        let once = app(vec![("/", html(&format!("<{}>", include("/"))))]);
        let p = start(&once, "    ssi: { max_includes: 1000, silent: true }\n");
        client(move || assert_eq!(text(&ask(p, "/", "")), "<<<<<<>>>>>>")).await;
    });
}

#[test]
fn slow_includes_have_one_limit_together() {
    rt::block_on(async {
        // It takes a request and never answers.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let b = app(vec![("/", html(&format!("a{0}b{0}c{0}d", include("/slow"))))]);
        let yaml = format!("sites:\n  a.test:\n    ssi: {{ timeout: 300ms }}\n    routes:\n      - {{ path: /slow, to: [\"{}\"] }}\n      - {{ to: [\"{}\"] }}\n", silent.local_addr().unwrap(), b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            let mut s = connect(p);
            let began = Instant::now();
            s.write_all(b"GET / HTTP/1.1\r\nhost: a.test\r\nconnection: close\r\n\r\n").unwrap();
            // What stands before an include does not wait for it.
            let mut got = Vec::new();
            while !got.windows(8).any(|w| w == b"\r\n1\r\na\r\n") {
                let mut some = [0; 1024];
                let n = s.read(&mut some).unwrap();
                assert!(n > 0, "{}", String::from_utf8_lossy(&got));
                got.extend_from_slice(&some[..n]);
            }
            assert!(began.elapsed() < Duration::from_millis(250), "{:?}", began.elapsed());
            s.read_to_end(&mut got).unwrap();
            assert!((Duration::from_millis(290)..Duration::from_secs(5)).contains(&began.elapsed()), "{:?}", began.elapsed());
            let got = String::from_utf8(got).unwrap();
            assert_eq!(got.matches(ERROR).count(), 3, "{got}");
            assert!(got.ends_with("0\r\n\r\n"), "the page has its end: {got}");
        })
        .await;
    });
}

/// An include has the rights of the visitor, and its rules are those of its own address.
#[test]
fn a_page_includes_nothing_that_its_visitor_may_not_open() {
    rt::block_on(async {
        let b = app(vec![("/", html(&format!("{}|{}|{}", include("/staff"), include("/hello"), include("/twice")))), ("/staff", html("secret")), ("/twice", html("2"))]);
        let p = start(
            &b,
            "    rate_limit: 2/m per ip\n    ssi: { silent: true }\n    http_request:\n      - \"deny if { path /staff } !{ req.cook(staff) 1 }\"\n      - \"return status 200 content-type text/html string hello if { path /hello }\"\n",
        );
        client(move || {
            assert_eq!(text(&ask(p, "/", "")), "|hello|2");
            // Four requests for the server were one of the client.
            assert_eq!(text(&ask(p, "/", "cookie: staff=1\r\n")), "secret|hello|2");
            assert_eq!(ask(p, "/", "").status, 429);
        })
        .await;
    });
}

#[test]
fn what_was_put_together_is_not_stored_but_its_parts_are() {
    rt::block_on(async {
        let count = std::cell::Cell::new(0);
        let b = backend(move |s| {
            count.set(count.get() + 1);
            let fields = "cache-control: max-age=60\r\n";
            match path_of(s) {
                "/" => answer("200 OK", fields, &format!("<!--# echo var=\"cookie_user\" -->{}", include("/part"))),
                "/plain" => format!("HTTP/1.1 200 OK\r\ncontent-type: text/css\r\n{fields}content-length: 2\r\n\r\nhi").into_bytes(),
                _ => answer("200 OK", fields, &format!("part {}", count.get())),
            }
        });
        let p = start(&b, "    ssi: on\n    cache: { size: 4m }\n");
        client(move || {
            assert_eq!(text(&ask(p, "/", "cookie: user=anna\r\n")), "annapart 2");
            assert_eq!(text(&ask(p, "/", "cookie: user=bert\r\n")), "bertpart 2");
            assert_eq!((text(&ask(p, "/part", "")), text(&ask(p, "/plain", "")), text(&ask(p, "/plain", ""))), ("part 2", "hi", "hi"));
        })
        .await;
        assert_eq!(b.seen.borrow().iter().map(path_of).collect::<Vec<_>>(), ["/", "/part", "/", "/plain"], "a page without commands is stored too");
    });
}

#[test]
fn only_pages_are_read() {
    rt::block_on(async {
        let command = include("/part");
        let css = format!("HTTP/1.1 200 OK\r\ncontent-type: text/css\r\ncontent-length: {}\r\netag: \"1\"\r\n\r\n{command}", command.len());
        let part = answer("206 Partial Content", "content-range: bytes 5-40/100\r\n", &command[5..]);
        let b = app(vec![("/css", css.into_bytes()), ("/off/page", html(&command)), ("/range", part), ("/part", html("part")), ("/unchanged", b"HTTP/1.1 304 Not Modified\r\netag: \"1\"\r\n\r\n".to_vec())]);
        let yaml = format!("sites:\n  a.test:\n    ssi: on\n    routes:\n      - {{ path: /off/*, to: [\"{0}\"], ssi: off }}\n      - {{ to: [\"{0}\"] }}\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            let r = ask(p, "/css", "");
            assert_eq!((text(&r), r.header("etag").as_deref(), r.header("content-length")), (command.as_str(), Some("\"1\""), Some(command.len().to_string())));
            assert_eq!(text(&ask(p, "/off/page", "")), command);
            assert_eq!(ask(p, "/unchanged", "").status, 304);
            // A part of a page would show how it is made.
            let r = ask(p, "/range", "range: bytes=5-40\r\n");
            assert!(r.status == 416 && !text(&r).contains("virtual"), "{} {}", r.status, text(&r));
        })
        .await;
    });
}

#[test]
fn it_goes_together_with_everything_else_that_changes_a_body() {
    rt::block_on(async {
        let page = format!("{}<!--# echo var=\"arg_q\" -->{}", "x".repeat(2000), include("/part"));
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(page.as_bytes()).unwrap();
        let coded = e.finish().unwrap();
        // The server compresses though it was asked not to, and the include has a string that is replaced.
        let head = format!("HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n", coded.len());
        let b = app(vec![("/?q=OLD", [head.into_bytes(), coded].concat()), ("/part", html("an OLD part <!--#include virtual=\"/part\""))]);
        let p = start(&b, "    ssi: on\n    compress: on\n    replace: [{ from: OLD, to: NEW }, { from: \"<!--#include\", to: \"<!--\" }]\n    http_response: [\"set-header x-seen yes\"]\n");
        let want = format!("{}NEWan NEW part <!-- virtual=\"/part\"", "x".repeat(2000));
        client(move || {
            let r = ask(p, "/?q=OLD", "accept-encoding: gzip\r\n");
            assert_eq!((r.header("content-encoding").as_deref(), r.header("x-seen").as_deref()), (Some("gzip"), Some("yes")));
            let mut open = String::new();
            GzDecoder::new(&r.body[..]).read_to_string(&mut open).unwrap();
            assert_eq!(open, want);
            assert_eq!(text(&ask(p, "/?q=OLD", "")), want);
            // A client of HTTP/1.0 gets no chunks.
            let mut s = connect(p);
            s.write_all(b"GET /?q=OLD HTTP/1.0\r\nhost: a.test\r\n\r\n").unwrap();
            let mut all = String::new();
            s.read_to_string(&mut all).unwrap();
            assert!(all.ends_with(&format!("\r\n\r\n{want}")), "{all:.300}");
            let mut c = h2c::Client::connect(p);
            let id = c.send("GET", "a.test", "/?q=OLD", &[], None);
            assert_eq!(String::from_utf8(c.read(id).body).unwrap(), want);
        })
        .await;
    });
}

#[test]
fn files_from_the_disk_are_pages_too() {
    let dir = std::env::temp_dir().join(format!("uniproxy-ssi-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("in")).unwrap();
    std::fs::write(dir.join("in/index.html"), format!("a{}b{}c{}", include("menu.html"), include("/app"), include("/../secret"))).unwrap();
    std::fs::write(dir.join("in/menu.html"), "[menu]").unwrap();
    std::fs::write(dir.join("in/a.txt"), include("menu.html")).unwrap();
    rt::block_on(async {
        let b = app(vec![("/app", html("[app]"))]);
        let yaml = format!("sites:\n  a.test:\n    ssi: {{ silent: true }}\n    routes:\n      - {{ path: /app, to: [\"{}\"] }}\n      - {{ files: {} }}\n", b.addr, dir.display());
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            for _ in 0..3 {
                let r = ask(p, "/in/", "");
                assert_eq!((r.status, text(&r), r.header("etag"), r.header("accept-ranges")), (200, "a[menu]b[app]c", None, None));
            }
            // Of a page there is only all: it says of no version which one it is, and it has no parts.
            for field in ["range: bytes=0-5", "range: bytes=0-0, 3-9", "if-none-match: *", "if-modified-since: Sat, 26 Dec 2099 10:00:00 GMT", "if-match: \"x\"", "if-unmodified-since: Sat, 26 Dec 1998 10:00:00 GMT"] {
                let r = ask(p, "/in/", &format!("{field}\r\n"));
                assert_eq!((r.status, text(&r), r.header("etag"), r.header("last-modified")), (200, "a[menu]b[app]c", None, None), "{field}");
            }
            let r = ask(p, "/in/a.txt", "range: bytes=0-5\r\n");
            assert_eq!((r.status, text(&r)), (206, "<!--#i"));
        })
        .await;
    });
    let _ = std::fs::remove_dir_all(&dir);
}

/// A server that knows several ranges would send parts of the page in an envelope of another type.
#[test]
fn several_parts_of_a_page_are_not_asked_for() {
    rt::block_on(async {
        let page = include("/part") + "text";
        let envelope = |inner: &str| format!("HTTP/1.1 206 Partial Content\r\ncontent-type: multipart/byteranges; boundary=b\r\ncontent-length: {}\r\n\r\n--b\r\n{inner}", inner.len() + 5).into_bytes();
        let b = backend(move |s| match (path_of(s), s.header("range")) {
            ("/part", _) => html("part"),
            // Whatever it was asked for.
            ("/always", _) => envelope(&page),
            (_, Some(range)) if range.contains(',') => envelope(&page),
            ("/film", Some(_)) => b"HTTP/1.1 206 Partial Content\r\ncontent-type: video/mp4\r\ncontent-range: bytes 0-1/9\r\ncontent-length: 2\r\n\r\nfi".to_vec(),
            _ => html(&page),
        });
        let p = start(&b, "    ssi: on\n");
        client(move || {
            for range in ["bytes=0-0, 2-9999", "bytes=0-0,2-", "bytes=0-1,"] {
                let r = ask(p, "/page", &format!("range: {range}\r\nif-range: \"1\"\r\n"));
                assert_eq!((r.status, text(&r)), (200, "parttext"), "{range}");
            }
            let r = ask(p, "/always", "");
            assert!(r.status == 416 && !text(&r).contains("include"), "{} {}", r.status, text(&r));
            assert_eq!(text(&ask(p, "/film", "range: bytes=0-1\r\n")), "fi");
        })
        .await;
        assert!(b.seen.borrow().iter().filter(|s| path_of(s) == "/page").all(|s| s.header("range").is_none() && s.header("if-range").is_none()));
    });
}

/// With one fetch for many, old answers and renewal behind the back of the client.
#[test]
fn each_visitor_gets_a_page_of_their_own_whatever_the_cache_shares() {
    rt::block_on(async {
        let fields = "cache-control: max-age=1, stale-while-revalidate=60, stale-if-error=60\r\n";
        // The page has no command at first, and so it is stored.
        let asked = std::cell::Cell::new(0);
        let b = backend(move |s| match path_of(s) {
            "/page" => {
                asked.set(asked.get() + 1);
                if asked.get() == 1 { answer("200 OK", fields, "plain") } else { answer("200 OK", fields, "for <!--# echo var=\"cookie_who\" -->") }
            }
            _ => answer("404 Not Found", "", ""),
        });
        let p = start(&b, "    ssi: on\n    cache: { size: 8m, max_object: 2m, coalesce: true, slice: 1m, stale: { while_revalidate: 60s, if_error: 60s, max: 1h } }\n");
        client(move || {
            assert_eq!(text(&ask(p, "/page", "")), "plain");
            assert_eq!(text(&ask(p, "/page", "")), "plain");
            std::thread::sleep(Duration::from_millis(2_100));
            // It is old now, and the server has another one that says who reads it.
            let visitors: Vec<_> = (0..8)
                .map(|n| {
                    std::thread::spawn(move || {
                        for _ in 0..3 {
                            let got = ask(p, "/page", &format!("cookie: who=v{n}\r\n"));
                            assert_eq!((got.status, text(&got)), (200, &format!("for v{n}")[..]));
                        }
                    })
                })
                .collect();
            visitors.into_iter().for_each(|v| v.join().unwrap());
        })
        .await;
    });
}

/// What a page is told of the request is what its server was told. An include is a request of the visitor, and goes
/// through the rules by itself.
#[test]
fn a_page_sees_the_request_as_the_rules_have_left_it() {
    rt::block_on(async {
        let names = ["http_x_role", "http_x_real", "cookie_role", "cookie_who", "uri", "request_uri", "args", "arg_role", "host", "request_method", "http_x_y"];
        let page: String = names.iter().map(|name| format!("<!--# echo var=\"{name}\" default=\"-\" -->|")).collect::<String>() + "<!--# if expr=\"$http_x_role = staff\" -->staff<!--# endif -->" + &include("part");
        let b = app(vec![("/new/page?q=1", html(&page)), ("/new/part", html("part"))]);
        let p = start(
            &b,
            "    ssi: on\n    http_request:\n      - del-header x-role\n      - add-header x-real yes\n      - \"replace-header cookie (.*)role=[a-z]*(.*) \\\\1\\\\2\"\n      - \"replace-uri ^/old/([a-z]*)([?]role=staff&q=1)?$ /new/\\\\1?q=1 if { url_param(role) -m found }\"\n      - \"replace-path ^/old/(.*) /new/\\\\1\"\n      - set-header host b.test\n",
        );
        client(move || {
            let r = ask(p, "/old/page?role=staff&q=1", "x-role: staff\r\nx_role: staff\r\nx_y: 1\r\ncookie: who=anna; role=staff\r\n");
            assert_eq!((r.status, text(&r)), (200, "-|yes|-|anna|/new/page|/new/page?q=1|q=1|-|b.test|GET|-|part"));
        })
        .await;
        let seen = b.seen.borrow();
        assert_eq!(seen.iter().map(path_of).collect::<Vec<_>>(), ["/new/page?q=1", "/new/part"]);
        assert_eq!(seen[1].head.matches("x-real").count(), 1, "the rules have run once: {}", seen[1].head);
    });
}
