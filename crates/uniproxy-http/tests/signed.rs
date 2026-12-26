//! `signed`: only links with a good signature go on, and without it.

use std::io::Write;
use std::net::SocketAddr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::hmac;

use crate::support::*;
use uniproxy_config::model::Address;
use uniproxy_http::{HttpOptions, HttpService};
use uniproxy_rt as rt;

const KEY: &str = "0123456789abcdef0123456789abcdef";
/// In the year 2100, and in 2001.
const LATER: &str = "4102444800";
const BEFORE: &str = "1000000000";

/// The signature of `text`, as the commands of the manual make it.
fn sign(key: &str, text: &str) -> String {
    URL_SAFE_NO_PAD.encode(hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes()), text.as_bytes()))
}

fn link(path: &str, end: &str) -> String {
    let mark = if path.contains('?') { '&' } else { '?' };
    format!("{path}{mark}sign={end}-{}", sign(KEY, &format!("link\n{end}\n{path}")))
}

fn ask(p: SocketAddr, path: &str, fields: &str) -> Resp {
    one(p, format!("GET {path} HTTP/1.1\r\nhost: a.test\r\n{fields}\r\n").as_bytes()).unwrap()
}

/// The paths that the server was asked for.
fn paths(b: &Backend) -> Vec<String> {
    b.seen.borrow().iter().map(|s| s.head.split(' ').nth(1).unwrap().to_owned()).collect()
}

/// A site whose block goes on with `rest`, where APP is the server.
fn setup(rest: &str) -> (Backend, SocketAddr) {
    let app = backend(|s| ok(s.head.split(' ').nth(1).unwrap()));
    let yaml = format!("sites:\n  a.test:\n{}", rest.replace("APP", &app.addr.to_string()));
    let p = proxy(&yaml, HttpOptions::default());
    (app, p)
}

#[test]
fn signatures_are_those_of_openssl() {
    assert_eq!(sign(KEY, "link\n4102444800\n/private/report.pdf"), "FGxglEdUaUcPNT4DBOi3SnHnGbnTj3PzCm_cStvtItQ");
    assert_eq!(sign(KEY, "prefix\n4102444800\n/hls/film42/"), "smnq0sWyKxX4J07NSggghQsA57o1PXy9vxlqCgzhZ_8");
}

#[test]
fn a_good_link_goes_on_without_its_signature() {
    rt::block_on(async {
        let (app, p) = setup(&format!("    to: [\"APP\"]\n    signed: {{ keys: {KEY} }}\n"));
        client(move || {
            let good = "/private/report.pdf?sign=4102444800-FGxglEdUaUcPNT4DBOi3SnHnGbnTj3PzCm_cStvtItQ";
            assert_eq!(ask(p, good, "").body, b"/private/report.pdf");
            // The signature may stand anywhere among the parameters.
            let (path, s) = ("/a%20b.jpg", "4102444800-Fu9YgL6yRCRTeWsQIjOoPp7iiOlSIxwQ2zmbIZDzNNo");
            for query in [format!("w=100&h=2&sign={s}"), format!("sign={s}&w=100&h=2"), format!("w=100&sign={s}&h=2"), format!("&w=100&&h=2&sign={s}&")] {
                assert_eq!(ask(p, &format!("{path}?{query}"), "").body, b"/a%20b.jpg?w=100&h=2", "{query}");
            }
            let head = one(p, format!("HEAD {good} HTTP/1.1\r\nhost: a.test\r\nconnection: close\r\n\r\n").as_bytes());
            assert_eq!(head.map(|r| r.status), Some(200));
        })
        .await;
        assert!(app.seen.borrow().iter().all(|s| !s.head.contains("sign=")));
    });
}

#[test]
fn any_other_link_is_refused_and_the_connection_goes_on() {
    rt::block_on(async {
        let (app, p) = setup(&format!("    to: [\"APP\"]\n    signed: {{ keys: {KEY} }}\n"));
        client(move || {
            let good = link("/a?x=1", LATER);
            let s = good.split_once("sign=").unwrap().1.to_owned();
            let other_key = format!("/a?x=1&sign={LATER}-{}", sign("another key of the same length!!", &format!("link\n{LATER}\n/a?x=1")));
            let of_prefix = format!("/a/b/c?sign={LATER}-{}", sign(KEY, &format!("prefix\n{LATER}\n/a/")));
            let bad = [
                "/a?x=1".to_owned(),
                "/a".to_owned(),
                "/a?x=1&sign=".to_owned(),
                "/a?x=1&sign".to_owned(),
                format!("/a?x=2&sign={s}"),
                format!("/a?sign={s}"),
                format!("/a?x=1&y=2&sign={s}"),
                format!("/A?x=1&sign={s}"),
                format!("/a/?x=1&sign={s}"),
                format!("//a?x=1&sign={s}"),
                format!("/%61?x=1&sign={s}"),
                format!("{good}&sign={s}"),
                format!("/a?x=1&%73ign={s}"),
                format!("/a?x=1&sign={}", s.replace(LATER, "4102444801")),
                format!("/a?x=1&sign={}", s.replace(LATER, &format!("0{LATER}"))),
                format!("/a?x=1&sign={}", s.replace(LATER, "-1")),
                format!("/a?x=1&sign={}", s.replace(LATER, "99999999999999999999999999")),
                format!("/a?x=1&sign={}", &s[..s.len() - 1]),
                format!("/a?x=1&sign={s}A"),
                format!("/a?x=1&sign={s}="),
                other_key,
                of_prefix,
            ];
            let (mut conn, mut rest) = (connect(p), Vec::new());
            for path in bad {
                conn.write_all(format!("GET {path} HTTP/1.1\r\nhost: a.test\r\n\r\n").as_bytes()).unwrap();
                assert_eq!(read_resp(&mut conn, &mut rest, false).unwrap().status, 403, "{path}");
            }
            // Only who has a good signature learns that its time is over.
            let ended = link("/a?x=1", BEFORE);
            for (path, status) in [(ended.clone(), 410), (ended.replace("x=1", "x=2"), 403), (good, 200)] {
                conn.write_all(format!("GET {path} HTTP/1.1\r\nhost: a.test\r\n\r\n").as_bytes()).unwrap();
                assert_eq!(read_resp(&mut conn, &mut rest, false).unwrap().status, status, "{path}");
            }
        })
        .await;
        assert_eq!(paths(&app), ["/a?x=1"]);
    });
}

#[test]
fn a_key_can_be_changed_while_old_links_are_about() {
    rt::block_on(async {
        let (_app, p) = setup(&format!("    to: [\"APP\"]\n    signed: {{ keys: [\"the new key of this site\", {KEY}], name: s }}\n"));
        client(move || {
            let with = |key: &str| format!("/a?s={LATER}-{}", sign(key, &format!("link\n{LATER}\n/a")));
            for (key, status) in [("the new key of this site", 200), (KEY, 200), ("the next key of this site", 403)] {
                assert_eq!(ask(p, &with(key), "").status, status, "{key}");
            }
        })
        .await;
    });
}

#[test]
fn many_links_to_one_picture_are_one_entry_of_the_cache() {
    rt::block_on(async {
        let app = backend(|_| b"HTTP/1.1 200 OK\r\ncache-control: max-age=600\r\ncontent-length: 7\r\n\r\npicture".to_vec());
        let yaml = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    cache: {{ size: 4m }}\n    signed: {{ keys: {KEY} }}\n", app.addr);
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            for i in 0..200u64 {
                let path = link("/p.jpg?w=1", &(4_102_444_800 + i).to_string());
                assert_eq!(ask(p, &path, "").body, b"picture");
            }
            // What is in the cache is not for everybody.
            assert_eq!(ask(p, "/p.jpg?w=1", "").status, 403);
            assert_eq!(ask(p, &link("/p.jpg?w=1", BEFORE), "").status, 410);
        })
        .await;
        assert_eq!(paths(&app), ["/p.jpg?w=1"]);
    });
}

#[test]
fn one_signature_in_the_path_opens_a_directory() {
    rt::block_on(async {
        let (app, p) = setup(&format!(
            "    routes:\n      - {{ path: /hls/inner/*, to: [\"APP\"], signed: {{ keys: {KEY}, place: path, prefix: 2 }}, http_request: [\"deny unless {{ req.hdr(x-staff) 1 }}\"] }}\n      \
             - {{ path: /hls/*, to: [\"APP\"], signed: {{ keys: {KEY}, place: path, prefix: 2 }} }}\n"
        ));
        client(move || {
            let token = |dir: &str| format!("{LATER}-{}", sign(KEY, &format!("prefix\n{LATER}\n{dir}")));
            let film = token("/hls/film42/");
            for name in ["index.m3u8", "seg1.ts?x=1", "low/seg1.ts", ""] {
                assert_eq!(ask(p, &format!("/hls/{film}/film42/{name}"), "").body, format!("/hls/film42/{name}").into_bytes(), "{name}");
            }
            for path in [
                "/hls/film42/index.m3u8".to_owned(),
                format!("/hls/{film}/film43/index.m3u8"),
                format!("/hls/{film}/index.m3u8"),
                format!("/hls/{film}/film42"),
                format!("/hls/{film}//film42/index.m3u8"),
                format!("/hls/film42/{film}"),
                format!("/hls/{film}/{film}/film42/index.m3u8"),
            ] {
                assert_eq!(ask(p, &path, "").status, 403, "{path}");
            }
            // What would lead away again has no meaning at all.
            assert_eq!(ask(p, &format!("/hls/{film}/film42/../film43/x"), "").status, 400);
            // The segment with the signature does not hide what the path is for: its route is the one that
            // it has without it.
            let inner = token("/hls/inner/");
            assert_eq!(ask(p, &format!("/hls/{inner}/inner/x"), "x-staff: 1\r\n").status, 403);
            assert_eq!(ask(p, &format!("/hls/inner/{inner}/x"), "").status, 403);
            assert_eq!(ask(p, &format!("/hls/inner/{inner}/x"), "x-staff: 1\r\n").status, 200);
        })
        .await;
        assert_eq!(paths(&app).last().unwrap(), "/hls/inner/x");
    });
}

#[test]
fn one_signature_in_a_cookie_opens_a_directory() {
    rt::block_on(async {
        let (app, p) = setup(&format!("    to: [\"APP\"]\n    signed: {{ keys: {KEY}, place: cookie, name: film, prefix: 2 }}\n"));
        client(move || {
            let token = |dir: &str, end: &str| format!("film={end}-{}", sign(KEY, &format!("prefix\n{end}\n{dir}")));
            let (one, other, ended) = (token("/hls/film42/", LATER), token("/hls/film43/", LATER), token("/hls/film42/", BEFORE));
            for (cookies, status) in [
                (format!("cookie: {one}\r\n"), 200),
                (format!("cookie: a=1; {one}; b=film=2\r\n"), 200),
                // One for each directory, and an old one.
                (format!("cookie: {other}; {ended}; {one}\r\n"), 200),
                (format!("cookie: {ended}\r\ncookie: {one}\r\n"), 200),
                (format!("cookie: {other}; {ended}\r\n"), 410),
                (format!("cookie: {other}\r\n"), 403),
                (format!("cookie: x{one}\r\n"), 403),
                ("cookie: film\r\n".to_owned(), 403),
                (String::new(), 403),
            ] {
                assert_eq!(ask(p, "/hls/film42/seg1.ts?x=1", &cookies).status, status, "{cookies}");
            }
        })
        .await;
        let cookies: Vec<_> = app.seen.borrow().iter().map(|s| s.header("cookie")).collect();
        assert_eq!(cookies, [None, Some("a=1; b=film=2".to_owned()), None, None], "the server does not get the signature");
    });
}

#[test]
fn a_link_can_be_for_one_address() {
    rt::block_on(async {
        let (_app, p) = setup(&format!("    to: [\"APP\"]\n    signed: {{ keys: {KEY}, client: true }}\n    http_request: [\"set-src req.hdr(x-from) if {{ req.hdr(x-from) -m found }}\"]\n"));
        client(move || {
            let mine = "/private/report.pdf?sign=4102444800-RoRKp4-zej601GeGcXcec-5xa-uiChJDxTC5pIe3fGM";
            let anybodys = "/private/report.pdf?sign=4102444800-FGxglEdUaUcPNT4DBOi3SnHnGbnTj3PzCm_cStvtItQ";
            assert_eq!(ask(p, mine, "").status, 200);
            assert_eq!(ask(p, mine, "x-from: 10.0.0.1\r\n").status, 403);
            assert_eq!(ask(p, anybodys, "").status, 403);
            let v6 = format!("/a?sign={LATER}-{}", sign(KEY, &format!("link\n{LATER}\n/a\n2001:db8::1")));
            assert_eq!(ask(p, &v6, "x-from: 2001:db8:0::1\r\n").status, 200);
        })
        .await;
    });
}

#[test]
fn links_that_were_made_for_nginx_go_on_working() {
    rt::block_on(async {
        let (app, p) = setup("    to: [\"APP\"]\n    signed: { keys: [other, secret], md5: \"{expires}{uri}{client} {key}\" }\n");
        client(move || {
            // printf '4102444800/a b.jpg127.0.0.1 secret' | openssl md5 -binary | openssl base64 | tr +/ -_ | tr -d =
            let good = "/a%20b.jpg?md5=z4kHYryT3IHK7o_Gdp-ywQ&expires=4102444800";
            assert_eq!(ask(p, good, "").body, b"/a%20b.jpg");
            assert_eq!(ask(p, &good.replace("ywQ", "ywQ=="), "").status, 200);
            // The query is not signed there, and several slashes are one.
            assert_eq!(ask(p, &format!("{}&w=1", good.replace("/a", "//a")), "").body, b"//a%20b.jpg?w=1");
            assert_eq!(ask(p, "/a%20b.jpg?md5=UfOtc9fbECvUpWoIQwCU-Q&expires=1000000000", "").status, 410);
            for bad in [
                good.replace("4800", "4801"),
                good.replace("z4k", "z4j"),
                good.replace("&expires=4102444800", ""),
                good.replace("b.jpg", "c.jpg"),
                format!("{good}&expires=4102444800"),
                "/a%20b.jpg".to_owned(),
            ] {
                assert_eq!(ask(p, &bad, "").status, 403, "{bad}");
            }
        })
        .await;
        assert!(app.seen.borrow().iter().all(|s| !s.head.contains("md5=")));
    });
}

#[test]
fn it_is_asked_for_where_it_is_configured_and_once() {
    rt::block_on(async {
        let service = backend(|_| ok(""));
        let app = backend(|s| ok(s.head.split(' ').nth(1).unwrap()));
        let yaml = format!(
            "sites:\n  a.test:\n    signed: {{ keys: {KEY} }}\n    routes:\n      - {{ path: /open/*, to: [\"{app}\"], signed: off }}\n      \
             - {{ path: /asks/*, to: [\"{app}\"], forward_auth: {{ route: sso }}, http_request: [\"wait-for-body time 1s\", \"set-path /set%[path]\"] }}\n      - {{ to: [\"{app}\"] }}\n  \
             b.test:\n    routes:\n      - {{ path: /shop/*, use_route: shop }}\n      - {{ name: sso, to: [\"{}\"] }}\n      - {{ name: shop, path: /none, to: [\"{app}\"], signed: {{ keys: {KEY} }} }}\n",
            service.addr,
            app = app.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            assert_eq!(ask(p, "/open/a?sign=x", "").body, b"/open/a?sign=x");
            assert_eq!(ask(p, "/open", "").status, 200);
            assert_eq!(ask(p, "/openly", "").status, 403);
            // The request is decided again after each wait; its signature is gone by then.
            let post = format!("POST {} HTTP/1.1\r\nhost: a.test\r\ncontent-length: 2\r\n\r\nhi", link("/asks/a?x=1", LATER));
            assert_eq!(one(p, post.as_bytes()).unwrap().body, b"/set/asks/a?x=1");
            assert_eq!(ask(p, "/asks/a?x=1", "").status, 403);
            // The route that is used says what it needs, whoever sends the request there.
            let to_shop = |path: &str| one(p, format!("GET {path} HTTP/1.1\r\nhost: b.test\r\n\r\n").as_bytes()).unwrap().status;
            assert_eq!((to_shop("/shop/a"), to_shop(&link("/shop/a", LATER))), (403, 200));
        })
        .await;
        let asked = service.seen.borrow();
        assert_eq!(asked.len(), 1, "nobody is asked about a bad link");
        assert_eq!(asked[0].header("x-forwarded-uri").as_deref(), Some("/asks/a?x=1"));
    });
}

#[test]
fn files_are_found_without_the_signature() {
    let dir = std::env::temp_dir().join(format!("uniproxy-signed-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("hls/film42")).unwrap();
    std::fs::write(dir.join("hls/film42/a.ts"), "segment").unwrap();
    std::fs::write(dir.join("link.key"), format!("{KEY}\n")).unwrap();
    std::fs::write(dir.join("short.key"), "short\n").unwrap();
    let yaml = |key: &str| format!("sites:\n  a.test:\n    files: {}\n    signed: {{ keys: \"file:{key}\", place: path, prefix: 2 }}\n", dir.display());
    let opts = || HttpOptions { config_dir: Some(dir.clone()), ..HttpOptions::default() };
    rt::block_on(async {
        let p = proxy(&yaml("link.key"), opts());
        client(move || {
            let film = format!("{LATER}-{}", sign(KEY, &format!("prefix\n{LATER}\n/hls/film42/")));
            for _ in 0..3 {
                assert_eq!(ask(p, &format!("/hls/{film}/film42/a.ts"), "").body, b"segment");
            }
            assert_eq!(ask(p, "/hls/film42/a.ts", "").status, 403);
        })
        .await;
        // What may stand only at the beginning of a path is found behind a signature too, and nothing else is.
        std::fs::create_dir_all(dir.join(".well-known")).unwrap();
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        std::fs::write(dir.join(".well-known/a.txt"), "known").unwrap();
        std::fs::write(dir.join(".git/config"), "secret").unwrap();
        let p = proxy(&yaml("link.key").replace("prefix: 2", "prefix: 1"), opts());
        client(move || {
            let of = |first: &str| format!("{LATER}-{}", sign(KEY, &format!("prefix\n{LATER}\n/{first}/")));
            let (known, git) = (of(".well-known"), of(".git"));
            let status = |path: String| ask(p, &path, "").status;
            assert_eq!(ask(p, &format!("/{known}/.well-known/a.txt"), "").body, b"known");
            assert_eq!(ask(p, &format!("/.well-known/{known}/a.txt"), "").body, b"known");
            assert_eq!(status(format!("/{git}/.git/config")), 404);
            // The client is sent to the one spelling, and keeps its signature.
            let r = ask(p, &format!("/hls//{}/film42/a.ts", of("hls")), "");
            assert_eq!((r.status, r.header("location"), r.header("cache-control").as_deref()), (308, Some(format!("/hls/{}/film42/a.ts", of("hls"))), Some("no-store")));
        })
        .await;
        // So it does on the way to a directory. Nobody keeps that address longer than the signature is good.
        let by_query = yaml("link.key").replace("place: path, prefix: 2", "prefix: 1").replace(&format!("files: {}", dir.display()), &format!("files: {{ root: {}, listing: true }}", dir.display()));
        let p = proxy(&by_query, opts());
        client(move || {
            let sign = format!("sign={LATER}-{}", sign(KEY, &format!("prefix\n{LATER}\n/hls/")));
            let r = ask(p, &format!("/hls/film42?{sign}"), "");
            assert_eq!((r.status, r.header("location"), r.header("cache-control").as_deref()), (308, Some(format!("/hls/film42/?{sign}")), Some("no-store")));
        })
        .await;
        let p = proxy(&format!("sites:\n  a.test:\n    files: {{ root: {}, listing: true }}\n", dir.display()), opts());
        client(move || {
            let r = ask(p, "/hls/film42", "");
            assert_eq!((r.status, r.header("location").as_deref(), r.header("cache-control")), (308, Some("/hls/film42/"), None));
        })
        .await;
    });
    for (key, why) in [("no.key", "No such file"), ("short.key", "короче 16")] {
        let config = uniproxy_config::from_yaml(&yaml(key), "t.yaml").unwrap();
        let built = HttpService::build(&config, opts(), |a| if let Address::Ip(a) = a { Ok(*a) } else { Err(String::new()) });
        let error = built.err().unwrap();
        assert!(error.contains("t.yaml:4:") && error.contains(why) && error.contains(key) && !error.contains("short\n"), "{error}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
