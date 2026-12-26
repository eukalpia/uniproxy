//! `header`, `request_header`, `header_up`, `header_down`.

use crate::support::*;

#[test]
fn a_field_that_is_written_at_once_stands_beside_that_of_the_server() {
    let a = server("a", "200 OK", "X-Kind: server\r\nCache-Control: no-store\r\nContent-Type: text/css\r\n");
    let p = Proxy::of(&site(&format!("\theader {{\n\t\tX-Kind ours\n\t\tCache-Control \"max-age=60\"\n\t\tContent-Type text/plain\n\t}}\n\treverse_proxy {a}")));
    let r = p.get("/");
    let mut kinds = r.all("x-kind");
    kinds.sort();
    assert_eq!(kinds, ["ours", "server"]);
    // What a server forbids to keep stays forbidden.
    assert!(r.all("cache-control").contains(&"no-store".to_owned()), "{}", r.head);
    // Of these there is one, and the server knows better.
    assert_eq!(r.all("content-type"), ["text/css"]);
}

#[test]
fn a_deferred_field_takes_the_place_of_that_of_the_server() {
    let a = server("a", "200 OK", "X-Kind: server\r\nServer: nginx\r\nX-Powered-By: x\r\nX-Powered-For: y\r\n");
    for lines in ["\theader >X-Kind ours\n\theader -Server\n\theader -X-Powered-*", "\theader {\n\t\tX-Kind ours\n\t\t-Server\n\t\t-X-Powered-*\n\t}", "\theader {\n\t\tdefer\n\t\tX-Kind ours\n\t}\n\theader -Server\n\theader -X-Powered-*"] {
        let r = Proxy::of(&site(&format!("{lines}\n\treverse_proxy {a}"))).get("/");
        assert_eq!(r.all("x-kind"), ["ours"], "{lines}");
        assert_eq!((r.header("server"), r.header("x-powered-by"), r.header("x-powered-for")), (None, None, None), "{lines}");
    }
}

#[test]
fn of_deferred_blocks_the_first_has_the_last_word_and_of_the_others_the_last() {
    let a = server("a", "200 OK", "");
    let r = Proxy::of(&site(&format!("\theader >X-A first\n\theader >X-A second\n\theader X-B first\n\theader X-B second\n\treverse_proxy {a}"))).get("/");
    assert_eq!((r.all("x-a"), r.all("x-b")), (vec!["first".to_owned()], vec!["second".to_owned()]));
}

#[test]
fn a_default_is_for_an_answer_without_the_field() {
    let (a, b) = (server("a", "200 OK", "X-A: server\r\n"), server("b", "200 OK", ""));
    let p = Proxy::of(&site(&format!("\theader ?X-A ours\n\thandle /a {{\n\t\treverse_proxy {a}\n\t}}\n\treverse_proxy {b}")));
    assert_eq!(p.get("/a").all("x-a"), ["server"]);
    assert_eq!(p.get("/b").all("x-a"), ["ours"]);
}

#[test]
fn an_inner_block_writes_over_the_outer_one() {
    let a = server("a", "200 OK", "");
    let p = Proxy::of(&site(&format!("\theader X-A outer\n\theader >X-B outer\n\thandle /in/* {{\n\t\theader X-A inner\n\t\theader >X-B inner\n\t\treverse_proxy {a}\n\t}}\n\thandle /gone/* {{\n\t\theader -X-A\n\t\treverse_proxy {a}\n\t}}\n\treverse_proxy {a}")));
    let r = p.get("/in/x");
    // (What waits is written from the inside to the outside.)
    assert_eq!((r.all("x-a"), r.all("x-b")), (vec!["inner".to_owned()], vec!["outer".to_owned()]));
    assert_eq!(p.get("/x").all("x-a"), ["outer"]);
    assert_eq!(p.get("/gone/x").all("x-a"), Vec::<String>::new());
}

#[test]
fn matchers_of_headers_see_the_request_as_it_came() {
    let a = server("a", "200 OK", "");
    let p = Proxy::of(&site(&format!("\t@x path /x/*\n\t@m header X-Ask yes\n\theader @x X-A 1\n\theader @m X-B 1\n\theader /y/* X-C 1\n\trequest_header -X-Ask\n\turi strip_prefix /x\n\treverse_proxy {a}")));
    let r = p.ask("GET /x/1", "X-Ask: yes\r\n");
    assert_eq!((r.header("x-a").as_deref(), r.header("x-b").as_deref(), r.header("x-c")), (Some("1"), Some("1"), None));
    assert_eq!((r.target(), r.got("x-ask")), ("/1", None));
    assert_eq!(p.get("/y/1").header("x-c").as_deref(), Some("1"));
}

#[test]
fn a_condition_on_the_answer() {
    let (a, b) = (server("a", "200 OK", ""), server("b", "404 Not Found", "X-Has: 1\r\n"));
    let p = Proxy::of(&site(&format!("\theader {{\n\t\tX-Good 1\n\t\tmatch status 2xx 304\n\t}}\n\theader {{\n\t\tX-Bad 1\n\t\tmatch {{\n\t\t\tstatus 404\n\t\t\theader X-Has\n\t\t}}\n\t}}\n\treverse_proxy /b {b}\n\treverse_proxy {a}")));
    let (good, bad) = (p.get("/a"), p.get("/b"));
    assert_eq!((good.header("x-good").is_some(), good.header("x-bad").is_some()), (true, false));
    assert_eq!((bad.header("x-good").is_some(), bad.header("x-bad").is_some()), (false, true));
}

#[test]
fn what_is_found_is_replaced_and_the_rest_stays() {
    let a = server("a", "302 Found", "Location: http://a.test/http/x\r\nSet-Cookie: s=1\r\n");
    let p = Proxy::of(&site(&format!("\theader >Location ^http:// https://\n\theader >Set-Cookie (.*) \"$1; SameSite=None\"\n\trequest_header X-V \"v(\\d)\" \"w$1${{1}}\"\n\treverse_proxy {a}")));
    let r = p.ask("GET /", "X-V: a v7 b\r\n");
    assert_eq!(r.header("location").as_deref(), Some("https://a.test/http/x"));
    assert_eq!(r.header("set-cookie").as_deref(), Some("s=1; SameSite=None"));
    assert_eq!(r.got("x-v").as_deref(), Some("a w77 b"));
}

#[test]
fn a_replacement_that_does_nothing_in_caddy_is_told_of() {
    warned(&site("\theader Location http:// https://\n\treverse_proxy 127.0.0.1:1"), 2, "ничего не меняет");
}

#[test]
fn headers_of_the_request() {
    let a = server("a", "200 OK", "X-Down: 1\r\nX-Gone: 1\r\n");
    let p = Proxy::of(&site(&format!(
        "\trequest_header X-Set \"a b\"\n\trequest_header +X-Add 2\n\trequest_header -X-Sec-*\n\treverse_proxy {a} {{\n\t\theader_up X-Real-IP {{remote_host}}\n\t\theader_up X-Method {{method}}-{{host}}\n\t\theader_up -X-Up\n\t\theader_down X-Down 2\n\t\theader_down -X-Gone\n\t\theader_down +X-More 1\n\t}}"
    )));
    let r = p.ask("GET /", "X-Set: old\r\nX-Add: 1\r\nX-Sec-A: 1\r\nX-Up: 1\r\n");
    assert_eq!((r.got("x-set").as_deref(), r.got("x-sec-a"), r.got("x-up")), (Some("a b"), None, None));
    assert_eq!(r.body.matches("x-add").count() + r.body.matches("X-Add").count(), 2);
    assert_eq!((r.got("x-real-ip").as_deref(), r.got("x-method").as_deref()), (Some("127.0.0.1"), Some("GET-a.test")));
    assert_eq!((r.all("x-down"), r.header("x-gone"), r.header("x-more").as_deref()), (vec!["2".to_owned()], None, Some("1")));
}

#[test]
fn who_the_client_is_comes_from_the_proxy_and_not_from_the_client() {
    let a = server("a", "200 OK", "");
    let r = Proxy::of(&site(&format!("\treverse_proxy {a}"))).ask("GET /", "X-Forwarded-For: 1.2.3.4\r\nX-Forwarded-Proto: https\r\n");
    assert_eq!((r.got("x-forwarded-for").as_deref(), r.got("x-forwarded-proto").as_deref(), r.got("x-forwarded-host").as_deref()), (Some("127.0.0.1"), Some("http"), Some("a.test")));
    let r = Proxy::of(&site(&format!("\treverse_proxy {a} {{\n\t\theader_up -X-Forwarded-For\n\t\theader_up Host inner.test\n\t}}"))).get("/");
    assert_eq!((r.got("x-forwarded-for"), r.got("host").as_deref(), r.got("x-forwarded-host").as_deref()), (None, Some("inner.test"), Some("a.test")));
}

#[test]
fn answers_of_the_proxy_have_the_headers_too() {
    let p = Proxy::of(&site("\theader X-A 1\n\theader Content-Type text/html\n\theader Cache-Control no-store\n\trespond /a <b>a</b>\n\tredir /r /x\n\trespond end 404"));
    let r = p.get("/a");
    assert_eq!((r.all("x-a"), r.all("content-type"), r.all("cache-control")), (vec!["1".to_owned()], vec!["text/html".to_owned()], vec!["no-store".to_owned()]));
    let r = p.get("/r");
    assert_eq!((r.status, r.header("location").as_deref(), r.header("x-a").as_deref()), (302, Some("/x"), Some("1")));
    let r = p.get("/z");
    assert_eq!((r.status, r.body.as_str(), r.all("cache-control")), (404, "end", vec!["no-store".to_owned()]));
}

#[test]
fn answers_to_some_requests_have_the_headers_for_them() {
    let a = server("a", "200 OK", "");
    let p = Proxy::of(&site(&format!("\theader /x* Cache-Control no-store\n\theader /y* Cache-Control max-age=1\n\tredir /x /z 301\n\trespond /y y\n\thandle_path /in/* {{\n\t\theader Cache-Control private\n\t\theader X-In 1\n\t\trespond /y inner\n\t\thandle /z {{\n\t\t\trespond z\n\t\t}}\n\t\treverse_proxy {a}\n\t}}\n\treverse_proxy {a}")));
    assert_eq!(p.get("/x").all("cache-control"), ["no-store"], "{}", p.yaml);
    assert_eq!(p.get("/y").all("cache-control"), ["max-age=1"]);
    assert_eq!(p.get("/other").all("cache-control"), Vec::<String>::new());
    for (path, body) in [("/in/y", "inner"), ("/in/z", "z"), ("/in/q", "a")] {
        let r = p.get(path);
        assert_eq!((r.by(), r.all("cache-control"), r.all("x-in")), (body, vec!["private".to_owned()], vec!["1".to_owned()]), "{path}\n{}", p.yaml);
    }
}

#[test]
fn an_error_of_the_proxy_is_not_to_be_kept() {
    // Nobody listens there.
    let p = Proxy::of(&site("\theader Cache-Control \"max-age=600\"\n\theader X-A 1\n\treverse_proxy 127.0.0.1:1"));
    let r = p.get("/");
    assert!(matches!(r.status, 502 | 503), "{}", r.head);
    assert_eq!(r.header("x-a").as_deref(), Some("1"));
    assert!(!r.all("cache-control").contains(&"max-age=600".to_owned()), "{}", r.head);
}

#[test]
fn values_of_the_request_in_a_header_of_the_answer() {
    let a = server("a", "200 OK", "");
    let p = Proxy::of(&site(&format!("\theader Access-Control-Allow-Origin {{header.Origin}}\n\theader X-Path \"{{path}}, {{query.q}} 100%\"\n\turi strip_prefix /a\n\treverse_proxy {a}")));
    let r = p.ask("GET /a/b?q=x%20y", "Origin: https://o.test\r\n");
    assert_eq!((r.header("access-control-allow-origin").as_deref(), r.header("x-path").as_deref()), (Some("https://o.test"), Some("/a/b, x y 100%")));
}

#[test]
fn fields_that_frame_a_message_are_not_written() {
    warned(&site("\theader Content-Length 5\n\trespond a"), 2, "пишет сам прокси");
    warned(&site("\trequest_header Connection close\n\trespond a"), 2, "пишет сам прокси");
    refused(&site("\theader \"X A\" 1\n\trespond a"), 2, "имя заголовка");
    refused(&site("\theader X-A 1 2 3\n\trespond a"), 2, "лишние слова");
}
