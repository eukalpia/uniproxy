//! Routes to FastCGI applications (configuration.txt 10).

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::support;

use support::fcgi::{App, Got, answer, app, begin, end, rec, record, stdout};
use support::h2c::Client;
use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

const GET: &str = "GET /index.php HTTP/1.1\r\nHost: a.test\r\n\r\n";

/// A site whose servers are `apps`, with `more` in the application's block and `rest` in the
/// site's.
fn site(apps: &[SocketAddr], more: &str, rest: &str) -> String {
    let to: Vec<String> = apps.iter().map(|a| format!("\"{a}\"")).collect();
    format!("sites:\n  a.test:\n    to: [{}]\n    fastcgi:\n      docroot: /srv/www\n{more}{rest}", to.join(", "))
}

/// Runs `talk` with a proxy for `yaml`.
fn with<T: Send + 'static>(yaml: String, talk: impl FnOnce(SocketAddr) -> T + Send + 'static) -> T {
    rt::block_on(async move {
        let p = proxy(&yaml, HttpOptions::default());
        client(move || talk(p)).await
    })
}

/// The answers to `requests`, sent one after another on one connection.
fn ask(yaml: String, requests: &[&str]) -> Vec<Resp> {
    let requests: Vec<String> = requests.iter().map(|r| r.to_string()).collect();
    with(yaml, move |p| {
        let (mut s, mut pending) = (connect(p), Vec::new());
        let mut answers = Vec::new();
        for r in requests {
            s.write_all(r.as_bytes()).unwrap();
            answers.push(read_resp(&mut s, &mut pending, r.starts_with("HEAD ")).expect("an answer"));
        }
        answers
    })
}

/// What `a` is given for one request.
fn given(more: &str, rest: &str, request: &str) -> Got {
    let a = app(|_| answer("\r\n"));
    let r = ask(site(&[a.addr], more, rest), &[request]);
    assert_eq!(r[0].status, 200, "{}", r[0].head);
    a.last()
}

fn hello() -> App {
    app(|_| answer("Content-Type: text/plain\r\n\r\nhello"))
}

#[test]
fn a_request_becomes_parameters_and_the_answer_http() {
    let a = app(|_| answer("Status: 201 Made\r\nX-App: yes\r\nConnection: close, X-App\r\nTransfer-Encoding: x\r\n\r\nhello"));
    let r = ask(site(&[a.addr], "", ""), &["GET /dir/a%20b.php?x=%31&y HTTP/1.1\r\nHost: a.test:8080\r\nUser-Agent: t\r\n\r\n"]);
    assert_eq!((r[0].status, r[0].body.as_slice()), (201, &b"hello"[..]));
    assert!(r[0].head.starts_with("HTTP/1.1 201 Made\r\n"), "{}", r[0].head);
    assert_eq!(r[0].header("x-app").as_deref(), Some("yes"));
    assert_eq!(r[0].header("connection"), None);
    assert_eq!(r[0].header("transfer-encoding").as_deref(), Some("chunked"));
    assert!(r[0].header("date").is_some_and(|d| d.ends_with(" GMT")), "{}", r[0].head);
    let got = a.last();
    for (name, value) in [
        ("GATEWAY_INTERFACE", "CGI/1.1"),
        ("REQUEST_METHOD", "GET"),
        ("REQUEST_URI", "/dir/a%20b.php?x=%31&y"),
        ("QUERY_STRING", "x=%31&y"),
        ("DOCUMENT_ROOT", "/srv/www"),
        ("SCRIPT_NAME", "/dir/a b.php"),
        ("SCRIPT_FILENAME", "/srv/www/dir/a b.php"),
        ("SERVER_NAME", "a.test"),
        ("SERVER_PROTOCOL", "HTTP/1.1"),
        ("REMOTE_ADDR", "127.0.0.1"),
        ("CONTENT_LENGTH", "0"),
        ("HTTP_HOST", "a.test:8080"),
        ("HTTP_USER_AGENT", "t"),
        ("HTTP_X_FORWARDED_FOR", "127.0.0.1"),
        ("HTTPS", ""),
        ("REMOTE_USER", ""),
    ] {
        assert_eq!(got.get(name), value, "{name}");
    }
}

#[test]
fn connections_carry_one_request_after_another() {
    let a = hello();
    assert!(ask(site(&[a.addr], "", ""), &[GET, GET, GET]).iter().all(|r| r.body == b"hello"));
    assert_eq!((a.connections(), a.last().keep_conn), (1, true));
    // A length of its own, and answers without a body.
    let a = app(|got| match got.get("SCRIPT_NAME") {
        "/204" => answer("Status: 204\r\n\r\n"),
        _ => answer("Content-Length: 5\r\n\r\nhello"),
    });
    let r = ask(site(&[a.addr], "", ""), &[GET, "HEAD /x HTTP/1.1\r\nHost: a.test\r\n\r\n", "GET /204 HTTP/1.1\r\nHost: a.test\r\n\r\n", GET]);
    assert_eq!(r.iter().map(|r| (r.status, r.body.len())).collect::<Vec<_>>(), [(200, 5), (200, 0), (204, 0), (200, 5)]);
    assert_eq!(r[1].header("content-length").as_deref(), Some("5"));
    assert_eq!(a.connections(), 1);
}

#[test]
fn without_keep_conn_every_request_has_its_own_connection() {
    let a = hello();
    ask(site(&[a.addr], "      keep_conn: false\n", ""), &[GET, GET]);
    assert_eq!((a.connections(), a.last().keep_conn), (2, false));
}

/// Bytes that belong to no request make a connection useless for the next one.
#[test]
fn a_connection_with_something_left_on_it_is_not_used_again() {
    let a = app(|_| [answer("\r\nhello"), stdout(b"Status: 500\r\n\r\nof whom?"), end(0)].concat());
    let r = ask(site(&[a.addr], "", ""), &[GET, GET]);
    assert!(r.iter().all(|r| r.status == 200 && r.body == b"hello"));
    assert_eq!(a.connections(), 2);
}

#[test]
fn a_body_arrives_with_its_length() {
    let a = app(|got| answer(&format!("\r\n{}", got.body.len())));
    let big = "x".repeat(300_000);
    let r = ask(
        site(&[a.addr], "", ""),
        &[
            "POST /a HTTP/1.1\r\nHost: a.test\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello",
            &format!("POST /a HTTP/1.1\r\nHost: a.test\r\nContent-Length: {}\r\n\r\n{big}", big.len()),
            "POST /a HTTP/1.1\r\nHost: a.test\r\nContent-Length: 0\r\n\r\n",
        ],
    );
    assert_eq!(r.iter().map(|r| r.body.as_slice()).collect::<Vec<_>>(), [&b"5"[..], b"300000", b"0"]);
    let got = a.got.lock().unwrap();
    assert_eq!(got.iter().map(|g| g.get("CONTENT_LENGTH")).collect::<Vec<_>>(), ["5", "300000", "0"]);
    assert_eq!((got[0].get("CONTENT_TYPE"), got[0].body.as_slice()), ("text/plain", &b"hello"[..]));
    assert!(got[1].body.iter().all(|&b| b == b'x'));
}

/// PHP reads as much as CONTENT_LENGTH says: a body without its size would be lost silently.
#[test]
fn a_chunked_body_gets_a_length_or_is_refused() {
    let a = app(|got| answer(&format!("\r\n{}", String::from_utf8_lossy(&got.body))));
    // (A rule that is content with less must not hide that the rest is missing.)
    let yaml = site(&[a.addr], "", "    http_request: [\"wait-for-body time 5s at-least 2\"]\n");
    let (small, big) = with(yaml, |p| {
        let mut s = connect(p);
        let mut part = |bytes: &[u8]| {
            s.write_all(bytes).unwrap();
            std::thread::sleep(Duration::from_millis(30));
        };
        part(b"POST /a HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n");
        part(b"3\r\nhel\r\n");
        part(b"2\r\nlo\r\n0\r\n\r\n");
        let small = read_resp(&mut s, &mut Vec::new(), false).unwrap();
        let big = format!("POST /a HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n9c40\r\n{}\r\n0\r\n\r\n", "x".repeat(40_000));
        (small, one(p, big.as_bytes()).unwrap())
    });
    assert_eq!((small.status, small.body.as_slice()), (200, &b"hello"[..]));
    assert_eq!(a.last().get("CONTENT_LENGTH"), "5");
    assert_eq!(big.status, 411);
    assert_eq!(a.got.lock().unwrap().len(), 1, "the application saw nothing of the other");
}

#[test]
fn a_client_that_waits_for_100_continue_gets_it() {
    let a = app(|got| answer(&format!("\r\n{}", String::from_utf8_lossy(&got.body))));
    let r = with(site(&[a.addr], "", ""), |p| {
        let mut s = connect(p);
        s.write_all(b"POST /a HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n").unwrap();
        let mut interim = [0; 25];
        s.read_exact(&mut interim).unwrap();
        assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
        s.write_all(b"hello").unwrap();
        read_resp(&mut s, &mut Vec::new(), false).unwrap()
    });
    assert_eq!((r.status, r.body.as_slice()), (200, &b"hello"[..]));
    assert_eq!(a.last().get("HTTP_EXPECT"), "", "it has been answered");
}

#[test]
fn the_script_the_path_info_and_the_index() {
    let php = "      index: index.php\n      path_info: '^(/.+\\.php)(/.*)?$'\n";
    let parts = |path: &str| {
        let got = given(php, "", &format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n"));
        ["SCRIPT_NAME", "PATH_INFO", "PATH_TRANSLATED", "SCRIPT_FILENAME"].map(|n| got.get(n).to_string())
    };
    assert_eq!(parts("/a.php/x/y?z"), ["/a.php", "/x/y", "/srv/www/x/y", "/srv/www/a.php"]);
    assert_eq!(parts("/a.php"), ["/a.php", "", "", "/srv/www/a.php"]);
    assert_eq!(parts("/blog/"), ["/blog/index.php", "", "", "/srv/www/blog/index.php"]);
    assert_eq!(parts("/%D0%B6.php/%FF"), ["/ж.php", "/\u{fffd}", "/srv/www/\u{fffd}", "/srv/www/ж.php"]);
}

#[test]
fn parameters_and_headers_of_the_configuration() {
    let more = "      acls:\n        debug: hdr(x-debug) -m found\n      pass_header:\n        - { name: Authorization, if: debug }\n      set_param:\n        - { name: REDIRECT_STATUS, value: \"200\" }\n        - { name: SCRIPT_FILENAME, value: \"/front%[path]\", if: debug }\n        - { name: LEVEL, value: \"%[req.hdr(x-level)]\" }\n        - { name: PLAIN, value: \"1\", unless: \"{ ssl_fc }\" }\n";
    let rest = "    http_request:\n      - \"set-path /new\"\n      - \"set-header X-Level %[src]\"\n";
    let request = |fields: &str| format!("GET /old HTTP/1.1\r\nHost: a.test\r\nAuthorization: Bearer x\r\n{fields}\r\n");
    let got = given(more, rest, &request("X-Debug: 1\r\n"));
    assert_eq!(got.get("REDIRECT_STATUS"), "200");
    assert_eq!(got.get("SCRIPT_FILENAME"), "/front/new", "the request as the rules left it");
    assert_eq!((got.get("SCRIPT_NAME"), got.get("LEVEL"), got.get("PLAIN")), ("/new", "127.0.0.1", "1"));
    assert_eq!(got.get("HTTP_AUTHORIZATION"), "Bearer x");
    let got = given(more, rest, &request(""));
    assert_eq!((got.get("SCRIPT_FILENAME"), got.get("HTTP_AUTHORIZATION")), ("/srv/www/new", ""));
}

/// The application decides by the address whom it trusts.
#[test]
fn an_application_hears_of_the_client_that_the_rules_name() {
    let more = "      set_param:\n        - { name: SEEN, value: \"%[src]\" }\n";
    let rest = "    http_request:\n      - \"set-src req.hdr(x-real-ip)\"\n      - \"set-dst-port int(8443)\"\n";
    let got = given(more, rest, "GET / HTTP/1.1\r\nHost: a.test\r\nX-Real-IP: 9.8.7.6\r\n\r\n");
    assert_eq!((got.get("REMOTE_ADDR"), got.get("SEEN"), got.get("SERVER_PORT")), ("9.8.7.6", "9.8.7.6", "8443"));
}

/// The name that a client gives is not a user until its password was right.
#[test]
fn the_user_is_one_whose_password_was_checked() {
    let a = hello();
    let yaml = format!(
        "userlists:\n  staff:\n    bob: {{ insecure_password: pw }}\n{}",
        site(&[a.addr], "", "    http_request:\n      - \"auth realm Staff if { path_beg /private } !{ http_auth(staff) }\"\n")
    );
    let request = |path: &str, creds: &str| format!("GET {path} HTTP/1.1\r\nHost: a.test\r\nAuthorization: Basic {creds}\r\n\r\n");
    let (bob, wrong) = ("Ym9iOnB3", "Ym9iOng=");
    ask(yaml, &[&request("/private", bob), &request("/", wrong)]);
    let got = a.got.lock().unwrap();
    assert_eq!((got[0].get("REMOTE_USER"), got[0].get("AUTH_TYPE")), ("bob", "Basic"));
    assert_eq!((got[1].get("REMOTE_USER"), got[1].get("AUTH_TYPE")), ("", ""));
}

#[test]
fn what_an_application_could_misread_does_not_get_there() {
    let request = "GET / HTTP/1.1\r\nHost: a.test\r\nX_Real-IP: 6.6.6.6\r\nProxy: evil\r\nContent_Length: 9\r\n\r\n";
    let got = given("", "", request);
    assert_eq!((got.get("HTTP_X_REAL_IP"), got.get("HTTP_PROXY"), got.get("HTTP_CONTENT_LENGTH")), ("", "", ""));
    let got = given("", "    options: { restrict_req_hdr_names: preserve }\n", request);
    assert_eq!((got.get("HTTP_X_REAL_IP"), got.get("HTTP_PROXY"), got.get("HTTP_CONTENT_LENGTH")), ("6.6.6.6", "", ""));
    let a = hello();
    let paths = ["/a%0ab", "/a%00.php", "/%2e%2e/etc/passwd", "/a/..%2fb"];
    for path in paths {
        let r = ask(site(&[a.addr], "", ""), &[&format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n")]);
        assert_eq!(r[0].status, 400, "{path}");
    }
    let bad_override = "      set_param:\n        - { name: SCRIPT_NAME, value: \"%[req.hdr(x-script)]\" }\n";
    let r = ask(site(&[a.addr], bad_override, ""), &["GET / HTTP/1.1\r\nHost: a.test\r\nX-Script: /a/../etc/passwd\r\n\r\n"]);
    assert_eq!(r[0].status, 400);
    assert_eq!(a.connections(), 0);
}

#[test]
fn an_offer_to_change_the_protocol_is_not_taken_up() {
    let got = given("", "", "GET / HTTP/1.1\r\nHost: a.test\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n");
    assert_eq!((got.get("REQUEST_METHOD"), got.get("HTTP_UPGRADE")), ("GET", ""));
}

#[test]
fn a_request_that_the_application_has_no_room_for_goes_out_again() {
    let first = AtomicUsize::new(0);
    let a = app(move |_| match first.fetch_add(1, Ordering::SeqCst) {
        0 | 1 => end(2),
        _ => answer("\r\nhello"),
    });
    let post = "POST /a HTTP/1.1\r\nHost: a.test\r\nContent-Length: 2\r\n\r\nhi";
    let r = ask(site(&[a.addr], "", ""), &[post]);
    assert_eq!((r[0].status, r[0].body.as_slice()), (200, &b"hello"[..]));
    let full = app(|_| end(2));
    assert_eq!(ask(site(&[full.addr], "", ""), &[GET])[0].status, 503);
}

#[test]
fn an_answer_that_is_none_is_a_bad_gateway() {
    for bytes in [
        Vec::new(),
        end(0),
        end(3),
        stdout(b"Content-Type: x\r\n\r\n")[..12].to_vec(),
        answer("no head at all"),
        answer("Status: 101 Switching Protocols\r\nUpgrade: x\r\n\r\n"),
        answer("Content-Length: 1\r\nContent-Length: 2\r\n\r\nab"),
        b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(),
        rec(4, b""),
    ] {
        let shown = String::from_utf8_lossy(&bytes).into_owned();
        let a = app(move |_| bytes.clone());
        assert_eq!(ask(site(&[a.addr], "", ""), &[GET])[0].status, 502, "{shown:?}");
    }
}

/// The client must be able to tell a part from the whole.
#[test]
fn an_answer_that_breaks_off_is_not_ended_properly() {
    for head in ["\r\n", "Content-Length: 100\r\n\r\n"] {
        for ending in [Vec::new(), end(1), if head.len() > 2 { end(0) } else { Vec::new() }] {
            let bytes = [stdout(format!("{head}half").as_bytes()), ending].concat();
            let a = app(move |_| bytes.clone());
            let all = with(site(&[a.addr], "", ""), |p| {
                let mut s = connect(p);
                s.write_all(GET.as_bytes()).unwrap();
                let mut all = Vec::new();
                let _ = s.read_to_end(&mut all);
                String::from_utf8_lossy(&all).into_owned()
            });
            let told = all.starts_with("HTTP/1.1 502 ") || all.ends_with("half") || all.ends_with("half\r\n");
            assert!(told, "{all}");
        }
    }
}

/// Some applications close the connection after the end of STDOUT and never say END_REQUEST.
#[test]
fn the_end_of_stdout_is_enough() {
    let a = app(|_| [stdout(b"\r\nhello"), rec(6, b"")].concat());
    let r = ask(site(&[a.addr], "", ""), &[GET, GET]);
    assert!(r.iter().all(|r| r.body == b"hello"));
    assert_eq!(a.connections(), 2);
}

/// However the records are cut, and however the network cuts them.
#[test]
fn an_answer_in_any_pieces_is_the_same() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = l.accept() {
            s.set_nodelay(true).unwrap();
            begin(&mut s);
            assert_eq!(record(&mut s), Some((5, Vec::new())));
            let head = b"Status: 200 OK\r\nX-A: b\r\n\r\nhel";
            let records: Vec<u8> = head.chunks(7).flat_map(|c| [rec(6, c), rec(7, b"x")].concat()).chain(rec(6, b"lo")).chain(end(0)).collect();
            for piece in records.chunks(3) {
                s.write_all(piece).unwrap();
                std::thread::yield_now();
            }
        }
    });
    let r = ask(site(&[addr], "", ""), &[GET]);
    assert_eq!((r[0].header("x-a").as_deref(), r[0].body.as_slice()), (Some("b"), &b"hello"[..]));
}

#[test]
fn large_answers_arrive_whole() {
    let body: Vec<u8> = (0..700_000u32).map(|i| (i % 251) as u8).collect();
    for head in ["\r\n".to_string(), format!("Content-Length: {}\r\n\r\n", body.len())] {
        let bytes = [stdout(&[head.as_bytes(), &body].concat()), end(0)].concat();
        let a = app(move |_| bytes.clone());
        let r = ask(site(&[a.addr], "", ""), &[GET, GET]);
        assert!(r.iter().all(|r| r.body == body), "{head:?}");
    }
}

#[test]
fn http2_clients_are_served_too() {
    let a = app(|got| answer(&format!("X-Protocol: {}\r\n\r\n{}", got.get("SERVER_PROTOCOL"), String::from_utf8_lossy(&got.body))));
    let (r, sized) = with(site(&[a.addr], "", ""), |p| {
        let mut c = Client::connect(p);
        // HTTP/2 needs no Content-Length.
        let id = c.send("POST", "a.test", "/x.php", &[], Some(b"hello"));
        let r = c.read(id);
        let id = c.send("POST", "a.test", "/x.php", &[("content-length", "2")], Some(b"hi"));
        (r, c.read(id))
    });
    assert_eq!((r.header("x-protocol"), r.body.as_slice()), (Some("HTTP/2.0"), &b"hello"[..]));
    assert_eq!(sized.body, b"hi");
    assert_eq!(a.got.lock().unwrap().iter().map(|g| g.get("CONTENT_LENGTH")).collect::<Vec<_>>(), ["5", "2"]);
}

#[test]
fn stderr_goes_to_the_operator_when_asked() {
    let lines = |more: &str| {
        let a = app(|_| [rec(7, b"PHP Warning: x\nPHP No"), rec(7, b"tice: y"), answer("\r\nhello")].concat());
        let yaml = site(&[a.addr], more, "");
        rt::note::capture(|| assert_eq!(ask(yaml, &[GET])[0].body, b"hello")).1
    };
    assert_eq!(lines("      log_stderr: true\n"), ["uniproxy: FastCGI a.test: PHP Warning: x\n", "uniproxy: FastCGI a.test: PHP Notice: y\n"]);
    assert!(lines("").is_empty());
}

#[test]
fn applications_are_named_once_and_their_mistakes_are_told() {
    let a = hello();
    let build = |apps: &str| {
        let yaml = format!("fastcgi_apps:\n{apps}sites:\n  a.test:\n    to: \"{}\"\n    fastcgi: php\n", a.addr);
        let config = uniproxy_config::from_yaml(&yaml, "test.yaml").unwrap();
        uniproxy_http::HttpService::build(&config, HttpOptions::default(), |_| Ok(a.addr)).err()
    };
    assert_eq!(build("  php: { docroot: /srv }\n"), None);
    let wrong = build("  php:\n    docroot: /srv\n    acls: { a: nonsense }\n    pass_header: [{ name: X, if: b }]\n    set_param: [{ name: Y, value: \"%[nonsense]\" }]\n").unwrap();
    assert!(["acl a", "X:", "Y:"].iter().all(|w| wrong.contains(&format!("fastcgi php: {w}"))), "{wrong}");
}
