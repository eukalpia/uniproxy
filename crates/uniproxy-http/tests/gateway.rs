//! Routes to applications that speak uwsgi or SCGI.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// A request as the application got it.
#[derive(Clone, Default)]
struct Got {
    vars: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl Got {
    fn get(&self, name: &str) -> &str {
        self.vars.get(name).map_or("(none)", String::as_str)
    }
}

struct App {
    addr: SocketAddr,
    got: Arc<Mutex<Vec<Got>>>,
}

impl App {
    fn last(&self) -> Got {
        self.got.lock().unwrap().last().cloned().expect("a request")
    }
}

/// Written after the two specifications and not with our own crate. The first byte tells them apart.
fn read_request(s: &mut TcpStream) -> Option<Got> {
    let mut first = [0; 1];
    s.read_exact(&mut first).ok()?;
    let mut exact = |n: usize| {
        let mut bytes = vec![0; n];
        s.read_exact(&mut bytes).ok().map(|()| bytes)
    };
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let mut got = Got::default();
    let mut put = |name: String, value: String| assert!(got.vars.insert(name.clone(), value).is_none(), "{name} is there twice");
    if first[0].is_ascii_digit() {
        let mut len = text(&first);
        loop {
            match exact(1)?[0] {
                b':' => break,
                digit => len.push(char::from(digit)),
            }
        }
        let block = exact(len.parse().unwrap())?;
        assert_eq!(exact(1)?, b",");
        let parts: Vec<&[u8]> = block.strip_suffix(b"\0").unwrap().split(|b| *b == 0).collect();
        assert_eq!((parts[0], parts[2], parts[3]), (&b"CONTENT_LENGTH"[..], &b"SCGI"[..], &b"1"[..]));
        parts.chunks(2).for_each(|pair| put(text(pair[0]), text(pair[1])));
    } else {
        let head = exact(3)?;
        put("modifiers".into(), format!("{} {}", first[0], head[2]));
        let block = exact(usize::from(u16::from_le_bytes([head[0], head[1]])))?;
        let mut rest = &block[..];
        while !rest.is_empty() {
            let mut take = || {
                let (len, after) = rest.split_at(2);
                let (part, after) = after.split_at(usize::from(u16::from_le_bytes([len[0], len[1]])));
                rest = after;
                text(part)
            };
            put(take(), take());
        }
    }
    got.body = exact(got.vars["CONTENT_LENGTH"].parse().unwrap())?;
    Some(got)
}

/// Answers each connection with what `f` gives, and closes it.
fn app(f: impl Fn(&Got) -> Vec<u8> + Send + Sync + 'static) -> App {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let app = App { addr: l.local_addr().unwrap(), got: Arc::default() };
    let (got, f) = (app.got.clone(), Arc::new(f));
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = l.accept() {
            let (got, f) = (got.clone(), f.clone());
            std::thread::spawn(move || {
                s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                let Some(request) = read_request(&mut s) else { return };
                got.lock().unwrap().push(request.clone());
                let _ = s.write_all(&f(&request));
            });
        }
    });
    app
}

/// A site whose server is `app`, and which goes on with `rest`.
fn site(scheme: &str, app: &App, rest: &str) -> String {
    format!("sites:\n  a.test:\n    to: \"{scheme}://{}\"\n{rest}", app.addr)
}

fn with<T: Send + 'static>(yaml: String, talk: impl FnOnce(SocketAddr) -> T + Send + 'static) -> T {
    rt::block_on(async move {
        let p = proxy(&yaml, HttpOptions::default());
        client(move || talk(p)).await
    })
}

/// The answers to `requests`, one after another on one connection.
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

const GET: &str = "GET /a HTTP/1.1\r\nHost: a.test\r\n\r\n";

#[test]
fn a_request_becomes_variables_and_the_answer_http() {
    for scheme in ["uwsgi", "scgi"] {
        let a = app(|got| format!("HTTP/1.1 201 Made\r\nX-App: yes\r\nConnection: close\r\n\r\n{}", String::from_utf8_lossy(&got.body)).into_bytes());
        let post = "POST /dir/a%20b?x=%31&y HTTP/1.1\r\nHost: a.test:8080\r\nAuthorization: Bearer t\r\nX-Foo: 1\r\nX_Foo: 2\r\nProxy: evil\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
        let r = ask(site(scheme, &a, ""), &[post, GET]);
        assert_eq!((r[0].status, r[0].body.as_slice(), r[1].body.as_slice()), (201, &b"hello"[..], &b""[..]));
        assert!(r[0].head.starts_with("HTTP/1.1 201 Made\r\n"), "{}", r[0].head);
        assert_eq!((r[0].header("x-app").as_deref(), r[0].header("connection"), r[0].header("transfer-encoding").as_deref()), (Some("yes"), None, Some("chunked")));
        let got = a.got.lock().unwrap()[0].clone();
        for (name, value) in [
            ("REQUEST_METHOD", "POST"),
            ("REQUEST_URI", "/dir/a%20b?x=%31&y"),
            ("QUERY_STRING", "x=%31&y"),
            ("SCRIPT_NAME", ""),
            ("PATH_INFO", "/dir/a b"),
            ("CONTENT_LENGTH", "5"),
            ("CONTENT_TYPE", "text/plain"),
            ("SERVER_NAME", "a.test"),
            ("SERVER_PROTOCOL", "HTTP/1.1"),
            ("REMOTE_ADDR", "127.0.0.1"),
            ("REQUEST_SCHEME", "http"),
            ("HTTPS", "(none)"),
            ("HTTP_HOST", "a.test:8080"),
            ("HTTP_AUTHORIZATION", "Bearer t"),
            ("HTTP_X_FORWARDED_FOR", "127.0.0.1"),
            // Of two names that are one to the application, that which rules can see.
            ("HTTP_X_FOO", "1"),
            ("HTTP_PROXY", "(none)"),
            ("DOCUMENT_ROOT", "(none)"),
            ("SCRIPT_FILENAME", "(none)"),
            ("REMOTE_USER", "(none)"),
        ] {
            assert_eq!(got.get(name), value, "{scheme} {name}");
        }
        assert_eq!(got.get("modifiers"), if scheme == "uwsgi" { "0 0" } else { "(none)" });
    }
}

#[test]
fn an_application_below_a_path_hears_where_it_is() {
    let a = app(|_| b"Status: 200\r\n\r\n".to_vec());
    let block = "    uwsgi: { mount: /shop, modifier1: 30, set_param: [{ name: CLIENT, value: \"%[src]\" }, { name: ONLY, value: \"1\", if: \"{ path /shop }\" }] }\n";
    let paths = ["/shop/cart/1", "/shop", "/shopping", "/"];
    let requests: Vec<String> = paths.iter().map(|p| format!("GET {p} HTTP/1.1\r\nHost: a.test\r\n\r\n")).collect();
    ask(site("uwsgi", &a, block), &requests.iter().map(String::as_str).collect::<Vec<_>>());
    let got = a.got.lock().unwrap();
    let told: Vec<_> = got.iter().map(|g| (g.get("SCRIPT_NAME"), g.get("PATH_INFO"), g.get("ONLY"))).collect();
    assert_eq!(told, [("/shop", "/cart/1", "(none)"), ("/shop", "", "1"), ("", "/shopping", "(none)"), ("", "/", "(none)")]);
    assert_eq!((got[0].get("modifiers"), got[0].get("CLIENT")), ("30 0", "127.0.0.1"));
}

/// The end of the connection is the end of the answer, unless the application says how long it is.
#[test]
fn an_answer_in_any_form_is_one_of_http() {
    let of = |answer: &'static [u8], request: &str| {
        let a = app(move |_| answer.to_vec());
        ask(site("scgi", &a, ""), &[request, request]).pop().unwrap()
    };
    let chunked = of(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", GET);
    assert_eq!((chunked.status, chunked.body.as_slice()), (200, &b"abc"[..]));
    let sized = of(b"Status: 200 OK\r\nContent-Length: 3\r\n\r\nabc and more", GET);
    assert_eq!((sized.header("content-length").as_deref(), sized.body.as_slice()), (Some("3"), &b"abc"[..]));
    let moved = of(b"Location: /b\r\n\r\n", GET);
    assert_eq!((moved.status, moved.header("location").as_deref()), (302, Some("/b")));
    let none = of(b"HTTP/1.1 304 Not Modified\r\nETag: \"1\"\r\n\r\n", GET);
    assert_eq!((none.status, none.body.len()), (304, 0));
    let head = of(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", "HEAD /a HTTP/1.1\r\nHost: a.test\r\n\r\n");
    assert_eq!((head.status, head.header("content-length").as_deref()), (200, Some("5")));
}

#[test]
fn an_answer_that_is_none_is_a_bad_gateway() {
    for bytes in [
        &b""[..],
        b"no head at all",
        b"no head at all\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n",
        b"HTTP/2.0 200 OK\r\n\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nA: b\0c\r\n\r\n",
    ] {
        let a = app(move |_| bytes.to_vec());
        assert_eq!(ask(site("uwsgi", &a, ""), &[GET])[0].status, 502, "{:?}", String::from_utf8_lossy(bytes));
    }
    // A head without an end.
    let a = app(|_| [b"HTTP/1.1 200 OK\r\nA: ".to_vec(), vec![b'x'; 1 << 20]].concat());
    assert_eq!(ask(site("uwsgi", &a, ""), &[GET])[0].status, 502);
}

/// The client must be able to tell a part from the whole.
#[test]
fn an_answer_that_is_shorter_than_it_says_is_not_ended_properly() {
    for bytes in [&b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhalf"[..], b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nhalf\r\n", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nhalf"] {
        let a = app(move |_| bytes.to_vec());
        let all = with(site("uwsgi", &a, ""), |p| {
            let mut s = connect(p);
            s.write_all(GET.as_bytes()).unwrap();
            let mut all = Vec::new();
            let _ = s.read_to_end(&mut all);
            String::from_utf8_lossy(&all).into_owned()
        });
        assert!(all.starts_with("HTTP/1.1 502 ") || !all.ends_with("0\r\n\r\n"), "{all}");
    }
}

#[test]
fn bodies_of_any_size_go_both_ways() {
    let big: Vec<u8> = (0..700_000u32).map(|i| (i % 251) as u8).collect();
    let a = app(|got| [b"Status: 200\r\n\r\n".to_vec(), got.body.clone()].concat());
    let body = big.clone();
    let r = with(site("scgi", &a, ""), move |p| {
        let mut s = connect(p);
        let head = format!("POST /a HTTP/1.1\r\nHost: a.test\r\nContent-Length: {}\r\nExpect: 100-continue\r\n\r\n", body.len());
        s.write_all(head.as_bytes()).unwrap();
        let mut interim = [0; 25];
        s.read_exact(&mut interim).unwrap();
        assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
        let mut half = s.try_clone().unwrap();
        let sender = std::thread::spawn(move || half.write_all(&body));
        let r = read_resp(&mut s, &mut Vec::new(), false).unwrap();
        sender.join().unwrap().unwrap();
        r
    });
    assert_eq!((r.status, r.body == big, a.last().get("CONTENT_LENGTH")), (200, true, "700000"));
}

/// uwsgi has two bytes for the size of all variables. The server is not to blame for a larger request.
#[test]
fn what_uwsgi_has_no_room_for_is_the_fault_of_the_client() {
    let cookies = |n: usize| format!("GET /a HTTP/1.1\r\nHost: a.test\r\nCookie: {}\r\n\r\n", "x".repeat(n));
    let long = |n: usize| format!("GET /{} HTTP/1.1\r\nHost: a.test\r\n\r\n", "x".repeat(n));
    let limits = "limits: { max_header: 256k }\n";
    let a = app(|_| b"Status: 200\r\n\r\n".to_vec());
    let r = ask(format!("{limits}{}", site("uwsgi", &a, "")), &[&cookies(30_000)]);
    assert_eq!((r[0].status, a.last().get("HTTP_COOKIE").len()), (200, 30_000));
    for request in [cookies(66_000), cookies(130_000), long(33_000)] {
        let a = app(|_| b"Status: 200\r\n\r\n".to_vec());
        assert_eq!(ask(format!("{limits}{}", site("uwsgi", &a, "")), &[&request])[0].status, 431);
        assert!(a.got.lock().unwrap().is_empty());
        assert_eq!(ask(format!("{limits}{}", site("scgi", &a, "")), &[&request])[0].status, 200, "SCGI has room");
    }
}

/// Whatever is added to a request on its way, or taken from it: one that has no room is not the fault of the server.
#[test]
fn a_request_without_room_harms_no_server() {
    let limits = "limits: { max_header: 256k }\n";
    let cookies = |n: usize| format!("GET /a HTTP/1.1\r\nHost: a.test\r\nCookie: {}\r\n\r\n", "x".repeat(n));
    let a = app(|_| b"Status: 200\r\n\r\n".to_vec());
    // The largest one that there is room for, and then the proxy has a field of its own for the server.
    let plain = format!("{limits}{}", site("uwsgi", &a, "    retries: 0\n"));
    let most = with(plain, move |p| {
        let fits = |n: usize| one(p, cookies(n).as_bytes()).unwrap().status == 200;
        let (mut good, mut bad) = (60_000, 65_536);
        while bad - good > 1 {
            let n = (good + bad) / 2;
            if fits(n) { good = n } else { bad = n }
        }
        good
    });
    let b = app(|_| b"Status: 200\r\n\r\n".to_vec());
    let health = "    health: { observe: layer7, error_limit: 2, on_error: mark-down }\n    options: { send_name_header: x-server }\n    compress: { requests: gzip, min_size: 100b }\n";
    let answers = with(format!("{limits}{}", site("uwsgi", &b, health)), move |p| {
        let post = |cookie: usize| format!("POST /a HTTP/1.1\r\nHost: a.test\r\nCookie: {}\r\nContent-Type: text/plain\r\nContent-Length: 300\r\n\r\n{}", "x".repeat(cookie), "y".repeat(300));
        let mut all = Vec::new();
        for _ in 0..5 {
            all.push(one(p, cookies(most).as_bytes()).unwrap().status);
            all.push(one(p, post(70_000).as_bytes()).unwrap().status);
        }
        (all, one(p, post(100).as_bytes()).unwrap().status)
    });
    assert_eq!(answers, (vec![431; 10], 200));
    assert_eq!(b.got.lock().unwrap().len(), 1);
}

/// The proxy has checked the password, and only it knows of the user, for the rules have taken the field away.
#[test]
fn an_answer_for_a_user_is_not_for_the_next_one() {
    let a = app(|got| {
        let body = format!("for {}", got.get("REMOTE_USER"));
        format!("HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    });
    let users = "userlists:\n  staff: { anna: { insecure_password: a }, bert: { insecure_password: b } }\n";
    let rest = "    cache: { size: 4m, coalesce: true }\n    http_request:\n      - \"auth unless { http_auth(staff) }\"\n      - \"del-header authorization\"\n";
    let request = |login: &str| format!("GET /a HTTP/1.1\r\nHost: a.test\r\nAuthorization: Basic {login}\r\n\r\n");
    let (anna, bert) = (request("YW5uYTph"), request("YmVydDpi"));
    let answers = ask(format!("{users}{}", site("uwsgi", &a, rest)), &[&anna, &bert, &anna]);
    let said: Vec<_> = answers.iter().map(|r| String::from_utf8_lossy(&r.body).into_owned()).collect();
    assert_eq!(said, ["for anna", "for bert", "for anna"]);
}

/// Others who want the same have nothing to do with the cookies of the first one.
#[test]
fn a_request_without_room_is_that_of_one_client() {
    let a = app(|_| b"Status: 200\r\nCache-Control: max-age=60\r\nContent-Length: 2\r\n\r\nhi".to_vec());
    // (The name of the server is added at the end, and is what has no room.)
    let rest = "    options: { send_name_header: x-server }\n    cache: { size: 4m, coalesce: true }\n";
    let answers = with(format!("limits: {{ max_header: 256k }}\n{}", site("uwsgi", &a, rest)), |p| {
        let clients: Vec<_> = (0..8)
            .map(|i| {
                std::thread::spawn(move || {
                    let cookie = "x".repeat(if i % 2 == 0 { 65_400 } else { 10 });
                    one(p, format!("GET /a HTTP/1.1\r\nHost: a.test\r\nCookie: {cookie}\r\n\r\n").as_bytes()).unwrap().status
                })
            })
            .collect();
        clients.into_iter().map(|c| c.join().unwrap()).collect::<Vec<_>>()
    });
    assert!(answers.iter().skip(1).step_by(2).all(|status| *status == 200), "{answers:?}");
    assert!(answers.iter().step_by(2).all(|status| matches!(status, 200 | 431)), "{answers:?}");
}

/// A parameter is what the application sees, however its name is written in the configuration.
#[test]
fn a_parameter_is_the_same_with_a_dash() {
    let a = app(|got| {
        let body = format!("{} {}", got.get("PATH_INFO"), got.get("REQUEST_URI"));
        format!("HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    });
    let rest = "    cache: { size: 4m }\n    uwsgi: { set_param: [{ name: Path-Info, value: \"%[req.hdr(x-path)]\" }, { name: Request-Uri, value: \"%[req.hdr(x-uri)]\" }] }\n";
    let request = |path: &str, uri: &str| format!("GET /a HTTP/1.1\r\nHost: a.test\r\nX-Path: {path}\r\nX-Uri: {uri}\r\n\r\n");
    let said: Vec<_> = [request("/one", "/1"), request("/two", "/1"), request("/one", "/2"), request("/a/../../b", "/1"), request("b", "/1")]
        .into_iter()
        .map(|r| ask(site("uwsgi", &a, rest), &[&r]).remove(0))
        .map(|r| (r.status, String::from_utf8_lossy(&r.body).into_owned()))
        .collect();
    assert_eq!(said[..3], [(200, "/one /1".into()), (200, "/two /1".into()), (200, "/one /2".into())]);
    assert_eq!((said[3].0, said[4].0), (400, 400));
    // And the cache tells them apart.
    let told = with(site("uwsgi", &a, rest), move |p| [request("/one", "/1"), request("/two", "/1"), request("/one", "/2")].map(|r| String::from_utf8(one(p, r.as_bytes()).unwrap().body).unwrap()));
    assert_eq!(told, ["/one /1", "/two /1", "/one /2"]);
}

/// Without its length nobody can say whether an answer is there to its end, or its application has died.
#[test]
fn what_may_have_been_cut_is_not_stored() {
    for (fields, times) in [("", 3), ("Content-Length: 4\r\n", 1), ("Transfer-Encoding: chunked\r\n", 1)] {
        for scheme in ["uwsgi", "scgi"] {
            let a = app(move |_| format!("Status: 200\r\nCache-Control: max-age=60\r\n{fields}\r\n{}", if fields.starts_with('T') { "4\r\nhalf\r\n0\r\n\r\n" } else { "half" }).into_bytes());
            let answers = ask(site(scheme, &a, "    cache: { size: 4m, coalesce: true }\n"), &[GET, GET, GET]);
            // (The client gets it like any other one, and its connection goes on.)
            assert!(answers.iter().all(|r| r.status == 200 && r.body == b"half" && r.header("connection").is_none()));
            assert_eq!(a.got.lock().unwrap().len(), times, "{scheme} {fields}");
        }
    }
}

#[test]
fn without_an_application_there_is_no_answer() {
    let gone = App { addr: TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap(), got: Arc::default() };
    let r = ask(site("uwsgi", &gone, "    retries: 0\n"), &[GET]);
    assert!(matches!(r[0].status, 502 | 503), "{}", r[0].status);
}
