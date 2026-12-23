//! How long a client may be silent: `timeouts.client`, `set-timeout client`, and
//! `limits.handshake_timeout`.

use crate::support;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdListener};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use support::h2c::Client;
use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

const LIMIT: Duration = Duration::from_millis(400);
/// Well before the server's limit, which is a minute in these tests.
const SOON: Duration = Duration::from_secs(20);

fn site_with(server: SocketAddr, rest: &str) -> String {
    format!("sites:\n  a.test:\n    to: [\"{server}\"]\n{rest}")
}

/// How long an endless answer to a client that does not read it holds the server.
fn held_by(rest: &str, ask: impl FnOnce(SocketAddr) -> Box<dyn Send> + Send + 'static) -> Duration {
    let l = StdListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let _ = s.read(&mut [0u8; 4096]);
        let began = Instant::now();
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1000000000000\r\n\r\n");
        let chunk = vec![b'x'; 64 * 1024];
        while s.write_all(&chunk).is_ok() {}
        let _ = tx.send(began.elapsed());
    });
    rt::block_on(async {
        let p = proxy(&site_with(addr, rest), HttpOptions::default());
        client(move || {
            let _open = ask(p);
            rx.recv_timeout(SOON * 2).expect("the server is let go")
        })
        .await
    })
}

#[test]
fn a_client_that_stops_reading_is_given_up_by_its_own_limit() {
    let http1 = |p| -> Box<dyn Send> {
        let mut c = connect(p);
        c.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
        Box::new(c)
    };
    let http2 = |p| -> Box<dyn Send> {
        let mut c = Client::connect(p);
        c.send("GET", "a.test", "/", &[], None);
        Box::new(c)
    };
    let own = "    timeouts: { idle: 1m, client: 400ms }\n";
    let by_rule = "    timeouts: { idle: 1m }\n    http_request: [set-timeout client 400ms]\n";
    let by_answer = "    timeouts: { idle: 1m }\n    http_response: [set-timeout client 400ms]\n";
    for rest in [own, by_rule, by_answer] {
        for took in [held_by(rest, http1), held_by(rest, http2)] {
            assert!(took >= LIMIT && took < SOON, "{rest}: {took:?}");
        }
    }
}

#[test]
fn an_upload_that_stops_is_answered_408() {
    rt::block_on(async {
        let b = backend(|_| ok("never"));
        let p = proxy(&site_with(b.addr, "    timeouts: { idle: 1m, client: 400ms }\n"), HttpOptions::default());
        let (statuses, took) = client(move || {
            let began = Instant::now();
            let one = one(p, b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 10\r\n\r\nhalf").unwrap().status;
            let mut c = Client::connect(p);
            let s = c.head("POST", "a.test", "/", &[], false);
            c.data(s, b"half", false);
            ((one, c.read(s).status), began.elapsed())
        })
        .await;
        assert_eq!(statuses, (408, 408));
        assert!(took < SOON, "{took:?}");
    });
}

/// The server's limit is not the client's: it does not run while the server owes nothing.
#[test]
fn a_slow_client_is_not_judged_by_the_limit_of_the_server() {
    rt::block_on(async {
        let b = backend(|s| ok(std::str::from_utf8(&s.body).unwrap()));
        let p = proxy(&site_with(b.addr, "    timeouts: { idle: 200ms, request: 200ms, client: 30s }\n"), HttpOptions::default());
        let answer = client(move || {
            let mut s = connect(p);
            s.write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 10\r\n\r\nfirst").unwrap();
            std::thread::sleep(Duration::from_millis(700));
            s.write_all(b"after").unwrap();
            read_resp(&mut s, &mut Vec::new(), false).unwrap()
        })
        .await;
        assert_eq!((answer.status, answer.body.as_slice()), (200, &b"firstafter"[..]));
    });
}

#[test]
fn rules_know_the_limit() {
    let (b, _) = counting_backend(Duration::ZERO);
    let seen = |timeouts: &str, rules: &str| {
        let rest = format!(
            "    timeouts: {timeouts}\n    http_request: [{rules}]\n    http_response:\n      - 'set-header x-seen \"%[fe_client_timeout] %[cur_client_timeout]\"'\n"
        );
        rt::block_on(async {
            let p = proxy(&site_with(b, &rest), HttpOptions::default());
            client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().header("x-seen").unwrap()).await
        })
    };
    assert_eq!(seen("{ idle: 7s }", ""), "7000 7000");
    assert_eq!(seen("{ client: 3s }", "set-timeout client 2s"), "3000 2000");
}
