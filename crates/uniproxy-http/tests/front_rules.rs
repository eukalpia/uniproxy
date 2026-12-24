//! `listen.tcp_request`: rules on clients before their first request, and the rules on requests that
//! are about the connection (`reject`, `silent-drop`, `set-src`). `listen.quic_initial`: rules on the
//! first datagram of a client of HTTP/3.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use uniproxy_http::{HttpOptions, HttpService};
use uniproxy_quic::Settings;
use uniproxy_rt as rt;

use crate::api_more::api;
use crate::https::{https_front, tls_request};
use crate::support::front3::front3;
use crate::support::*;

const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
const TABLE: &str = "stick_tables:\n  t: { type: ip, size: 1k, expire: 1m, store: [conn_cnt, conn_cur, sess_cnt, \"sess_rate(10s)\", http_req_cnt, http_err_cnt, glitch_cnt, \"glitch_rate(10s)\"] }\n";

fn list(rules: &[&str]) -> String {
    rules.iter().map(|r| format!("      - {r:?}\n")).collect()
}

/// The configuration with these rules in front of the site, and these on its requests.
fn yaml(front: &[&str], requests: &[&str], b: &Backend) -> String {
    let requests = if requests.is_empty() { String::new() } else { format!("    http_request:\n{}", list(requests)) };
    format!("{TABLE}listen:\n  tcp_request:\n{}sites:\n{}{requests}", list(front), site("a.test", b.addr))
}

fn build(front: &[&str], requests: &[&str], b: &Backend) -> Arc<HttpService> {
    service(&yaml(front, requests, b), HttpOptions::default())
}

/// How many the rules have refused, on the plain listener and on that of HTTPS.
fn denied(svc: &HttpService) -> [u64; 2] {
    let overview = svc.overview();
    let seen = overview.stats.snapshot(overview.stats.now_ms());
    [seen.frontends[0].denied, seen.frontends[1].denied]
}

/// What the server saw of the field `name`, request by request.
fn fields(b: &Backend, name: &str) -> Vec<Option<String>> {
    b.seen.borrow().iter().map(|s| s.header(name)).collect()
}

#[test]
fn a_client_that_is_not_wanted_is_turned_away_before_it_says_a_word() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let svc = build(&["connection reject if { src 127.0.0.1 } { dst_port 1:65535 }"], &[], &b);
        let p = front(&svc, None);
        client(move || {
            for _ in 0..3 {
                assert!(turned_away(p));
            }
        })
        .await;
        assert_eq!((b.connections.get(), denied(&svc)), (0, [3, 0]));
        assert_eq!(svc.overview().frontends[0].open(), 0);
    });
}

#[test]
fn a_session_rule_sees_what_the_handshake_has_told() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let svc = build(&["session reject if { ssl_fc_sni bad.test }", "connection reject if { ssl_fc }"], &[], &b);
        let p = https_front(&svc, &["a.test", "bad.test"]);
        assert!(tls_request(p, "a.test", GET).await.starts_with(b"HTTP/1.1 200"));
        assert!(tls_request(p, "bad.test", b"GET / HTTP/1.1\r\nHost: bad.test\r\n\r\n").await.is_empty());
        assert_eq!((b.seen.borrow().len(), denied(&svc)), (1, [0, 1]));
    });
}

#[test]
fn a_client_has_no_more_connections_than_the_rule_allows() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let p = front(&build(&["connection track-sc0 src table t", "connection reject if { sc_conn_cur(0) gt 2 }"], &[], &b), None);
        client(move || {
            let answers = |s: &mut std::net::TcpStream| {
                s.write_all(GET).is_ok() && read_resp(s, &mut Vec::new(), false).is_some_and(|r| r.status == 200)
            };
            let (mut one, mut two) = (connect(p), connect(p));
            assert!(answers(&mut one) && answers(&mut two));
            assert!(turned_away(p));
            assert!(answers(&mut one));
            drop(one);
            // Its place is free as soon as the proxy hears of the end.
            let again = (0..200).any(|_| {
                std::thread::sleep(std::time::Duration::from_millis(10));
                let mut s = connect(p);
                let _ = s.write_all(GET);
                let mut got = [0; 12];
                s.read_exact(&mut got).is_ok() && &got == b"HTTP/1.1 200"
            });
            assert!(again);
        })
        .await;
    });
}

#[test]
fn the_entry_of_a_connection_counts_its_requests() {
    rt::block_on(async {
        let b = backend(|s| if s.head.starts_with("GET /404") { b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n".to_vec() } else { ok("hello") });
        // The rule on the requests names the same counter, and another key: the connection was first.
        let requests = ["track-sc0 hdr(x-key) table t", "set-header x-n %[sc_http_req_cnt(0)]", "deny status 429 if { sc_http_req_cnt(0) gt 3 }"];
        let svc = build(&["connection track-sc0 src table t"], &requests, &b);
        let (p, admin) = (front(&svc, None), admin_of(&svc, Some(TOKEN)));
        let shown = client(move || {
            let (mut s, mut rest) = (connect(p), Vec::new());
            let mut statuses = Vec::new();
            for path in ["/", "/404", "/", "/"] {
                s.write_all(format!("GET {path} HTTP/1.1\r\nHost: a.test\r\nX-Key: 10.0.0.9\r\n\r\n").as_bytes()).unwrap();
                statuses.push(read_resp(&mut s, &mut rest, false).unwrap().status);
            }
            assert_eq!(statuses, [200, 404, 200, 429]);
            let while_open = api(admin, "show table t", Some(TOKEN));
            drop(s);
            // One that never gets to a site is the client's mistake too.
            assert_eq!(one(p, b"GET / HTTP/1.1\r\nbad header\r\n\r\n").unwrap().status, 400);
            assert_eq!(one(p, b"GET / HTTP/1.1\r\nHost: nobody.test\r\n\r\n").unwrap().status, 404);
            let mut after = String::new();
            for _ in 0..200 {
                after = api(admin, "show table t", Some(TOKEN));
                if after.contains(" use=0 ") {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            [while_open, after]
        })
        .await;
        assert_eq!(fields(&b, "x-n"), ["1", "2", "3"].map(|n| Some(n.to_owned())));
        let has = |text: &str, all: &[&str]| all.iter().for_each(|w| assert!(text.contains(w), "{w}: {text}"));
        has(&shown[0], &["key=127.0.0.1 ", " use=1 ", "conn_cnt=1 ", "conn_cur=1 ", "sess_cnt=1 ", "http_req_cnt=4 ", "http_err_cnt=2 "]);
        has(&shown[1], &[" use=0 ", "conn_cnt=3 ", "conn_cur=0 ", "sess_cnt=3 ", "sess_rate(10000)=3 ", "http_req_cnt=6 ", "http_err_cnt=4 "]);
        assert!(!shown.concat().contains("10.0.0.9"), "{shown:?}");
    });
}

#[test]
fn what_the_first_rules_set_is_there_for_every_request() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let front_rules = ["connection set-var(sess.who) str(friend) if { src 127.0.0.0/8 }", "session set-var(sess.how) src_port,mul(0),add(7)"];
        let p = front(&build(&front_rules, &["set-header x-who \"%[var(sess.who)] %[var(sess.how)]\""], &b), None);
        client(move || {
            let (mut s, mut rest) = (connect(p), Vec::new());
            for _ in 0..2 {
                s.write_all(GET).unwrap();
                assert_eq!(read_resp(&mut s, &mut rest, false).unwrap().status, 200);
            }
        })
        .await;
        assert_eq!(fields(&b, "x-who"), [Some("friend 7".to_owned()), Some("friend 7".to_owned())]);
    });
}

#[test]
fn a_rule_can_say_who_the_client_is() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let front_rules = ["connection set-src str(192.0.2.7)", "session set-dst-port int(8443)", "session reject unless { src 192.0.2.7 } { dst_port 8443 }"];
        let requests = ["set-src hdr(x-real) if { hdr(x-real) -m found }", "set-header x-ends \"%[src] %[dst_port]\"", "deny if { src 203.0.113.66 }"];
        let p = front(&build(&front_rules, &requests, &b), None);
        client(move || {
            let (mut s, mut rest) = (connect(p), Vec::new());
            for (real, status) in [("x-real: 203.0.113.5\r\n", 200), ("", 200), ("x-real: 203.0.113.66\r\n", 403)] {
                s.write_all(format!("GET / HTTP/1.1\r\nHost: a.test\r\n{real}\r\n").as_bytes()).unwrap();
                assert_eq!(read_resp(&mut s, &mut rest, false).unwrap().status, status);
            }
        })
        .await;
        let is = |all: [&str; 2]| all.map(|v| Some(v.to_owned()));
        assert_eq!(fields(&b, "x-ends"), is(["203.0.113.5 8443", "192.0.2.7 8443"]));
        assert_eq!(fields(&b, "x-forwarded-for"), is(["203.0.113.5", "192.0.2.7"]));
    });
}

#[test]
fn the_word_of_a_rule_goes_before_that_of_a_trusted_proxy() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let yaml = format!("trusted_proxies: [127.0.0.0/8]\nsites:\n{}    http_request:\n{}", site("a.test", b.addr), list(&["set-src hdr(cf-connecting-ip)"]));
        let p = proxy(&yaml, HttpOptions::default());
        client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-For: 6.6.6.6, 198.51.100.4\r\nCF-Connecting-IP: 203.0.113.5\r\nConnection: close\r\n\r\n")).await;
        assert_eq!(fields(&b, "x-forwarded-for"), [Some("203.0.113.5".to_owned())]);
    });
}

#[test]
fn a_rule_expects_the_proxy_header_of_some_clients() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let svc = build(&["connection expect-proxy layer4 if { src 127.0.0.1 }", "session reject if { src 203.0.113.9 }"], &[], &b);
        let p = front(&svc, None);
        client(move || {
            let greeting = |ip: &str| format!("PROXY TCP4 {ip} 198.51.100.1 4000 80\r\nGET / HTTP/1.1\r\nHost: a.test\r\n\r\n");
            assert_eq!(one(p, greeting("203.0.113.5").as_bytes()).unwrap().status, 200);
            assert!(one(p, greeting("203.0.113.9").as_bytes()).is_none());
            assert!(one(p, GET).is_none());
        })
        .await;
        assert_eq!((fields(&b, "x-forwarded-for"), denied(&svc)), (vec![Some("203.0.113.5".to_owned())], [1, 0]));
    });
}

/// `reject` and `silent-drop` on a request: nobody answers, and the log tells of a refusal.
#[test]
fn a_request_can_end_its_connection_without_an_answer() {
    let rest = |b: SocketAddr| {
        let rules = list(&["reject if { path /reject }", "silent-drop if { path /drop }", "silent-drop rst-ttl 3 if { path /near }"]);
        format!("    to: [\"{b}\"]\n    http_request:\n{rules}")
    };
    let lines = log_lines("%[path] %ST %B %ts", &rest(answering(&ok("ok"))), 4, |p| {
        for path in ["/reject", "/drop", "/near"] {
            let mut s = connect(p);
            // The next request is there already, and gets no answer either.
            s.write_all(format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\nGET / HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap();
            let mut got = Vec::new();
            let _ = s.read_to_end(&mut got);
            assert!(got.is_empty(), "{path}: {}", String::from_utf8_lossy(&got));
        }
        assert_eq!(one(p, b"GET /stay HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().status, 200);
    });
    assert_eq!(lines, ["/reject -1 0 PR", "/drop -1 0 PR", "/near -1 0 PR", "/stay 200 40 --"]);
}

#[test]
fn a_response_can_be_dropped_too() {
    rt::block_on(async {
        let b = backend(|_| ok("secret"));
        let rules = list(&["silent-drop if { res.len gt 0 } or { status 200 }"]);
        let svc = service(&format!("sites:\n{}    http_response:\n{rules}", site("a.test", b.addr)), HttpOptions::default());
        let p = front(&svc, None);
        client(move || {
            let mut s = connect(p);
            s.write_all(GET).unwrap();
            assert!(closed(&mut s));
        })
        .await;
        assert_eq!((b.seen.borrow().len(), denied(&svc)), (1, [1, 0]));
    });
}

#[test]
fn a_rejected_stream_takes_the_connection_with_it() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let svc = build(&["session track-sc0 src table t"], &["reject if { path /bad }"], &b);
        let p = front(&svc, None);
        client(move || {
            let mut c = h2c::Client::connect(p);
            let good = c.send("GET", "a.test", "/", &[], None);
            assert_eq!(c.read(good).status, 200);
            c.send("GET", "a.test", "/bad", &[], None);
            assert!(c.closed());
        })
        .await;
        assert_eq!((b.seen.borrow().len(), denied(&svc)), (1, [1, 0]));
    });
}

/// As HAProxy documents it for `glitch_rate`: who breaks the protocol too often stays outside.
#[test]
fn a_client_that_goes_against_the_protocol_is_known_when_it_comes_again() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let front_rules = ["connection track-sc0 src table t", "connection reject if { sc_glitch_rate(0) gt 2 }"];
        let svc = build(&front_rules, &["set-header x-glitches \"%[sc_glitch_cnt(0)] %[fc_glitches]\""], &b);
        let p = front(&svc, None);
        client(move || {
            for turn in 0..3 {
                let mut c = h2c::Client::connect(p);
                let good = c.send("GET", "a.test", "/", &[], None);
                assert_eq!(c.read(good).status, 200, "{turn}");
                // A field that HTTP/2 does not have.
                let bad = c.send("GET", "a.test", "/bad", &[("connection", "close")], None);
                assert!(c.read(bad).reset.is_some());
            }
            assert!(turned_away(p));
        })
        .await;
        assert_eq!(fields(&b, "x-glitches"), ["0 0", "1 0", "2 0"].map(|n| Some(n.to_owned())));
        assert_eq!(denied(&svc), [1, 0]);
    });
}

#[test]
fn clients_of_http3_pass_the_same_rules() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let front_rules = ["connection track-sc0 src table t", "connection reject if { sc_conn_cur(0) gt 1 }", "session set-var(sess.sni) ssl_fc_sni", "session reject if { ssl_fc_sni b.test }"];
        let svc = build(&front_rules, &["set-header x-seen \"%[var(sess.sni)] %[sc_http_req_cnt(0)]\"", "reject if { path /bad }"], &b);
        let p = front3(&svc, &["a.test", "b.test"], None, Settings::default());
        let c = h3c::Client::connect(p, "a.test").await;
        for _ in 0..2 {
            assert_eq!(c.read(c.send("GET", "a.test", "/", &[], None)).await.status, 200);
        }
        assert_eq!(fields(&b, "x-seen"), [Some("a.test 1".to_owned()), Some("a.test 2".to_owned())]);
        // One too many.
        h3c::Client::connect(p, "a.test").await.lost().await;
        assert!(c.is_open());
        c.send("GET", "a.test", "/bad", &[], None);
        c.lost().await;
        h3c::until("the first client is forgotten", || svc.overview().frontends[1].open() == 0).await;
        h3c::Client::connect(p, "b.test").await.lost().await;
        assert_eq!((b.seen.borrow().len(), denied(&svc)), (2, [0, 3]));
    });
}

/// A way to `to` for one client, and the first byte that has come back on it.
fn watched(to: SocketAddr) -> (SocketAddr, Arc<OnceLock<u8>>) {
    let [near, far] = [(); 2].map(|()| Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap()));
    far.connect(to).unwrap();
    let (addr, client, first) = (near.local_addr().unwrap(), Arc::new(OnceLock::new()), Arc::new(OnceLock::new()));
    let (inner, outer, who) = (near.clone(), far.clone(), client.clone());
    std::thread::spawn(move || {
        let mut b = [0; 2048];
        while let Ok((n, from)) = inner.recv_from(&mut b) {
            who.get_or_init(|| from);
            let _ = outer.send(&b[..n]);
        }
    });
    let seen = first.clone();
    std::thread::spawn(move || {
        let mut b = [0; 2048];
        while let Ok(n) = far.recv(&mut b) {
            seen.get_or_init(|| b[0]);
            let _ = near.send_to(&b[..n], client.get().unwrap());
        }
    });
    (addr, first)
}

/// `listen.quic_initial`: what becomes of a client of HTTP/3 is known by its first datagram.
#[test]
fn a_client_of_http3_is_judged_by_its_first_datagram() {
    rt::block_on(async {
        let hasty = || Settings { handshake_timeout: Duration::from_millis(400), ..Settings::default() };
        let b = backend(|_| ok("ok"));
        let with = |rules: &[&str]| {
            let yaml = yaml(&["connection track-sc0 src table t"], &[], &b);
            let quic = format!("listen:\n  http3: on\n  acls: {{ here: \"src 127.0.0.1\" }}\n  quic_initial:\n{}", list(rules));
            let svc = service(&yaml.replacen("listen:\n", &quic, 1), HttpOptions::default());
            (front3(&svc, &["a.test"], None, Settings::default()), svc)
        };
        for (rule, kind) in [("reject if here", ErrorKind::Other), ("dgram-drop if here { dst_port 1:65535 }", ErrorKind::TimedOut)] {
            let (p, svc) = with(&["accept if !here", rule]);
            let refused = h3c::Client::connect_with(p, "a.test", hasty()).await.err().expect(rule);
            assert_eq!(refused.kind(), kind, "{rule}: {refused}");
            // One that hears nothing asks again.
            assert!(denied(&svc)[1] >= 1 && denied(&svc)[0] == 0, "{rule}: {:?}", denied(&svc));
            assert_eq!(svc.overview().frontends[1].open(), 0);
        }
        // The type of a packet is in these bits, and 3 is a Retry.
        for (rules, retried) in [(["send-retry if here", "reject if { src_conn_cnt(t) gt 0 }"], true), (["accept if here", "reject"], false)] {
            let (p, svc) = with(&rules);
            let (way, first) = watched(p);
            let c = h3c::Client::connect(way, "a.test").await;
            assert_eq!(c.read(c.send("GET", "a.test", "/", &[], None)).await.status, 200);
            assert_eq!((first.get().unwrap() >> 4 & 3 == 3, denied(&svc)), (retried, [0, 0]), "{rules:?}");
        }
        // A table tells how often somebody has come before.
        let (p, svc) = with(&["reject if { src_conn_cnt(t) ge 2 }"]);
        for _ in 0..2 {
            // An answer: by then the connection has been counted. A client has its handshake done
            // before the server knows.
            let c = h3c::Client::connect(p, "a.test").await;
            assert_eq!(c.read(c.send("GET", "a.test", "/", &[], None)).await.status, 200);
        }
        assert!(h3c::Client::connect_with(p, "a.test", hasty()).await.is_err());
        assert_eq!(denied(&svc), [0, 1]);
    });
}

#[test]
fn a_rule_that_cannot_be_is_an_error_with_its_place() {
    let error = |rule: &str| {
        let cfg = uniproxy_config::from_yaml(&format!("listen:\n  tcp_request:\n    - {rule:?}\nsites:\n  a.test: {{ to: [\"127.0.0.1:1\"] }}\n"), "test.yaml").unwrap();
        HttpService::build(&cfg, HttpOptions::default(), |_| Ok("127.0.0.1:1".parse::<SocketAddr>().unwrap())).err().unwrap()
    };
    for (rule, says) in [
        ("content reject", "for sites there is http_request"),
        ("inspect-delay 5s", "for sites there is http_request"),
        ("connection deny", "connection"),
        ("reject", "expected connection, session, content or inspect-delay"),
        ("connection reject if { src nowhere }", "nowhere"),
    ] {
        let e = error(rule);
        assert!(e.contains(says) && e.contains("test.yaml:3"), "{rule}: {e}");
    }
}
