//! A connection to a server may be signed in for one user (NTLM, Negotiate): the server takes everything
//! on it for this user's. Then it is for nobody else, whoever speaks for whom and in whatever protocol.

use crate::support;

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

use support::h2c::Client;
use support::h2s::{H2Backend, h2_backend};
use support::*;
use uniproxy_h2conn::Event;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// What the server says of a request: who it is from, or `None` with the challenge that goes back.
fn judged(known: &mut Option<String>, begun: &mut bool, sent: Option<&str>) -> Result<String, &'static str> {
    // (It takes the last of several schemes.)
    match sent.and_then(|v| v.rsplit(", ").next()?.split_once(' ')) {
        // The first message: the second one is right only on the same connection.
        Some((_, "hello")) => {
            (*begun, *known) = (true, None);
            return Err("NTLM challenge");
        }
        Some(("ntlm", last)) if std::mem::take(begun) => *known = last.strip_prefix("user=").map(str::to_owned),
        Some(("negotiate", ticket)) => *known = ticket.strip_prefix("user=").map(str::to_owned),
        _ => {}
    }
    known.clone().ok_or("Basic realm=\"x\", NTLM")
}

/// A server of HTTP/1.1 that signs connections in, and how many it has had. The credentials are in
/// `field`, and it asks for them with `status`.
fn signs_in(field: &'static str, status: u16) -> (SocketAddr, Arc<AtomicUsize>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (addr, had) = (l.local_addr().unwrap(), Arc::new(AtomicUsize::new(0)));
    let count = had.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            count.fetch_add(1, Relaxed);
            std::thread::spawn(move || {
                let (mut known, mut begun, mut bytes, mut part) = (None, false, Vec::new(), [0; 4096]);
                while let Ok(n @ 1..) = s.read(&mut part) {
                    bytes.extend_from_slice(&part[..n]);
                    while let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8(bytes.drain(..end + 4).collect()).unwrap().to_ascii_lowercase();
                        let sent = head.lines().find_map(|l| l.strip_prefix(field)?.strip_prefix(": "));
                        let answer = match judged(&mut known, &mut begun, sent) {
                            Ok(user) => ok(&user),
                            Err(asks) => {
                                let name = if status == 407 { "Proxy-Authenticate" } else { "WWW-Authenticate" };
                                format!("HTTP/1.1 {status} No\r\n{name}: {asks}\r\nContent-Length: 0\r\n\r\n").into_bytes()
                            }
                        };
                        let _ = s.write_all(&answer);
                    }
                }
            });
        }
    });
    (addr, had)
}

/// The same over HTTP/2.
fn signs_in_h2() -> H2Backend {
    let states = Rc::new(RefCell::new(HashMap::<u32, (Option<String>, bool)>::new()));
    h2_backend(move |c, ev| {
        let Some(Event::Request { stream, headers, .. }) = ev else { return };
        let sent = headers.iter().find(|(n, _)| *n == b"authorization").map(|(_, v)| String::from_utf8_lossy(v).to_ascii_lowercase());
        let mut states = states.borrow_mut();
        let (known, begun) = states.entry(c.number).or_default();
        match judged(known, begun, sent.as_deref()) {
            Ok(user) => c.answer(*stream, user.as_bytes()),
            Err(asks) => c.head(*stream, &[(":status", "401"), ("www-authenticate", asks)], true),
        }
    })
}

fn to(server: SocketAddr, more: &str) -> String {
    format!("{more}sites:\n  a.test:\n    to: [\"{server}\"]\n    health: off\n")
}

fn over_h2(server: SocketAddr, more: &str) -> String {
    format!("{more}sites:\n  a.test:\n    to: [{{addr: \"{server}\", http2: true}}]\n    health: off\n")
}

const TRUSTED: &str = "trusted_proxies: [127.0.0.1/32]\n";

type Open = (TcpStream, Vec<u8>);

fn open(p: SocketAddr) -> Open {
    (connect(p), Vec::new())
}

/// The status and the body of the answer to a request with these fields besides `Host`.
fn ask(c: &mut Open, more: &str) -> String {
    write!(c.0, "GET / HTTP/1.1\r\nHost: a.test\r\n{more}\r\n").unwrap();
    let r = read_resp(&mut c.0, &mut c.1, false).unwrap();
    format!("{} {}", r.status, String::from_utf8(r.body).unwrap())
}

/// A trusted proxy sends the requests of many over one connection.
#[test]
fn behind_a_trusted_proxy_nobody_gets_what_another_has_signed_in() {
    let (server, _) = signs_in("authorization", 401);
    let all = rt::block_on(async move {
        let p = proxy(&to(server, TRUSTED), HttpOptions::default());
        client(move || {
            let c = &mut open(p);
            let (ann, eve) = ("X-Forwarded-For: 203.0.113.1\r\n", "X-Forwarded-For: 203.0.113.2\r\n");
            let with = |who: &str, what: &str| format!("{who}Authorization: {what}\r\n");
            vec![
                ask(c, ann),
                ask(c, &with(ann, "NTLM hello")),
                ask(c, &with(ann, "NTLM user=ann")),
                ask(c, eve),
                // From the same address as well: there may be a company behind it.
                ask(c, ann),
                ask(c, &with(ann, "Negotiate user=ann")),
                ask(c, eve),
                ask(c, ann),
            ]
        })
        .await
    });
    assert_eq!(all, ["401 ", "401 ", "200 ann", "401 ", "401 ", "200 ann", "401 ", "401 "]);
}

/// Nobody who only asks costs the server a connection.
#[test]
fn a_refusal_without_credentials_leaves_the_connection_to_everybody() {
    let (server, had) = signs_in("authorization", 401);
    rt::block_on(async move {
        let p = proxy(&to(server, TRUSTED), HttpOptions::default());
        client(move || {
            let c = &mut open(p);
            for _ in 0..20 {
                assert_eq!(ask(c, "X-Forwarded-For: 203.0.113.1\r\n"), "401 ");
            }
            let mut c = Client::connect(p);
            for _ in 0..20 {
                let s = c.send("GET", "a.test", "/", &[], None);
                assert_eq!(c.read(s).status, 401);
            }
        })
        .await;
    });
    assert!(had.load(Relaxed) <= 2, "{} connections", had.load(Relaxed));
}

/// A server may name several schemes in one field, and may ask as a proxy does.
#[test]
fn the_scheme_is_found_behind_others_and_in_the_fields_of_a_proxy() {
    for (field, status) in [("authorization", 401), ("proxy-authorization", 407)] {
        let (server, _) = signs_in(field, status);
        let all = rt::block_on(async move {
            let p = proxy(&to(server, ""), HttpOptions::default());
            client(move || {
                let (mut ann, mut eve) = (open(p), open(p));
                vec![
                    ask(&mut ann, ""),
                    ask(&mut ann, &format!("{field}: NTLM hello\r\n")),
                    ask(&mut ann, &format!("{field}: NTLM user=ann\r\n")),
                    ask(&mut eve, ""),
                    ask(&mut ann, ""),
                    ask(&mut eve, &format!("{field}: Negotiate user=eve\r\n")),
                    ask(&mut ann, ""),
                    ask(&mut open(p), ""),
                    ask(&mut open(p), &format!("{field}: Basic YTpi, Negotiate user=bob\r\n")),
                    ask(&mut open(p), ""),
                ]
            })
            .await
        });
        let no = format!("{status} ");
        assert_eq!(all, [&no, &no, "200 ann", &no, "200 ann", "200 eve", "200 ann", &no, "200 bob", &no], "{field}");
    }
}

/// A rule may write the credentials that a client has brought in another way.
#[test]
fn credentials_that_a_rule_has_written_count_as_well() {
    let (server, _) = signs_in("authorization", 401);
    let all = rt::block_on(async move {
        let rules = "    http_request: [\"set-header authorization %[req.hdr(x-ticket)] if { req.hdr(x-ticket) -m found }\"]\n";
        let p = proxy(&format!("{}{rules}", to(server, "")), HttpOptions::default());
        client(move || vec![ask(&mut open(p), "X-Ticket: Negotiate user=ann\r\n"), ask(&mut open(p), "")]).await
    });
    assert_eq!(all, ["200 ann", "401 "]);
}

/// Over HTTP/2 the clients share the connections. What signs one in goes alone.
#[test]
fn a_shared_connection_carries_no_credentials_for_all_of_it() {
    rt::block_on(async {
        let b = signs_in_h2();
        let (plain, trusted) = (proxy(&over_h2(b.addr, ""), HttpOptions::default()), proxy(&over_h2(b.addr, TRUSTED), HttpOptions::default()));
        for p in [plain, trusted] {
            let all = client(move || {
                let (mut ann, mut eve, mut both) = (open(p), open(p), Client::connect(p));
                let mut stream = |more: &[(&str, &str)]| {
                    let s = both.send("GET", "a.test", "/", more, None);
                    let r = both.read(s);
                    format!("{} {}", r.status, String::from_utf8(r.body).unwrap())
                };
                vec![
                    ask(&mut eve, ""),
                    ask(&mut ann, "Authorization: Negotiate user=ann\r\n"),
                    ask(&mut eve, ""),
                    stream(&[]),
                    stream(&[("authorization", "Negotiate user=bob")]),
                    stream(&[]),
                    ask(&mut eve, ""),
                ]
            })
            .await;
            assert_eq!(all, ["401 ", "200 ann", "401 ", "401 ", "200 bob", "401 ", "401 "]);
        }
        let seen = b.seen.borrow();
        let with = |yes: bool| seen.iter().filter(|r| r.header("authorization").is_some() == yes).map(|r| r.conn).collect::<std::collections::BTreeSet<_>>();
        assert_eq!((with(true).len(), with(true).is_disjoint(&with(false))), (4, true), "{seen:?}");
    });
}

/// Who proves each request, and not a connection, goes on sharing.
#[test]
fn other_credentials_do_not_cost_a_connection() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(Event::Request { stream, .. }) = ev {
                c.answer(*stream, b"hi");
            }
        });
        let p = proxy(&over_h2(b.addr, ""), HttpOptions::default());
        client(move || {
            let mut c = Client::connect(p);
            for i in 0..500 {
                let token = format!("Bearer aaaa.bbbb.{i}");
                let more = [("authorization", if i % 2 == 0 { &*token } else { "Digest username=\"nego\", realm=\"a\"" })];
                let s = c.send("GET", "a.test", "/", &more, None);
                assert_eq!(c.read(s).status, 200);
            }
        })
        .await;
        assert_eq!(b.connections.get(), 1);
    });
}

/// The connection that is for one request does not stay open after it.
#[test]
fn a_connection_that_has_been_signed_in_over_http2_ends_with_its_request() {
    rt::block_on(async {
        let (open, b) = (Rc::new(RefCell::new(Vec::new())), signs_in_h2());
        // (Between the proxy and the server: it sees when a connection ends.)
        let l = rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let (between, server, seen) = (l.local_addr().unwrap(), b.addr, open.clone());
        rt::spawn(async move {
            while let Ok((c, _)) = l.accept().await {
                let (number, seen) = (seen.borrow().len(), seen.clone());
                seen.borrow_mut().push(true);
                rt::spawn(async move {
                    passes(c, server).await;
                    seen.borrow_mut()[number] = false;
                });
            }
        });
        let p = proxy(&over_h2(between, ""), HttpOptions::default());
        let answer = client(move || ask(&mut self::open(p), "Authorization: Negotiate user=ann\r\n")).await;
        assert_eq!(answer, "200 ann");
        // (One that waits for others would stay for half a minute.)
        let since = std::time::Instant::now();
        while *open.borrow() != [false] {
            assert!(since.elapsed() < Duration::from_secs(5), "{open:?}");
            rt::sleep(Duration::from_millis(5)).await;
        }
    });
}

/// Passes on the bytes between `c` and `server` until the client ends.
async fn passes(c: rt::TcpStream, server: SocketAddr) {
    let (c, s) = (Rc::new(c), Rc::new(rt::TcpStream::connect(server).await.unwrap()));
    let (from, back) = (s.clone(), c.clone());
    let down = rt::spawn(async move {
        while let (Ok(1..), bytes) = from.recv(rt::buf_pool().get()).await {
            if back.send_all(bytes).await.0.is_err() {
                return;
            }
        }
    });
    while let (Ok(1..), bytes) = c.recv(rt::buf_pool().get()).await {
        if s.send_all(bytes).await.0.is_err() {
            break;
        }
    }
    down.abort();
}
