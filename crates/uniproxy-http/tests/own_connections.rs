//! Which connections to a server a request may have (`pool_name`), and how many there are at most
//! (`strict_max_connections`).

use crate::support;

use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use support::h2s::h2_backend;
use support::*;
use uniproxy_h2conn::Event;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// Asks for `/` as each of the users in turn, over one connection.
async fn as_users(p: SocketAddr, users: &'static [&'static str]) -> Vec<u16> {
    client(move || {
        let (mut s, mut pending) = (connect(p), Vec::new());
        let mut ask = |user: &&str| {
            write!(s, "GET / HTTP/1.1\r\nHost: a.test\r\nX-User: {user}\r\n\r\n").unwrap();
            read_resp(&mut s, &mut pending, false).unwrap().status
        };
        users.iter().map(&mut ask).collect()
    })
    .await
}

const BY_USER: &str = "pool_name: \"%[req.hdr(x-user)]\"";

#[test]
fn a_connection_is_for_those_of_its_name() {
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        let p = proxy(&format!("sites:\n  a.test:\n    to: [{{addr: \"{}\", {BY_USER}}}]\n", b.addr), HttpOptions::default());
        assert_eq!(as_users(p, &["ann", "bob", "ann", "bob", "", ""]).await, [200; 6]);
        assert_eq!(b.connections.get(), 3, "one for each of them, and one for those without a name");
    });
}

#[test]
fn a_session_of_http2_is_for_those_of_its_name() {
    rt::block_on(async {
        let on = Rc::new(RefCell::new(Vec::new()));
        let b = h2_backend({
            let on = on.clone();
            move |c, ev| {
                if let Some(Event::Request { stream, .. }) = ev {
                    on.borrow_mut().push(c.number);
                    c.answer(*stream, b"hi");
                }
            }
        });
        let p = proxy(&format!("sites:\n  a.test:\n    to: [{{addr: \"{}\", http2: true, {BY_USER}}}]\n", b.addr), HttpOptions::default());
        assert_eq!(as_users(p, &["ann", "bob", "ann", "bob"]).await, [200; 4]);
        assert_eq!(*on.borrow(), [0, 1, 0, 1]);
    });
}

/// A server on threads of its own that answers a request when no more than `most` connections are open.
/// Those above it have to go, or there is no answer. It counts the connections it has had.
fn at_most(most: usize) -> (SocketAddr, Arc<Mutex<usize>>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (addr, had) = (l.local_addr().unwrap(), Arc::new(Mutex::new(0)));
    let (open, count) = (Arc::new((Mutex::new(0), Condvar::new())), had.clone());
    std::thread::spawn(move || {
        for s in l.incoming() {
            let (mut s, open) = (s.unwrap(), open.clone());
            *count.lock().unwrap() += 1;
            *open.0.lock().unwrap() += 1;
            std::thread::spawn(move || {
                while matches!(s.read(&mut [0; 4096]), Ok(1..)) {
                    let now = open.1.wait_timeout_while(open.0.lock().unwrap(), Duration::from_secs(3), |n| *n > most).unwrap().0;
                    let answer = if *now > most { b"HTTP/1.1 500 No\r\ncontent-length: 0\r\n\r\n".to_vec() } else { ok("hi") };
                    drop(now);
                    let _ = s.write_all(&answer);
                }
                *open.0.lock().unwrap() -= 1;
                open.1.notify_all();
            });
        }
    });
    (addr, had)
}

#[test]
fn a_strict_limit_counts_connections_that_rest() {
    rt::block_on(async {
        let (addr, had) = at_most(1);
        let to = |more: &str| format!("sites:\n  a.test:\n    to: [{{addr: \"{addr}\", max_connections: 1, {BY_USER}{more}}}]\n");
        let p = proxy(&to(", strict_max_connections: true"), HttpOptions::default());
        assert_eq!(as_users(p, &["ann", "bob", "bob", "ann"]).await, [200; 4]);
        assert_eq!(*had.lock().unwrap(), 3, "and a connection of the right name is used again");
    });
}

/// Another thread of the proxy has the connection.
#[test]
fn a_strict_limit_is_for_all_threads_together() {
    let (addr, had) = at_most(2);
    let svc = service(&format!("sites:\n  a.test:\n    to: [{{addr: \"{addr}\", max_connections: 2, strict_max_connections: true}}]\n"), HttpOptions { threads: 3, ..HttpOptions::default() });
    let done = Arc::new(std::sync::Barrier::new(4));
    let fronts: Vec<SocketAddr> = (0..3)
        .map(|index| {
            let (svc, done, (tell, addr)) = (svc.clone(), done.clone(), std::sync::mpsc::channel());
            std::thread::spawn(move || {
                rt::block_on(async move {
                    tell.send(front_of(&svc, index)).unwrap();
                    let (over, is_over) = rt::channel();
                    std::thread::spawn(move || {
                        done.wait();
                        drop(over);
                    });
                    is_over.recv().await as Option<()>;
                })
            });
            addr.recv().unwrap()
        })
        .collect();
    let ask = |p: &SocketAddr| one(*p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().status;
    assert_eq!([&fronts[..], &fronts[..]].concat().iter().map(ask).collect::<Vec<_>>(), [200; 6]);
    assert!(*had.lock().unwrap() > 2);
    done.wait();
}

/// A server that signs a user in for the connection, as with NTLM: it knows him without credentials
/// from then on.
pub fn signs_connections_in() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            std::thread::spawn(move || {
                let (mut known, mut bytes, mut part) = (None, Vec::new(), [0; 4096]);
                while let Ok(n @ 1..) = s.read(&mut part) {
                    bytes.extend_from_slice(&part[..n]);
                    while let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8(bytes.drain(..end + 4).collect()).unwrap();
                        let sent = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("authorization: ").map(str::to_owned));
                        // The last message of the handshake names the user.
                        known = sent.and_then(|v| v.split_once("user=").map(|(_, u)| u.to_owned())).or(known);
                        let answer = match &known {
                            Some(user) => ok(user),
                            None => b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n".to_vec(),
                        };
                        let _ = s.write_all(&answer);
                    }
                }
            });
        }
    });
    addr
}

#[test]
fn a_connection_that_a_user_has_signed_in_is_for_no_other_client() {
    rt::block_on(async {
        let p = proxy(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n    health: off\n", signs_connections_in()), HttpOptions::default());
        let all = client(move || {
            let open = || (connect(p), Vec::new());
            let ask = |c: &mut (std::net::TcpStream, Vec<u8>), more: &str| {
                write!(c.0, "GET / HTTP/1.1\r\nHost: a.test\r\n{more}\r\n").unwrap();
                let r = read_resp(&mut c.0, &mut c.1, false).unwrap();
                format!("{} {}", r.status, String::from_utf8(r.body).unwrap())
            };
            let (mut ann, mut bob, mut eve) = (open(), open(), open());
            vec![
                // The handshake, all of it on one connection; then without credentials.
                ask(&mut ann, ""),
                ask(&mut ann, "Authorization: NTLM hello\r\n"),
                ask(&mut ann, "Authorization: NTLM user=ann\r\n"),
                ask(&mut ann, ""),
                ask(&mut eve, ""),
                // Credentials with the first request, without a question before.
                ask(&mut bob, "Authorization: Negotiate user=bob\r\n"),
                ask(&mut eve, ""),
                ask(&mut ann, ""),
            ]
        })
        .await;
        assert_eq!(all, ["401 ", "401 ", "200 ann", "200 ann", "401 ", "200 bob", "401 ", "200 ann"]);
    });
}
