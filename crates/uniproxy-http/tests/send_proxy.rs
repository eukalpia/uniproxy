//! `send-proxy` on a server of an HTTP route: the PROXY header goes first on every new connection,
//! and names the client whose request opened it. A connection serves that client only.

use crate::support;

use std::cell::{Cell, RefCell};
use std::io::Write;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_http::io::read_head;
use uniproxy_rt::{self as rt, TcpListener};

/// What a backend saw: per request, the PROXY line of its connection (if any) and the head.
#[derive(Default)]
struct Log {
    seen: RefCell<Vec<(Option<String>, String)>>,
    connections: Cell<u32>,
}

/// An HTTP/1.1 backend that expects a PROXY v1 line first on each connection, then answers.
fn proxy_backend() -> (SocketAddr, Rc<Log>) {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    let log = Rc::new(Log::default());
    let lg = log.clone();
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            lg.connections.set(lg.connections.get() + 1);
            let lg = lg.clone();
            rt::spawn(async move {
                let mut buf = Some(rt::buf_pool().get());
                let mut line: Option<String> = None;
                loop {
                    let Ok(n) = read_head(&s, &mut buf, 16 * 1024, Duration::from_secs(10)).await else {
                        return;
                    };
                    let mut data = buf.as_ref().unwrap().as_slice()[..n].to_vec();
                    buf.as_mut().unwrap().advance(n);
                    if line.is_none() && data.starts_with(b"PROXY ") {
                        let end = data.windows(2).position(|w| w == b"\r\n").unwrap();
                        line = Some(String::from_utf8_lossy(&data[..end]).into_owned());
                        data.drain(..end + 2);
                    }
                    let head = String::from_utf8_lossy(&data).into_owned();
                    lg.seen.borrow_mut().push((line.clone(), head));
                    let out = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec();
                    if s.send_all(uniproxy_buf::Buf::from_vec(out)).await.0.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, log)
}

/// The client address a PROXY v1 line announces.
fn announced_src(line: &Option<String>) -> SocketAddr {
    let line = line.as_deref().expect("no PROXY header on the connection");
    let f: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(f[0], "PROXY", "{line}");
    format!("{}:{}", f[2], f[4]).parse().unwrap()
}

#[test]
fn send_proxy_names_the_client_and_a_connection_serves_that_client_only() {
    rt::block_on(async {
        let (b, log) = proxy_backend();
        let yaml = format!("sites:\n  a.test:\n    to:\n      - addr: \"{b}\"\n        send_proxy: v1\n");
        let p = proxy(&yaml, HttpOptions::default());
        let (first, second) = client(move || {
            let mut s1 = connect(p);
            let first = s1.local_addr().unwrap();
            let mut pending = Vec::new();
            for i in 0..2 {
                s1.write_all(format!("GET /x{i} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap();
                assert_eq!(read_resp(&mut s1, &mut pending, false).unwrap().status, 200);
            }
            let mut s2 = connect(p);
            let second = s2.local_addr().unwrap();
            let mut pending = Vec::new();
            s2.write_all(b"GET /y HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            assert_eq!(read_resp(&mut s2, &mut pending, false).unwrap().status, 200);
            (first, second)
        })
        .await;

        let seen = log.seen.borrow();
        assert_eq!(seen.len(), 3, "{seen:?}");
        assert_eq!(log.connections.get(), 2, "one backend connection per client");
        assert_eq!(announced_src(&seen[0].0), first);
        assert_eq!(announced_src(&seen[1].0), first, "the kept connection serves its own client");
        assert!(seen[1].1.starts_with("GET /x1 HTTP/1.1\r\n"), "{:?}", seen[1].1);
        // The second client's request must not ride the first client's connection.
        assert_eq!(announced_src(&seen[2].0), second);
        assert!(seen[2].1.starts_with("GET /y HTTP/1.1\r\n"), "{:?}", seen[2].1);
    });
}
