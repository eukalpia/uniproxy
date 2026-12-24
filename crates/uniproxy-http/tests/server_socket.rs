//! `server_socket.transparent`: the server sees the address that a request names, and a connection
//! serves requests of one address only.

use std::cell::RefCell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_http::io::read_head;
use uniproxy_rt::{self as rt, TcpListener};

use crate::support::*;

/// A server that notes where each connection came from, and per request on which it was.
fn server() -> (SocketAddr, Rc<RefCell<Vec<SocketAddr>>>) {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = seen.clone();
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let (log, from) = (log.clone(), s.peer_addr().unwrap());
            rt::spawn(async move {
                let mut buf = Some(rt::buf_pool().get());
                while let Ok(n) = read_head(&s, &mut buf, 16 * 1024, Duration::from_secs(10)).await {
                    buf.as_mut().unwrap().advance(n);
                    log.borrow_mut().push(from);
                    if s.send_all(uniproxy_buf::Buf::from_vec(ok("ok"))).await.0.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, seen)
}

/// (Linux only: there 127.0.0.2 is an address too, which needs no rights.)
#[cfg(target_os = "linux")]
#[test]
fn a_connection_from_the_address_of_a_client_serves_that_client_only() {
    use std::io::Write;
    use std::net::IpAddr;
    rt::block_on(async {
        let (to, seen) = server();
        let yaml = format!("sites:\n  a.test:\n    to: \"{to}\"\n    server_socket: {{ transparent: \"%[req.hdr_ip(x-real-ip)]\" }}\n");
        let p = proxy(&yaml, uniproxy_http::HttpOptions::default());
        let ips = ["127.0.0.2", "127.0.0.3", "127.0.0.2", "127.0.0.3"];
        let statuses = client(move || {
            // One client of ours: what it names changes from request to request.
            let (mut s, mut pending) = (connect(p), Vec::new());
            let mut ask = |field: &str| {
                s.write_all(format!("GET / HTTP/1.1\r\nHost: a.test\r\n{field}\r\n").as_bytes()).unwrap();
                read_resp(&mut s, &mut pending, false).unwrap().status
            };
            let named = ips.map(|ip| ask(&format!("X-Real-IP: {ip}\r\n")));
            (named, ask(""))
        })
        .await;
        // Without a name there is no connection at all, not one from our own address.
        assert_eq!(statuses, ([200; 4], 503));
        let seen = seen.borrow();
        assert_eq!(seen.iter().map(SocketAddr::ip).collect::<Vec<_>>(), ips.map(|ip| ip.parse::<IpAddr>().unwrap()));
        assert_eq!([seen[2], seen[3]], [seen[0], seen[1]], "each goes on with its own connection");
    });
}

/// What the rules want of the packets holds for the whole connection.
#[test]
fn requests_share_a_connection_only_if_their_packets_are_alike() {
    use std::io::Write;
    rt::block_on(async {
        let (to, seen) = server();
        let yaml = format!(
            "sites:\n  a.test:\n    to: \"{to}\"\n    http_request:\n      - \"set-bc-tos 0x20 if {{ path /bulk }}\"\n      \
             - \"set-bc-tos req.hdr(x-tos) if {{ req.hdr(x-tos) -m found }}\"\n"
        );
        let p = proxy(&yaml, uniproxy_http::HttpOptions::default());
        let asked = ["/ HTTP/1.1", "/bulk HTTP/1.1", "/ HTTP/1.1", "/ HTTP/1.1\r\nX-Tos: 32", "/ HTTP/1.1\r\nX-Tos: 0"];
        let statuses = client(move || {
            let (mut s, mut pending) = (connect(p), Vec::new());
            asked.map(|line| {
                s.write_all(format!("GET {line}\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap();
                read_resp(&mut s, &mut pending, false).unwrap().status
            })
        })
        .await;
        assert_eq!(statuses, [200; 5]);
        let seen = seen.borrow();
        assert_eq!([seen[2], seen[3]], [seen[0], seen[1]], "each kind goes on with its own connection");
        // Zero is something to want, too.
        assert!(seen[1] != seen[0] && ![seen[0], seen[1]].contains(&seen[4]), "{seen:?}");
    });
}

/// Otherwise anybody could take a server away from all the others.
#[test]
fn a_client_that_cannot_be_shown_to_the_server_does_not_take_it_down() {
    rt::block_on(async {
        let (to, seen) = server();
        let yaml = format!(
            "sites:\n  a.test:\n    to: \"{to}\"\n    server_socket: {{ transparent: \"%[req.hdr(x-real-ip)]\" }}\n    \
             health: {{ every: 60s, observe: layer4, error_limit: 1, on_error: mark-down }}\n"
        );
        let p = proxy_with_checks(&yaml);
        let statuses = client(move || {
            let ask = |ip| one(p, format!("GET / HTTP/1.1\r\nHost: a.test\r\nX-Real-IP: {ip}\r\n\r\n").as_bytes()).unwrap().status;
            // Not an address, one of the other version of IP, and those with which the system would
            // take one of ours.
            let bad = ["me", "::1", "0.0.0.0", "255.255.255.255", "::ffff:224.0.0.1"].map(ask);
            std::thread::sleep(Duration::from_millis(1500)); // the check looks at the errors at times
            (bad, ask("127.0.0.1"))
        })
        .await;
        assert_eq!(statuses, ([503; 5], 200));
        assert_eq!(seen.borrow().last().unwrap().ip().to_string(), "127.0.0.1");
    });
}
