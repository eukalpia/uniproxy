//! `peers` under bulk load: two proxies with large tables that learn each other's tables at the
//! same moment, and a peer that asks for a table and then never reads it.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use uniproxy_peers::{Role, Session};

use crate::support::{api, connect, free_port, start, write_config};

const TOKEN: &str = "a-token-of-the-tests-long-enough";
/// Entries each proxy counts before the link comes up.
const EACH: usize = 20_000;

fn backend() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            thread::spawn(move || {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if s.read(&mut b).unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(b[0]);
                }
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            });
        }
    });
    port
}

/// A TCP relay that passes connections on to `target` only while `open` is set; otherwise it closes
/// them at once. It keeps the link between two proxies down while their tables fill up.
fn relay(target: u16, open: Arc<AtomicBool>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        for c in l.incoming().flatten() {
            if !open.load(Ordering::SeqCst) {
                continue;
            }
            let Ok(up) = TcpStream::connect(("127.0.0.1", target)) else { continue };
            pipe(c.try_clone().unwrap(), up.try_clone().unwrap());
            pipe(up, c);
        }
    });
    port
}

fn pipe(mut from: TcpStream, mut to: TcpStream) {
    thread::spawn(move || {
        let _ = std::io::copy(&mut from, &mut to);
        let _ = to.shutdown(Shutdown::Write);
    });
}

/// Config of one proxy: `members` are the addresses to use for the two names (the local one is
/// the port the proxy listens on).
fn config(me: &str, site: u16, admin: u16, members: [u16; 2], backend: u16) -> String {
    format!(
        "listen:\n  http: \"127.0.0.1:{site}\"\n  admin: \"127.0.0.1:{admin}\"\napi:\n  token: {TOKEN}\n\
         peers:\n  pp:\n    localpeer: {me}\n    members:\n      pa: {{ address: \"127.0.0.1:{}\" }}\n      pb: {{ address: \"127.0.0.1:{}\" }}\n\
         stick_tables:\n  t: {{ type: string, len: 256, size: 100k, expire: 10m, store: [\"gpc0\"], peers: pp }}\n\
         sites:\n  a.test:\n    to: [\"127.0.0.1:{backend}\"]\n    http_request:\n      - \"track-sc0 hdr(x-key) table t\"\n      - \"sc-inc-gpc0(0)\"\n",
        members[0], members[1]
    )
}

/// `n` requests on one connection, each with a key of its own that starts with `prefix`.
fn burst(site: u16, prefix: &str, n: usize) {
    let mut s = connect(site);
    let pad = "x".repeat(180);
    for i in 0..n {
        s.write_all(format!("GET / HTTP/1.1\r\nHost: a.test\r\nX-Key: {prefix}-{i:06}-{pad}\r\n\r\n").as_bytes()).unwrap();
        let mut got = Vec::new();
        let mut b = [0u8; 256];
        while !got.ends_with(b"\r\n\r\n") {
            let k = s.read(&mut b).expect("an answer");
            assert!(k > 0, "the proxy closed the connection");
            got.extend_from_slice(&b[..k]);
        }
    }
}

/// The number of entries the proxy on `admin` holds in table `t`.
fn used(admin: u16) -> usize {
    let dump = api(admin, TOKEN, "show table t");
    let head = dump.lines().next().unwrap_or_default();
    head.split("used:").nth(1).and_then(|v| v.split(',').next()).and_then(|v| v.trim().parse().ok()).unwrap_or(0)
}

#[test]
fn two_large_tables_learned_at_the_same_moment_both_end_with_the_union() {
    let be = backend();
    let (pa, pb) = (free_port(), free_port());
    let (sa, sb) = (free_port(), free_port());
    let (ma, mb) = (free_port(), free_port());
    let open = Arc::new(AtomicBool::new(false));
    let to_b = relay(pb, open.clone());
    let to_a = relay(pa, open.clone());
    let cfg_a = write_config("bulk-a", &config("pa", sa, ma, [pa, to_b], be));
    let cfg_b = write_config("bulk-b", &config("pb", sb, mb, [to_a, pb], be));
    let _a = start(&cfg_a);
    let _b = start(&cfg_b);
    // Each fills its own table while the other is out of reach.
    burst(sa, "a", EACH);
    burst(sb, "b", EACH);
    assert_eq!(used(ma), EACH);
    assert_eq!(used(mb), EACH);

    // Both links come up together: each side has a table to send that the other asks for.
    open.store(true, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let (x, y) = (used(ma), used(mb));
        if x == 2 * EACH && y == 2 * EACH {
            break;
        }
        assert!(Instant::now() < deadline, "after 90 s the tables hold {x} and {y} entries, not {}", 2 * EACH);
        thread::sleep(Duration::from_millis(500));
    }
}

/// A peer that asks for a table and then never reads a byte of it. Its session ends at the
/// timeout; the proxy keeps serving meanwhile.
#[test]
fn a_peer_that_never_reads_is_dropped_and_the_proxy_keeps_serving() {
    let be = backend();
    let (pa, dead) = (free_port(), free_port());
    let (sa, ma) = (free_port(), free_port());
    let cfg = write_config("silent-a", &config("pa", sa, ma, [pa, dead], be));
    let _a = start(&cfg);
    burst(sa, "a", EACH / 4);
    let before = used(ma);

    // The stranger is named as the other member, and asks for everything.
    let mut link = connect(pa);
    link.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    let mut s = Session::new(Role::Connect, "pb", "pa").unwrap();
    let mut buf = [0u8; 65536];
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut asked = false;
    while !asked {
        assert!(Instant::now() < deadline, "the handshake did not complete");
        while let Some(frame) = s.poll_output() {
            link.write_all(&frame).unwrap();
        }
        if let Ok(k) = link.read(&mut buf) {
            if k == 0 {
                panic!("the proxy closed the link during the handshake");
            }
            s.feed(&buf[..k]);
        }
        if s.is_established() && s.request_resync() {
            asked = true;
        }
    }
    while let Some(frame) = s.poll_output() {
        link.write_all(&frame).unwrap();
    }
    // From here it never reads. The proxy must close the link on its own, and still answer.
    thread::sleep(Duration::from_secs(12));
    assert_eq!(used(ma), before, "the proxy still has its table");
    burst(sa, "again", 10);
    link.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut rest = Vec::new();
    let closed = link.read_to_end(&mut rest).is_ok();
    assert!(closed, "the link should end by the proxy's timeout");
}
