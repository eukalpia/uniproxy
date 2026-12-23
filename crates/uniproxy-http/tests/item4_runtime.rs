//! `prefer_last_server` and `pool_max_conn` on HTTP routes, end to end.

use crate::support;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

fn opts() -> HttpOptions {
    HttpOptions::default()
}

fn two_on_one_connection(addr: std::net::SocketAddr, n: usize) -> Vec<Vec<u8>> {
    let mut s = connect(addr);
    let mut pending = Vec::new();
    (0..n)
        .map(|_| {
            use std::io::Write;
            s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            read_resp(&mut s, &mut pending, false).unwrap().body
        })
        .collect()
}

#[test]
fn prefer_last_server_keeps_a_client_connection_on_its_server() {
    rt::block_on(async {
        let b0 = backend(|_| ok("b0"));
        let b1 = backend(|_| ok("b1"));
        let base = format!(
            "sites:\n  a.test:\n    to: [\"{}\", \"{}\"]\n    balance: round-robin\n    health: off\n",
            b0.addr, b1.addr
        );
        let plain = proxy(&base, opts());
        let sticky = proxy(&format!("{base}    prefer_last_server: true\n"), opts());
        let (rr, last) = client(move || (two_on_one_connection(plain, 4), two_on_one_connection(sticky, 4))).await;
        let distinct: std::collections::HashSet<_> = rr.iter().collect();
        assert_eq!(distinct.len(), 2, "round-robin alternates on one connection: {rr:?}");
        assert!(last.windows(2).all(|w| w[0] == w[1]), "prefer_last_server stays on one server: {last:?}");
    });
}

#[test]
fn pool_max_conn_zero_opens_a_new_server_connection_every_time() {
    rt::block_on(async {
        let b = backend(|_| ok("b"));
        let cfg = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    health: off\n    pool_max_conn: 0\n", b.addr);
        let p = proxy(&cfg, opts());
        client(move || {
            for _ in 0..3 {
                one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            }
        })
        .await;
        assert_eq!(b.connections.get(), 3, "no idle connection is kept");
    });
}
