//! Benchmarks, `#[ignore]`d so `cargo test` stays fast.
//! Run with: `cargo test -p uniproxy-tls --test all -- bench:: --ignored --nocapture --test-threads=1`

use crate::common;

use std::time::{Duration, Instant};

use common::{both, ca, client_cfg, leaf, run, server_cfg};
use rustls::pki_types::ServerName;
use uniproxy_rt::{self as rt, TcpListener, TcpStream};
use uniproxy_tls::{CertStore, TlsClientStream, TlsStream};

const RECORD: usize = 16 * 1024;

#[test]
#[ignore = "benchmark"]
fn handshakes_per_second() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let store =
            CertStore::from_pem(srv.cert_pem.as_bytes(), srv.key_pem.as_bytes()).expect("store");
        let scfg = server_cfg(store, &[b"h2", b"http/1.1"]);
        let ccfg = client_cfg(&ca.pem, &[b"h2", b"http/1.1"]);
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).expect("bind");
        let addr = l.local_addr().expect("addr");
        const N: usize = 1000;

        let server = async {
            for _ in 0..N {
                let (tcp, _) = l.accept().await.expect("accept");
                let tls = TlsStream::accept(tcp, scfg.clone(), Duration::from_secs(10))
                    .await
                    .expect("handshake");
                drop(tls);
            }
        };
        let client = async {
            let started = Instant::now();
            for _ in 0..N {
                let tcp = TcpStream::connect(addr).await.expect("connect");
                let name = ServerName::try_from("localhost".to_string()).unwrap();
                let tls: TlsClientStream = TlsClientStream::connect(tcp, name, ccfg.clone())
                    .await
                    .expect("client handshake");
                drop(tls);
            }
            started.elapsed()
        };
        let ((), elapsed) = both(server, client).await;
        eprintln!(
            "full handshakes (ECDHE + ECDSA P-256 leaf, no resumption, client+server on one thread): {N} in {:?} = {:.0}/s",
            elapsed,
            N as f64 / elapsed.as_secs_f64()
        );
    });
}

#[test]
#[ignore = "benchmark"]
fn throughput_16k_records_one_thread() {
    throughput(RECORD);
}

/// As a large file goes through the proxy.
#[test]
#[ignore = "benchmark"]
fn throughput_64k_at_a_time_one_thread() {
    throughput(4 * RECORD);
}

fn throughput(piece: usize) {
    run(async move {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let store =
            CertStore::from_pem(srv.cert_pem.as_bytes(), srv.key_pem.as_bytes()).expect("store");
        let scfg = server_cfg(store, &[]);
        let ccfg = client_cfg(&ca.pem, &[]);
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).expect("bind");
        let addr = l.local_addr().expect("addr");
        const TOTAL: usize = 256 << 20;

        let server = async {
            let (tcp, _) = l.accept().await.expect("accept");
            let tls = TlsStream::accept(tcp, scfg, Duration::from_secs(10))
                .await
                .expect("hs");
            let mut sent = 0usize;
            while sent < TOTAL {
                let mut b = if piece > RECORD { rt::large_buf().expect("buffer") } else { rt::buf_pool().get() };
                b.commit(piece);
                let (r, _) = tls.send_all(b).await;
                r.expect("send");
                sent += piece;
            }
            tls.shutdown_write().await.expect("shutdown");
        };
        let client = async {
            let tcp = TcpStream::connect(addr).await.expect("connect");
            let name = ServerName::try_from("localhost".to_string()).unwrap();
            let tls = TlsClientStream::connect(tcp, name, ccfg).await.expect("hs");
            let pool = rt::buf_pool();
            let started = Instant::now();
            let mut got = 0usize;
            loop {
                let (r, b) = tls.recv(pool.get()).await;
                match r.expect("recv") {
                    0 => break,
                    n => got += n,
                }
                drop(b);
            }
            (got, started.elapsed())
        };
        let ((), (got, elapsed)) = both(server, client).await;
        assert_eq!(got, TOTAL);
        let mb = got as f64 / (1 << 20) as f64;
        eprintln!(
            "throughput: {mb:.0} MiB in {elapsed:?} = {:.0} MiB/s ({} KiB per send_all, server and client on one thread)",
            mb / elapsed.as_secs_f64(),
            piece >> 10
        );
    });
}
