//! End-to-end TLS tests over real 127.0.0.1 sockets, on one thread of our runtime.
//! The server is `TlsStream` (uniproxy-tls), the client is `TlsClientStream`.

use crate::common;

use std::io;
use std::time::{Duration, Instant};

use common::{
    Ca, both, ca, client_cfg, leaf, pattern, recv_exact, recv_to_end, run, send_bytes, server_cfg,
    tcp,
};
use rustls::pki_types::ServerName;
use uniproxy_buf::Buf;
use uniproxy_rt::{self as rt, TcpListener, TcpStream};
use uniproxy_tls::{
    CertStore, Conn, RootsChoice, TLS_1_2_AND_UP, TLS_1_3_ONLY, TlsClientStream, TlsStream, client_config, server_config_with,
};

const MB: usize = 1 << 20;

/// Listener on an ephemeral 127.0.0.1 port.
fn listener() -> (TcpListener, std::net::SocketAddr) {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).expect("bind");
    let addr = l.local_addr().expect("local addr");
    (l, addr)
}

fn name(s: &str) -> ServerName<'static> {
    ServerName::try_from(s.to_string()).expect("server name")
}

/// Store with one certificate that is also the default.
fn store_with(cert: &common::Leaf) -> CertStore {
    CertStore::from_pem(cert.cert_pem.as_bytes(), cert.key_pem.as_bytes()).expect("store")
}

/// Accepts one TLS connection, with a generous handshake timeout.
async fn accept_one(
    l: &TcpListener,
    cfg: std::sync::Arc<uniproxy_tls::ServerConfig>,
) -> io::Result<TlsStream> {
    let (tcp, _peer) = l.accept().await?;
    TlsStream::accept(tcp, cfg, Duration::from_secs(10)).await
}

async fn connect_tls(
    addr: std::net::SocketAddr,
    server: &str,
    cfg: std::sync::Arc<uniproxy_tls::ClientConfig>,
) -> io::Result<TlsClientStream> {
    let tcp = TcpStream::connect(addr).await?;
    TlsClientStream::connect(tcp, name(server), cfg).await
}

#[test]
fn handshake_and_1mb_echo_both_ways_concurrently() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let (l, addr) = listener();
        let scfg = server_cfg(store_with(&srv), &[]);
        let ccfg = client_cfg(&ca.pem, &[]);

        let server = async {
            let tls = accept_one(&l, scfg).await.expect("accept");
            // Echo: every chunk read is written back until the client closes.
            let pool = rt::buf_pool();
            loop {
                let (r, b) = tls.recv(pool.get()).await;
                match r.expect("server recv") {
                    0 => break,
                    _ => {
                        let (w, _) = tls.send_all(b).await;
                        w.expect("server echo send");
                    }
                }
            }
            tls.shutdown_write().await.expect("server shutdown");
        };

        let client = async {
            let tls = connect_tls(addr, "localhost", ccfg).await.expect("connect");
            let data = pattern(0, MB);
            let echoed = both(
                async { send_bytes(&tls, &data).await.expect("client send") },
                async { recv_exact(&tls, MB).await.expect("client recv") },
            )
            .await;
            let (_, got) = echoed;
            assert_eq!(got.len(), MB);
            assert!(got == data, "echoed bytes differ from sent bytes");
            tls.shutdown_write().await.expect("client shutdown");
            assert!(recv_to_end(&tls).await.expect("clean end").is_empty());
        };

        both(server, client).await;
    });
}

#[test]
fn alpn_h2_is_negotiated_on_both_sides() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let (l, addr) = listener();
        let scfg = server_cfg(store_with(&srv), &[b"h2", b"http/1.1"]);
        let ccfg = client_cfg(&ca.pem, &[b"h2", b"http/1.1"]);
        let server = async {
            let tls = accept_one(&l, scfg).await.expect("accept");
            assert_eq!(tls.alpn(), Some(&b"h2"[..]));
        };
        let client = async {
            let tls = connect_tls(addr, "localhost", ccfg).await.expect("connect");
            assert_eq!(tls.alpn(), Some(&b"h2"[..]));
        };
        both(server, client).await;
    });
}

#[test]
fn alpn_http11_is_negotiated_when_only_it_is_offered() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let (l, addr) = listener();
        let scfg = server_cfg(store_with(&srv), &[b"h2", b"http/1.1"]);
        let ccfg = client_cfg(&ca.pem, &[b"http/1.1"]);
        let server = async {
            let tls = accept_one(&l, scfg).await.expect("accept");
            assert_eq!(tls.alpn(), Some(&b"http/1.1"[..]));
        };
        let client = async {
            let tls = connect_tls(addr, "localhost", ccfg).await.expect("connect");
            assert_eq!(tls.alpn(), Some(&b"http/1.1"[..]));
        };
        both(server, client).await;
    });
}

#[test]
fn sni_selects_the_exact_name_certificate() {
    run(async {
        let ca = ca();
        let a = leaf(&ca, &["a.test"]);
        let b = leaf(&ca, &["b.test"]);
        let mut store = CertStore::new();
        store
            .add_pem(a.cert_pem.as_bytes(), a.key_pem.as_bytes())
            .expect("add a");
        store
            .add_pem(b.cert_pem.as_bytes(), b.key_pem.as_bytes())
            .expect("add b");
        let (l, addr) = listener();
        let scfg = server_cfg(store, &[]);
        let ccfg = client_cfg(&ca.pem, &[]);
        let server = async {
            let tls = accept_one(&l, scfg).await.expect("accept");
            assert_eq!(tls.sni(), Some("b.test"));
        };
        let client = async {
            let tls = connect_tls(addr, "b.test", ccfg).await.expect("connect");
            // Client-side check: the certificate the server presented is the one for b.test.
            assert_eq!(
                tls.peer_cert_der().expect("peer cert").as_ref(),
                &b.cert_der[..]
            );
        };
        both(server, client).await;
    });
}

#[test]
fn wildcard_matches_exactly_one_label() {
    run(async {
        let ca = ca();
        let w = leaf(&ca, &["*.wild.test"]);
        // No default: a name that matches nothing must fail, so the one-label rule is observable.
        let mut store = CertStore::new();
        store
            .add_pem(w.cert_pem.as_bytes(), w.key_pem.as_bytes())
            .expect("add wildcard");

        let (l, addr) = listener();
        let scfg = server_cfg(store, &[]);
        let ccfg = client_cfg(&ca.pem, &[]);

        // One label below the wildcard: matches.
        let server = async {
            accept_one(&l, scfg.clone())
                .await
                .expect("accept app.wild.test")
        };
        let client = async {
            let tls = connect_tls(addr, "app.wild.test", ccfg.clone())
                .await
                .expect("connect");
            assert_eq!(tls.peer_cert_der().expect("peer").as_ref(), &w.cert_der[..]);
        };
        both(server, client).await;

        // Two labels below: the wildcard does not cover it, so no certificate and no default.
        let (l2, addr2) = listener();
        let server2 = async { accept_one(&l2, scfg).await };
        let client2 = async { connect_tls(addr2, "x.app.wild.test", ccfg).await };
        let (s, c) = both(server2, client2).await;
        assert!(s.is_err(), "server must refuse x.app.wild.test");
        assert!(c.is_err(), "client must not complete with x.app.wild.test");
    });
}

#[test]
fn unknown_sni_without_default_fails_the_handshake() {
    run(async {
        let ca = ca();
        let known = leaf(&ca, &["known.test"]);
        let mut store = CertStore::new();
        store
            .add_pem(known.cert_pem.as_bytes(), known.key_pem.as_bytes())
            .expect("add");
        let (l, addr) = listener();
        let scfg = server_cfg(store, &[]);
        let ccfg = client_cfg(&ca.pem, &[]);
        let (s, c) = both(async { accept_one(&l, scfg).await }, async {
            connect_tls(addr, "evil.test", ccfg).await
        })
        .await;
        assert!(
            s.is_err(),
            "server must not hand out a certificate for an unknown name"
        );
        assert!(c.is_err(), "client must not complete the handshake");
    });
}

#[test]
fn handshake_timeout_fires_for_a_silent_client() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let (l, addr) = listener();
        let scfg = server_cfg(store_with(&srv), &[]);
        let ((s, elapsed), _) = both(
            async {
                let (tcp, _) = l.accept().await.expect("accept tcp");
                let started = Instant::now();
                let r = TlsStream::accept(tcp, scfg, Duration::from_millis(200)).await;
                (r, started.elapsed())
            },
            async {
                // Connects and then says nothing at all.
                let _silent = TcpStream::connect(addr).await.expect("connect");
                rt::sleep(Duration::from_secs(2)).await;
            },
        )
        .await;
        let err = s.err().expect("handshake must fail");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "got {err}");
        assert!(
            elapsed >= Duration::from_millis(200),
            "fired before the limit: {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(1), "fired late: {elapsed:?}");
    });
}

#[test]
fn garbage_instead_of_client_hello_is_an_error_not_a_panic() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let (l, addr) = listener();
        let scfg = server_cfg(store_with(&srv), &[]);
        let (s, _) = both(async { accept_one(&l, scfg).await }, async {
            let raw = tcp(addr).await;
            // Not a TLS record: content type 0x47 is undefined.
            let junk: Vec<u8> = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec();
            let (w, _) = raw.send_all(uniproxy_buf::Buf::from_vec(junk)).await;
            let _ = w;
            rt::sleep(Duration::from_millis(100)).await;
        })
        .await;
        assert!(s.is_err(), "garbage must fail the handshake");
    });
}

/// The signature is most of the work of a handshake: nothing is signed for who will not see it.
#[test]
fn a_client_that_has_gone_gets_no_handshake() {
    run(async {
        let (l, addr) = listener();
        let config = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[]).unwrap();
        // Its first message, by a client that then gives up.
        let mut hello = Vec::new();
        rustls::ClientConnection::new(config, name("a.test")).unwrap().write_tls(&mut hello).unwrap();
        let c = TcpStream::connect(addr).await.unwrap();
        c.send_all(Buf::from_vec(hello)).await.0.unwrap();
        drop(c);
        let (tcp, _) = l.accept().await.unwrap();
        let choose = |_: Option<&str>| panic!("a certificate was wanted");
        let e = TlsStream::accept_with(tcp, None, choose, Duration::from_secs(5)).await.err().expect("no handshake");
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
    });
}

#[test]
fn truncation_without_close_notify_is_unexpected_eof() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let (l, addr) = listener();
        let scfg = server_cfg(store_with(&srv), &[]);
        let ccfg = client_cfg(&ca.pem, &[]);
        let (_, c) = both(
            async {
                let tls = accept_one(&l, scfg).await.expect("accept");
                send_bytes(&tls, b"partial").await.expect("send");
                // Drop without close_notify: the peer sees a bare TCP FIN.
                drop(tls);
            },
            async {
                let tls = connect_tls(addr, "localhost", ccfg).await.expect("connect");
                let got = recv_exact(&tls, 7).await.expect("recv 7 bytes");
                assert_eq!(got, b"partial");
                recv_to_end(&tls)
                    .await
                    .expect_err("truncation must be an error")
            },
        )
        .await;
        assert_eq!(c.kind(), io::ErrorKind::UnexpectedEof, "got {c}");
    });
}

#[test]
fn clean_close_notify_reads_ok_zero() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let (l, addr) = listener();
        let scfg = server_cfg(store_with(&srv), &[]);
        let ccfg = client_cfg(&ca.pem, &[]);
        let (_, got) = both(
            async {
                let tls = accept_one(&l, scfg).await.expect("accept");
                send_bytes(&tls, b"bye").await.expect("send");
                tls.shutdown_write().await.expect("close_notify");
            },
            async {
                let tls = connect_tls(addr, "localhost", ccfg).await.expect("connect");
                recv_to_end(&tls).await
            },
        )
        .await;
        assert_eq!(got.expect("clean end must not be an error"), b"bye");
    });
}

/// One side streams while the other side keeps a recv pending and sends nothing; then the
/// roles swap. A pending recv must not stall a send on the same stream, and vice versa.
#[test]
fn concurrent_halves_stream_then_silent_then_reversed() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let (l, addr) = listener();
        let scfg = server_cfg(store_with(&srv), &[]);
        let ccfg = client_cfg(&ca.pem, &[]);
        let data_a = pattern(0, MB);
        let data_b = pattern(7, MB);

        let server = async {
            let tls = accept_one(&l, scfg).await.expect("accept");
            // Phase 1: stream to the client while a recv stays pending until "done".
            let (sent, done) = both(async { send_bytes(&tls, &data_a).await }, async {
                recv_exact(&tls, 4).await
            })
            .await;
            sent.expect("server stream");
            assert_eq!(done.expect("server pending recv"), b"done");
            // Phase 2: receive the client's stream while our own send stays idle, then ack.
            let got = recv_exact(&tls, MB).await.expect("server receives phase 2");
            assert!(got == data_b);
            send_bytes(&tls, b"ack!").await.expect("ack");
            tls.shutdown_write().await.expect("shutdown");
        };

        let client = async {
            let tls = connect_tls(addr, "localhost", ccfg).await.expect("connect");
            // Phase 1: receive everything while sending nothing.
            let got = recv_exact(&tls, MB).await.expect("client receives phase 1");
            assert!(got == data_a);
            send_bytes(&tls, b"done").await.expect("client done");
            // Phase 2: stream to the server while a recv stays pending until the ack.
            let (sent, ack) = both(async { send_bytes(&tls, &data_b).await }, async {
                recv_exact(&tls, 4).await
            })
            .await;
            sent.expect("client stream");
            assert_eq!(ack.expect("client pending recv"), b"ack!");
            assert!(recv_to_end(&tls).await.expect("clean end").is_empty());
        };

        both(server, client).await;
    });
}

/// A client that reads late: the socket is full in the middle of a record again and again, and
/// two writers at once still send whole pieces, one after the other.
#[test]
fn large_pieces_reach_a_slow_reader_in_order() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let (l, addr) = listener();
        let (scfg, ccfg) = (server_cfg(store_with(&srv), &[]), client_cfg(&ca.pem, &[]));
        let (server, client) = both(accept_one(&l, scfg), connect_tls(addr, "localhost", ccfg)).await;
        let (server, client) = (server.expect("accept"), client.expect("connect"));

        const PIECE: usize = 64 * 1024;
        const PIECES: usize = 40;
        let write = |fill: u8| {
            let server = &server;
            async move {
                for _ in 0..PIECES {
                    let (r, left) = server.send_all(Buf::from_vec(vec![fill; PIECE])).await;
                    r.expect("send");
                    assert!(left.is_empty());
                }
            }
        };
        let read = async {
            rt::sleep(Duration::from_millis(50)).await;
            recv_exact(&client, 2 * PIECES * PIECE).await.expect("recv")
        };
        let (_, got) = both(both(write(1), write(2)), read).await;
        assert!(got.chunks(PIECE).all(|p| p.iter().all(|b| *b == p[0])), "two pieces are mixed");
        assert_eq!(got.iter().filter(|b| **b == 1).count(), PIECES * PIECE);
    });
}

#[test]
fn conn_enum_forwards_recv_send_and_shutdown_to_tls() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let (l, addr) = listener();
        let scfg = server_cfg(store_with(&srv), &[]);
        let ccfg = client_cfg(&ca.pem, &[]);
        both(
            async {
                let tls = accept_one(&l, scfg).await.expect("accept");
                let conn = Conn::Tls(tls);
                let (w, b) = conn
                    .send_all(uniproxy_buf::Buf::from_vec(b"via enum".to_vec()))
                    .await;
                w.expect("send");
                drop(b);
                conn.shutdown_write().await.expect("shutdown");
            },
            async {
                let tls = connect_tls(addr, "localhost", ccfg).await.expect("connect");
                let conn = Conn::TlsClient(tls);
                assert_eq!(recv_to_end_conn(&conn).await.expect("recv"), b"via enum");
            },
        )
        .await;
    });
}

async fn recv_to_end_conn(conn: &Conn) -> io::Result<Vec<u8>> {
    let pool = rt::buf_pool();
    let mut out = Vec::new();
    loop {
        let (r, b) = conn.recv(pool.get()).await;
        match r? {
            0 => return Ok(out),
            _ => out.extend_from_slice(b.as_slice()),
        }
    }
}

#[test]
fn insecure_skip_verify_accepts_and_webpki_roots_reject_an_unknown_ca() {
    run(async {
        let ca: Ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let (l, addr) = listener();
        let scfg = server_cfg(store_with(&srv), &[]);

        // Explicitly insecure: accepted (test backends only).
        let skip = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[])
            .expect("cfg");
        let (s, c) = both(async { accept_one(&l, scfg.clone()).await }, async {
            connect_tls(addr, "localhost", skip).await
        })
        .await;
        s.expect("server ok with skip-verify client");
        c.expect("skip-verify client connects");

        // Public roots: our private CA is not trusted, so the client must refuse.
        let (l2, addr2) = listener();
        let webpki = client_config(RootsChoice::WebPki, &[]).expect("cfg");
        let (s2, c2) = both(async { accept_one(&l2, scfg).await }, async {
            connect_tls(addr2, "localhost", webpki).await
        })
        .await;
        assert!(c2.is_err(), "webpki roots must not trust a private CA");
        assert!(s2.is_err());
    });
}

#[test]
fn negotiated_session_reports_version_cipher_and_resumption_on_both_sides() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let (l, addr) = listener();
        let scfg = server_cfg(store_with(&srv), &[b"http/1.1"]);
        // One client config for both connections, so the second one can resume the first.
        let ccfg = client_cfg(&ca.pem, &[b"http/1.1"]);
        let server = async {
            for expect_resumed in [false, true] {
                let tls = accept_one(&l, scfg.clone()).await.expect("accept");
                let n = tls.negotiated().expect("handshake done");
                assert_eq!(n.protocol, "TLSv1.3");
                assert!(matches!(n.cipher, Some("TLS_AES_128_GCM_SHA256" | "TLS_AES_256_GCM_SHA384" | "TLS_CHACHA20_POLY1305_SHA256")), "{n:?}");
                assert_eq!(n.key_bits, Some(if n.cipher == Some("TLS_AES_128_GCM_SHA256") { 128 } else { 256 }));
                assert_eq!(n.resumed, expect_resumed);
            }
        };
        let client = async {
            for expect_resumed in [false, true] {
                let tls = connect_tls(addr, "localhost", ccfg.clone()).await.expect("connect");
                let n = tls.negotiated().expect("handshake done");
                assert_eq!(n.protocol, "TLSv1.3");
                assert_eq!(n.resumed, expect_resumed);
                // TLS 1.3 session tickets arrive after the handshake and are stored on read;
                // the server then closes, so this read ends with EOF or an error.
                let _ = tls.recv(rt::buf_pool().get()).await;
            }
        };
        both(server, client).await;
    });
}

/// Server configuration accepting exactly `versions` (`tls.min_version`).
fn server_cfg_versions(
    store: CertStore,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> std::sync::Arc<rustls::ServerConfig> {
    server_config_with(std::sync::Arc::new(store), &[], versions).expect("server config")
}

/// A client that offers TLS 1.2 and nothing newer, trusting `ca_pem`.
fn tls12_only_client(ca_pem: &str) -> std::sync::Arc<rustls::ClientConfig> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    for der in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(der.expect("pem")).expect("root");
    }
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    std::sync::Arc::new(cfg)
}

/// Handshake between a TLS 1.2-only client and a server accepting `versions`: (server, client).
fn tls12_handshake(versions: &[&'static rustls::SupportedProtocolVersion]) -> (bool, bool) {
    run(async {
        let ca = ca();
        let host = leaf(&ca, &["v.test"]);
        let mut store = CertStore::new();
        store.add_pem(host.cert_pem.as_bytes(), host.key_pem.as_bytes()).expect("add");
        let (l, addr) = listener();
        let scfg = server_cfg_versions(store, versions);
        let ccfg = tls12_only_client(&ca.pem);
        let (s, c) = both(
            async { accept_one(&l, scfg).await },
            async { connect_tls(addr, "v.test", ccfg).await },
        )
        .await;
        (s.is_ok(), c.is_ok())
    })
}

#[test]
fn min_version_1_3_refuses_a_tls12_client() {
    let (server_ok, client_ok) = tls12_handshake(TLS_1_3_ONLY);
    assert!(!server_ok, "a TLS 1.3-only server accepted a TLS 1.2 client");
    assert!(!client_ok, "a TLS 1.2 client completed a handshake with a TLS 1.3-only server");
}

#[test]
fn min_version_1_2_still_accepts_a_tls12_client() {
    let (server_ok, client_ok) = tls12_handshake(TLS_1_2_AND_UP);
    assert!(server_ok && client_ok, "TLS 1.2 must stay accepted by default");
}
