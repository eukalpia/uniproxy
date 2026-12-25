//! What a handshake keeps for the rules (`Keep`): nothing until a rule asks, then the ClientHello
//! as sent, the SNI sent to a backend, and the name of the certificate shown. Real sockets.
//! One test does all of it in turn: the setting is process-wide.

use crate::common::{self, ca, leaf, run};
use std::time::Duration;

use uniproxy_rt::{TcpListener, TcpStream};
use uniproxy_tls::{Keep, ListenerCerts, ServedCerts, TlsClientStream, TlsStream, kept, server_config_with, set_keep};
use rustls::pki_types::ServerName;

#[test]
fn a_handshake_keeps_only_what_a_rule_asked_for() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        // A server whose certificate has a configured name, as a file of the configuration.
        let served: std::sync::Arc<ServedCerts> = std::sync::Arc::new(ServedCerts::default());
        let listener: ListenerCerts = served.listener();
        assert!(listener.add("certs/site.pem", srv.cert_pem.as_bytes(), srv.key_pem.as_bytes(), &[]).unwrap().is_empty());
        listener.publish();
        let cfg = server_config_with(listener.resolver(), &[], uniproxy_tls::TLS_1_2_AND_UP).unwrap();
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = l.local_addr().unwrap();

        // The client side of a handshake: a fresh TCP connection each time.
        async fn both_sides(
            l: &TcpListener,
            addr: std::net::SocketAddr,
            cfg: std::sync::Arc<uniproxy_tls::ServerConfig>,
            client_cfg: std::sync::Arc<uniproxy_tls::ClientConfig>,
        ) -> (TlsStream, TlsClientStream) {
            let (server, client) = common::both(
                async {
                    let (tcp, _) = l.accept().await.unwrap();
                    // The path the sites and the TCP listeners take: the configuration is chosen by SNI.
                    TlsStream::accept_with(tcp, None, |_| cfg, Duration::from_secs(10)).await.unwrap()
                },
                async {
                    let tcp = TcpStream::connect(addr).await.unwrap();
                    TlsClientStream::connect(tcp, ServerName::try_from("localhost".to_string()).unwrap(), client_cfg).await.unwrap()
                },
            )
            .await;
            (server, client)
        }
        let client_cfg = common::client_cfg(&ca.pem, &[]);

        // Nothing is asked: nothing is kept.
        set_keep(Keep::default());
        assert_eq!(kept(), Keep::default());
        let (s, c) = both_sides(&l, addr, cfg.clone(), client_cfg.clone()).await;
        assert!(s.client_hello().is_none());
        assert!(s.peer_chain_der().is_none());
        assert!(s.presented().unwrap().name().is_none());
        assert!(c.sent_sni().is_none());

        // A rule reads the hello, the SNI to the backend and the certificate's name.
        set_keep(Keep { client_hello: true, certs: false, server_name: true, cert_name: true });
        let (s, c) = both_sides(&l, addr, cfg.clone(), client_cfg.clone()).await;
        let hello = s.client_hello().expect("kept hello");
        assert_eq!(hello[0], 0x16, "a handshake record");
        assert_eq!(hello[5], 0x01, "a ClientHello");
        let record_len = usize::from(u16::from_be_bytes([hello[3], hello[4]]));
        assert_eq!(hello.len(), 5 + record_len, "exactly the first record, nothing after it");
        assert!(hello.windows(9).any(|w| w == b"localhost"), "the SNI is in the hello");
        assert_eq!(c.sent_sni(), Some("localhost"));
        assert_eq!(s.presented().unwrap().name(), Some("certs/site.pem"));

        // A ClientHello that comes in several records (RFC 8446, 5.1): a relay splits the client's first
        // record, and the kept hello is all of those records, and nothing after them.
        let relay = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let (sent_tx, sent_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut from_client, _) = relay.accept().unwrap();
            let mut to_server = std::net::TcpStream::connect(addr).unwrap();
            let mut head = [0u8; 5];
            from_client.read_exact(&mut head).unwrap();
            let mut body = vec![0u8; usize::from(u16::from_be_bytes([head[3], head[4]]))];
            from_client.read_exact(&mut body).unwrap();
            let mut sent = Vec::new();
            for piece in body.chunks(100) {
                let record = [&[0x16, 0x03, 0x01][..], &(piece.len() as u16).to_be_bytes(), piece].concat();
                to_server.write_all(&record).unwrap();
                sent.extend_from_slice(&record);
            }
            sent_tx.send(sent).unwrap();
            let (mut back_from, mut back_to) = (to_server.try_clone().unwrap(), from_client.try_clone().unwrap());
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut from_client, &mut to_server);
            });
            let _ = std::io::copy(&mut back_from, &mut back_to);
        });
        set_keep(Keep { client_hello: true, certs: false, server_name: true, cert_name: true });
        let (s, c) = common::both(
            async {
                let (tcp, _) = l.accept().await.unwrap();
                TlsStream::accept_with(tcp, None, |_| cfg.clone(), Duration::from_secs(10)).await.unwrap()
            },
            async {
                let tcp = TcpStream::connect(relay_addr).await.unwrap();
                TlsClientStream::connect(tcp, ServerName::try_from("localhost".to_string()).unwrap(), client_cfg.clone()).await.unwrap()
            },
        )
        .await;
        let sent = sent_rx.recv().unwrap();
        assert!(sent.len() > 2 * 100, "the hello was split into several records");
        assert_eq!(s.client_hello().expect("kept hello"), &sent[..], "every record of the hello, nothing after it");
        assert_eq!(c.sent_sni(), Some("localhost"));
        set_keep(Keep::default());
    });
}
