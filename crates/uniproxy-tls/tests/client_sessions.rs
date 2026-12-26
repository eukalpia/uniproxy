//! The sessions that we resume with a server: only as long as a full handshake would take the certificate that the
//! session began with. After that the server has to show one again.

use crate::common;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use common::{Ca, Leaf, both, ca, ca_named, crl, leaf, leaf_validity, recv_exact, run, send_bytes};
use rustls::pki_types::ServerName;
use uniproxy_rt::{TcpListener, TcpStream};
use uniproxy_tls::{
    CertStore, ClientConfig, ClientOptions, RootsChoice, ServerConfig, TicketKeys, TlsClientStream, TlsParams, TlsStream, TlsVersion,
    client_config_with, server_config_params,
};

const BOTH: [TlsVersion; 2] = [TlsVersion::Tls12, TlsVersion::Tls13];

/// Servers that take the tickets of each other, whatever certificate they have.
fn keys() -> Arc<TicketKeys> {
    use base64::Engine;
    let key = |n: u8| base64::engine::general_purpose::STANDARD.encode([n; 80]) + "\n";
    Arc::new(TicketKeys::parse(&[key(1), key(2), key(3)].concat()).unwrap())
}

fn server(chain_pem: &str, own: &Leaf, version: TlsVersion) -> Arc<ServerConfig> {
    let store = CertStore::from_pem(chain_pem.as_bytes(), own.key_pem.as_bytes()).expect("store");
    let params = TlsParams { min: version, max: version, ticket_keys: Some(keys()), session_lifetime: Duration::from_secs(3600), ..TlsParams::default() };
    server_config_params(Arc::new(store), &[], &params, None).expect("server config")
}

fn client(ca: &Ca, crl: Option<&str>) -> Arc<ClientConfig> {
    client_config_with(ClientOptions {
        roots: RootsChoice::CustomCaPem(ca.pem.as_bytes().to_vec()),
        crl_pem: crl.map(|list| list.as_bytes().to_vec()),
        ..ClientOptions::default()
    })
    .unwrap()
}

/// One connection, on which the server says something, so that its tickets come with it.
async fn connect(server: &Arc<ServerConfig>, client: &Arc<ClientConfig>) -> io::Result<TlsClientStream> {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).expect("bind");
    let addr = l.local_addr().expect("local addr");
    let accept = async {
        let s = TlsStream::accept(l.accept().await?.0, server.clone(), Duration::from_secs(10)).await?;
        send_bytes(&s, b"x").await?;
        Ok::<_, io::Error>(s)
    };
    let connect = async {
        let c = TlsClientStream::connect(TcpStream::connect(addr).await?, ServerName::try_from("localhost").unwrap(), client.clone()).await?;
        recv_exact(&c, 1).await?;
        Ok(c)
    };
    both(accept, connect).await.1
}

fn resumed(c: &TlsClientStream) -> bool {
    c.negotiated().unwrap().resumed
}

async fn wait_until(end: time::OffsetDateTime) {
    let left = (end - time::OffsetDateTime::now_utc()).max(time::Duration::ZERO);
    uniproxy_rt::sleep(left.unsigned_abs()).await;
}

fn in_seconds(n: i64) -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc() + time::Duration::seconds(n)
}

/// HAProxy refuses every certificate of a CA whose list (`crl-file`) is too old. So do we, also when the certificate has
/// been seen before; and the reason names the list.
#[test]
fn a_session_with_a_server_is_resumed_only_while_the_revocation_list_is_current() {
    run(async {
        let (ca, other) = (ca(), ca_named("another CA"));
        let srv = leaf(&ca, &["localhost"]);
        let end = in_seconds(4);
        let ends = crl(&ca, &[], end);
        // The list of a CA that has nothing to do with this server does not matter.
        let stays = [crl(&other, &[], in_seconds(1)), crl(&ca, &[], in_seconds(7 * 24 * 3600))].concat();
        let cases = BOTH.map(|version| (server(&srv.cert_pem, &srv, version), client(&ca, Some(&ends)), client(&ca, Some(&stays))));
        for (server, ending, staying) in &cases {
            for client in [ending, staying] {
                assert!(!resumed(&connect(server, client).await.expect("the first")));
                // (And a session that comes out of a resumed one ends when that does.)
                assert!(resumed(&connect(server, client).await.expect("the second")));
                assert!(resumed(&connect(server, client).await.expect("the third")));
            }
        }
        assert!(time::OffsetDateTime::now_utc() < end, "the machine is too slow for this test");
        wait_until(end + time::Duration::seconds(1)).await;
        for (server, ending, staying) in &cases {
            let refused = connect(server, ending).await.err().expect("the list is too old").to_string();
            assert!(refused.contains("revocation list") && refused.contains("backend_tls.crl"), "{refused}");
            assert!(resumed(&connect(server, staying).await.expect("the list is current")));
        }
    });
}

#[test]
fn a_session_with_a_server_whose_certificate_has_ended_is_not_resumed() {
    run(async {
        let ca = ca();
        let end = in_seconds(4);
        let old = leaf_validity(&ca, &["localhost"], in_seconds(-60), end);
        let new = leaf(&ca, &["localhost"]);
        let cases = BOTH.map(|version| (server(&old.cert_pem, &old, version), server(&new.cert_pem, &new, version), client(&ca, None), client(&ca, None)));
        for (with_old, _, one, two) in &cases {
            for client in [one, two] {
                assert!(!resumed(&connect(with_old, client).await.expect("the first")));
                assert!(resumed(&connect(with_old, client).await.expect("the second")));
            }
        }
        assert!(time::OffsetDateTime::now_utc() < end, "the machine is too slow for this test");
        wait_until(end + time::Duration::seconds(2)).await;
        for (with_old, with_new, one, two) in &cases {
            let refused = connect(with_old, one).await.err().expect("the certificate has ended").to_string();
            assert!(refused.contains("expired"), "{refused}");
            // The server has got a new one meanwhile, and would have resumed the session.
            let c = connect(with_new, two).await.expect("a full handshake");
            assert!(!resumed(&c));
            assert_eq!(c.peer_cert_der().unwrap().as_ref(), new.cert_der);
            assert!(resumed(&connect(with_new, two).await.expect("the session with the new one")));
        }
    });
}

/// Servers send certificates that have ended along with the ones that count, for old clients.
#[test]
fn what_a_server_sends_along_with_its_chain_does_not_keep_its_sessions_from_being_resumed() {
    run(async {
        let (ca, other) = (ca(), ca_named("another CA"));
        let srv = leaf(&ca, &["localhost"]);
        let ended = leaf_validity(&other, &["cross.test"], in_seconds(-3600), in_seconds(-60));
        for version in BOTH {
            let (server, client) = (server(&[&srv.cert_pem[..], &ended.cert_pem].concat(), &srv, version), client(&ca, None));
            assert!(!resumed(&connect(&server, &client).await.expect("the first")));
            assert!(resumed(&connect(&server, &client).await.expect("the second")), "{version:?}");
        }
    });
}

/// Many connections at once each have a ticket of their own, and go on being resumed.
#[test]
fn a_busy_server_is_resumed_again_and_again() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        for version in BOTH {
            let (server, client) = (server(&srv.cert_pem, &srv, version), client(&ca, None));
            connect(&server, &client).await.expect("the first");
            for i in 0..50 {
                assert!(resumed(&connect(&server, &client).await.expect("connection")), "{version:?} {i}");
            }
        }
    });
}
