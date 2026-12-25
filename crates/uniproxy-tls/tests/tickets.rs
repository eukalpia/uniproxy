//! Session ticket keys from a file (`tls-ticket-keys`): two servers that read the same file resume
//! each other's sessions, the penultimate key seals, every key of the file opens, and a file that
//! is wrong is an error that names its line and never shows the key.

use crate::common;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use common::{Ca, Leaf, both, ca, leaf, recv_exact, run, send_bytes};
use rustls::pki_types::ServerName;
use uniproxy_rt::{TcpListener, TcpStream};
use uniproxy_tls::{
    CertStore, ClientAuthPem, ClientConfig, ClientOptions, RootsChoice, ServerConfig, TicketKeys, TlsClientStream, TlsParams, TlsStream, TlsVersion,
    client_config_with, server_config_params,
};

/// A key of `len` random bytes, in base64 as `openssl base64 -A` writes it.
fn key(len: usize) -> String {
    let mut bytes = vec![0u8; len];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).expect("random");
    base64(&bytes)
}

fn base64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// A file of these keys, one per line.
fn file(keys: &[&str]) -> String {
    keys.iter().map(|k| format!("{k}\n")).collect()
}

fn keys_of(text: &str) -> Arc<TicketKeys> {
    Arc::new(TicketKeys::parse(text).expect("a good file"))
}

fn params(keys: Option<Arc<TicketKeys>>, min: TlsVersion, max: TlsVersion) -> TlsParams {
    TlsParams { min, max, ticket_keys: keys, ..TlsParams::default() }
}

fn server(srv: &Leaf, p: &TlsParams) -> Arc<ServerConfig> {
    let store = CertStore::from_pem(srv.cert_pem.as_bytes(), srv.key_pem.as_bytes()).expect("store");
    server_config_params(Arc::new(store), &[], p, None).expect("server config")
}

fn client(ca: &Ca, min: TlsVersion, max: TlsVersion) -> Arc<ClientConfig> {
    let o = ClientOptions {
        roots: RootsChoice::CustomCaPem(ca.pem.as_bytes().to_vec()),
        params: params(None, min, max),
        ..ClientOptions::default()
    };
    client_config_with(o).unwrap()
}

async fn handshake(cfg: Arc<ServerConfig>, client: Arc<ClientConfig>) -> (io::Result<TlsStream>, io::Result<TlsClientStream>) {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).expect("bind");
    let addr = l.local_addr().expect("local addr");
    let server = async {
        let (tcp, _) = l.accept().await?;
        TlsStream::accept(tcp, cfg, Duration::from_secs(10)).await
    };
    let connect = async {
        let tcp = TcpStream::connect(addr).await?;
        TlsClientStream::connect(tcp, ServerName::try_from("localhost".to_string()).unwrap(), client).await
    };
    both(server, connect).await
}

/// Whether a client that holds the ticket of `first` resumes on `second`. The client takes the
/// ticket in while it reads, as in `params.rs`.
async fn resumes(first: Arc<ServerConfig>, second: Arc<ServerConfig>, client: Arc<ClientConfig>) -> bool {
    let (s, c) = handshake(first, client.clone()).await;
    let (s, c) = (s.expect("first server"), c.expect("first client"));
    both(send_bytes(&s, b"x"), recv_exact(&c, 1)).await.0.expect("send");
    let (_s, c) = handshake(second, client).await;
    c.expect("second handshake").negotiated().unwrap().resumed
}

const BOTH: [(TlsVersion, TlsVersion); 2] = [(TlsVersion::Tls12, TlsVersion::Tls12), (TlsVersion::Tls13, TlsVersion::Tls13)];

#[test]
fn two_servers_with_the_same_file_resume_each_others_sessions() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let text = file(&[&key(80), &key(80), &key(80)]);
        for (min, max) in BOTH {
            let a = server(&srv, &params(Some(keys_of(&text)), min, max));
            let b = server(&srv, &params(Some(keys_of(&text)), min, max));
            assert!(resumes(a, b, client(&ca, min, max)).await, "{min:?}");
        }
    });
}

#[test]
fn a_server_with_other_keys_does_not_resume() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let a = file(&[&key(48), &key(48), &key(48)]);
        let b = file(&[&key(48), &key(48), &key(48)]);
        for (min, max) in BOTH {
            let first = server(&srv, &params(Some(keys_of(&a)), min, max));
            let other = server(&srv, &params(Some(keys_of(&b)), min, max));
            assert!(!resumes(first, other, client(&ca, min, max)).await, "{min:?}");
        }
    });
}

#[test]
fn the_penultimate_key_seals_and_every_key_of_the_file_opens() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let (k1, k2, k3, k4, k5) = (key(80), key(80), key(80), key(80), key(80));
        for (min, max) in BOTH {
            // The first server seals with its penultimate key, k2.
            let sealer = server(&srv, &params(Some(keys_of(&file(&[&k1, &k2, &k3]))), min, max));
            // Second file holds k2 as its first key: it opens k2's tickets, and seals with k4.
            let opener = server(&srv, &params(Some(keys_of(&file(&[&k2, &k3, &k4]))), min, max));
            assert!(resumes(sealer.clone(), opener, client(&ca, min, max)).await, "k2 is in the file: {min:?}");
            // A file that has k3 (the last key of the sealer, not its penultimate) and not k2 opens none of
            // the sealer's tickets: only the penultimate key seals.
            let stranger = server(&srv, &params(Some(keys_of(&file(&[&k3, &k4, &k5]))), min, max));
            assert!(!resumes(sealer, stranger, client(&ca, min, max)).await, "no k2 in the file: {min:?}");
        }
    });
}

/// What the client has shown is in the ticket, and rustls asks nobody for a certificate again.
#[test]
fn a_ticket_does_not_open_a_server_that_asks_clients_for_more() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let text = file(&[&key(80), &key(80), &key(80)]);
        for (min, max) in BOTH {
            let open = server(&srv, &params(Some(keys_of(&text)), min, max));
            let store = CertStore::from_pem(srv.cert_pem.as_bytes(), srv.key_pem.as_bytes()).expect("store");
            let auth = ClientAuthPem { ca_pem: ca.pem.as_bytes(), required: true, crl_pem: None, verify_pem: None };
            let closed = server_config_params(Arc::new(store), &[], &params(Some(keys_of(&text)), min, max), Some(auth)).unwrap();
            let client = client(&ca, min, max);
            assert!(resumes(open.clone(), open, client.clone()).await, "{min:?}");
            assert!(handshake(closed, client).await.0.is_err(), "it has no certificate: {min:?}");
        }
    });
}

/// The error of a file, and its text.
fn refused(text: &str) -> String {
    TicketKeys::parse(text).expect_err("a bad file is refused").to_string()
}

#[test]
fn a_bad_file_is_an_error_with_its_line_and_no_key_in_it() {
    let good = (key(48), key(48), key(48));
    // Not base64.
    let text = format!("{}\n{}\nnot base64!!\n", good.0, good.1);
    let e = refused(&text);
    assert!(e.contains("строка 3:") && e.contains("base64"), "{e}");
    // Two keys are too few.
    let e = refused(&file(&[&good.0, &good.1]));
    assert!(e.contains("не меньше 3"), "{e}");
    // A key of 47 bytes.
    let short = base64(&[7u8; 47]);
    let e = refused(&file(&[&good.0, &good.1, &short]));
    assert!(e.contains("строка 3:") && e.contains("47"), "{e}");
    // AES-128 and AES-256 keys in one file.
    let e = refused(&file(&[&good.0, &good.1, &key(80)]));
    assert!(e.contains("строка 3:") && e.contains("не той длины"), "{e}");
    // The same name twice: the first 16 bytes of the key.
    let twin = base64(&[&[9u8; 16][..], &[1u8; 32][..]].concat());
    let twin2 = base64(&[&[9u8; 16][..], &[2u8; 32][..]].concat());
    let e = refused(&file(&[&twin, &good.1, &twin2]));
    assert!(e.contains("строка 3:") && e.contains("имя"), "{e}");
    // An empty line in the middle.
    let e = refused(&format!("{}\n\n{}\n{}\n", good.0, good.1, good.2));
    assert!(e.contains("строка 2:"), "{e}");
    // The key bytes are not in any message.
    for e in [refused(&format!("{}\n{}\n", good.0, good.1)), refused(&file(&[&good.0, &good.1, &short]))] {
        assert!(!e.contains(&good.0) && !e.contains(&good.1), "{e}");
    }
}

/// A server with the session settings of `tune.ssl`.
fn sessions(srv: &Leaf, tickets: bool, cache: usize, lifetime: Duration, min: TlsVersion, max: TlsVersion) -> Arc<ServerConfig> {
    let p = TlsParams { tickets, session_cache: cache, session_lifetime: lifetime, min, max, ..TlsParams::default() };
    server(srv, &p)
}

#[test]
fn a_session_id_is_resumed_only_while_the_cache_keeps_it() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        for (min, max) in BOTH {
            // No cache: no session IDs, so a client without tickets does not resume.
            let none = sessions(&srv, false, 0, Duration::from_secs(300), min, max);
            assert!(!resumes(none.clone(), none, client(&ca, min, max)).await, "cachesize 0: {min:?}");
            // Lifetime of zero: a stored session is already too old.
            let old = sessions(&srv, false, 20_000, Duration::ZERO, min, max);
            assert!(!resumes(old.clone(), old, client(&ca, min, max)).await, "lifetime 0: {min:?}");
            // A full cache: those who came later push the first one out.
            let few = sessions(&srv, false, 2, Duration::from_secs(300), min, max);
            let clients = [(); 3].map(|()| client(&ca, min, max));
            for client in &clients {
                let (s, c) = handshake(few.clone(), client.clone()).await;
                both(send_bytes(&s.expect("s"), b"x"), recv_exact(&c.expect("c"), 1)).await.0.expect("send");
            }
            let [first, _, last] = clients;
            for (client, kept) in [(last, true), (first, false)] {
                let (_s, c) = handshake(few.clone(), client).await;
                assert_eq!(c.expect("again").negotiated().unwrap().resumed, kept, "{min:?}");
            }
        }
    });
}

#[test]
fn a_ticket_older_than_the_lifetime_is_not_opened() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        for (min, max) in BOTH {
            let zero = sessions(&srv, true, 20_000, Duration::ZERO, min, max);
            assert!(!resumes(zero.clone(), zero, client(&ca, min, max)).await, "a ticket of lifetime 0: {min:?}");
            let long = sessions(&srv, true, 20_000, Duration::from_secs(3600), min, max);
            assert!(resumes(long.clone(), long, client(&ca, min, max)).await, "a ticket of an hour: {min:?}");
        }
    });
}
