//! Early data of clients (`allow-0rtt`) over real sockets: it is read before the handshake is over, it is known to be
//! early until then, and a recording of it is worth nothing.

use crate::common;

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream as StdStream};
use std::sync::Arc;
use std::time::Duration;

use common::{Ca, Leaf, both, ca, leaf, recv_exact, run, send_bytes};
use rustls::pki_types::ServerName;
use uniproxy_rt::{self as rt, TcpListener};
use uniproxy_tls::{CertStore, ClientAuthPem, ClientConfig, Ignored, ServerConfig, TlsParams, TlsStream, TlsVersion, server_config_params};

const LIMIT: Duration = Duration::from_secs(10);

fn server(own: &Leaf, change: impl FnOnce(&mut TlsParams), client: Option<&Ca>) -> Arc<ServerConfig> {
    let store = CertStore::from_pem(own.cert_pem.as_bytes(), own.key_pem.as_bytes()).unwrap();
    let mut params = TlsParams { early_data: true, session_lifetime: Duration::from_secs(3600), ..TlsParams::default() };
    change(&mut params);
    let auth = client.map(|ca| ClientAuthPem { ca_pem: ca.pem.as_bytes(), required: false, crl_pem: None, verify_pem: None, ignored: Ignored::default() });
    server_config_params(Arc::new(store), &[b"http/1.1"], &params, auth).unwrap()
}

fn client(ca: &Ca) -> Arc<ClientConfig> {
    let mut config = (*common::client_cfg(&ca.pem, &[b"http/1.1"])).clone();
    config.enable_early_data = true;
    // (These tests drive rustls themselves.)
    config.resumption = rustls::client::Resumption::default();
    Arc::new(config)
}

/// A client on a thread of its own, step by step.
struct Peer {
    conn: rustls::ClientConnection,
    tcp: Wire,
}

/// A socket that keeps what was sent.
struct Wire {
    tcp: StdStream,
    sent: Vec<u8>,
}

impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tcp.read(buf)
    }
}

impl Write for Wire {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = self.tcp.write(data)?;
        self.sent.extend_from_slice(&data[..n]);
        Ok(n)
    }

    /// All records in one piece, as a client sends them.
    fn write_vectored(&mut self, records: &[io::IoSlice<'_>]) -> io::Result<usize> {
        self.write(&records.iter().flat_map(|r| r.iter().copied()).collect::<Vec<u8>>())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

impl Peer {
    fn new(addr: SocketAddr, config: &Arc<ClientConfig>) -> Peer {
        let tcp = StdStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(LIMIT)).unwrap();
        let conn = rustls::ClientConnection::new(config.clone(), ServerName::try_from("localhost").unwrap()).unwrap();
        Peer { conn, tcp: Wire { tcp, sent: Vec::new() } }
    }

    /// Sends the first message with `data` in it. False: the session does not allow that.
    fn begin(&mut self, data: &[u8]) -> bool {
        let Some(mut early) = self.conn.early_data() else { return false };
        early.write_all(data).unwrap();
        while self.conn.wants_write() {
            self.conn.write_tls(&mut self.tcp).unwrap();
        }
        true
    }

    fn read(&mut self, n: usize) -> io::Result<Vec<u8>> {
        let mut got = vec![0; n];
        rustls::Stream::new(&mut self.conn, &mut self.tcp).read_exact(&mut got)?;
        Ok(got)
    }

    fn write(&mut self, data: &[u8]) {
        rustls::Stream::new(&mut self.conn, &mut self.tcp).write_all(data).unwrap();
    }
}

/// Gives `config` a session with the server, as an ordinary connection does.
async fn visit(l: &TcpListener, server: &Arc<ServerConfig>, config: &Arc<ClientConfig>) {
    let (addr, config) = (l.local_addr().unwrap(), config.clone());
    let visitor = std::thread::spawn(move || {
        let mut peer = Peer::new(addr, &config);
        assert_eq!(peer.read(5).unwrap(), b"hello");
    });
    let s = accept(l, server).await.expect("an ordinary client");
    assert!(s.early_data().is_none());
    send_bytes(&s, b"hello").await.unwrap();
    s.shutdown_write().await.unwrap();
    visitor.join().unwrap();
}

async fn accept(l: &TcpListener, server: &Arc<ServerConfig>) -> io::Result<TlsStream> {
    let (tcp, _) = l.accept().await?;
    TlsStream::accept_with(tcp, None, |_| server.clone(), LIMIT).await
}

fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap()
}

#[test]
fn early_data_is_read_and_answered_before_the_handshake_is_over() {
    run(async {
        let ca = ca();
        let own = leaf(&ca, &["localhost"]);
        let (l, server, config) = (listener(), server(&own, |_| {}, None), client(&ca));
        visit(&l, &server, &config).await;

        let (addr, config) = (l.local_addr().unwrap(), config.clone());
        let (heard, answered) = std::sync::mpsc::channel();
        let peer = std::thread::spawn(move || {
            let mut peer = Peer::new(addr, &config);
            assert!(peer.begin(b"early"));
            // Nothing is read, and so the handshake stays where it is, until the server has the data.
            answered.recv_timeout(LIMIT).unwrap();
            assert_eq!(peer.read(6).unwrap(), b"answer");
            assert!(peer.conn.is_early_data_accepted());
            peer.write(b"late");
            assert_eq!(peer.read(3).unwrap(), b"bye");
        });
        let s = accept(&l, &server).await.expect("accepted with its early data");
        let early = s.early_data().expect("there is some");
        assert!(early.is_pending() && s.negotiated().unwrap().resumed);
        assert_eq!((s.alpn(), s.sni()), (Some(&b"http/1.1"[..]), Some("localhost")));
        assert_eq!(recv_exact(&s, 5).await.unwrap(), b"early");
        send_bytes(&s, b"answer").await.unwrap();
        assert!(early.is_pending(), "the client has not said a word since");
        heard.send(()).unwrap();
        rt::timeout(LIMIT, early.finish()).await.unwrap().unwrap();
        assert!(!early.is_pending());
        assert_eq!(recv_exact(&s, 4).await.unwrap(), b"late");
        send_bytes(&s, b"bye").await.unwrap();
        s.shutdown_write().await.unwrap();
        peer.join().unwrap();
    });
}

/// Whoever waits for the end of the handshake hears of it when somebody else reads, and what comes in one piece with the
/// end of it is not lost.
#[test]
fn a_reader_ends_the_handshake_for_those_who_wait() {
    run(async {
        let ca = ca();
        let own = leaf(&ca, &["localhost"]);
        let (l, server, config) = (listener(), server(&own, |_| {}, None), client(&ca));
        visit(&l, &server, &config).await;
        let (addr, config) = (l.local_addr().unwrap(), config.clone());
        let peer = std::thread::spawn(move || {
            let mut peer = Peer::new(addr, &config);
            assert!(peer.begin(&common::pattern(0, 12_000)));
            peer.write(&common::pattern(12_000, 50_000));
            assert_eq!(peer.read(1).unwrap(), b"x");
        });
        let s = accept(&l, &server).await.unwrap();
        let early = s.early_data().unwrap();
        let read = recv_exact(&s, 62_000);
        let (got, ()) = both(read, async {
            both(early.finished(), early.finished()).await;
            assert!(!early.is_pending());
        })
        .await;
        assert!(got.unwrap() == common::pattern(0, 62_000));
        send_bytes(&s, b"x").await.unwrap();
        peer.join().unwrap();
    });
}

/// Somebody has recorded what a client has sent, and sends it again: to the same server that has taken it, and at the
/// same time as the client.
#[test]
fn a_recording_of_early_data_is_not_read() {
    run(async {
        let ca = ca();
        let own = leaf(&ca, &["localhost"]);
        let (l, server, config) = (listener(), server(&own, |_| {}, None), client(&ca));
        visit(&l, &server, &config).await;
        let addr = l.local_addr().unwrap();
        let config = config.clone();
        let (say, recorded) = std::sync::mpsc::channel();
        let peer = std::thread::spawn(move || {
            let mut peer = Peer::new(addr, &config);
            assert!(peer.begin(b"pay 100"));
            say.send(peer.tcp.sent.clone()).unwrap();
            assert_eq!(peer.read(4).unwrap(), b"paid");
        });
        let s = accept(&l, &server).await.unwrap();
        assert_eq!(recv_exact(&s, 7).await.unwrap(), b"pay 100");
        let recording = recorded.recv().unwrap();
        for when in ["before the handshake of the client is over", "after it"] {
            let mut thief = StdStream::connect(addr).unwrap();
            thief.write_all(&recording).unwrap();
            thief.shutdown(std::net::Shutdown::Write).unwrap();
            // It gets a handshake like everybody, and cannot go on with that.
            let again = accept(&l, &server).await;
            assert!(again.is_err(), "{when}: {:?}", again.ok().map(|s| s.early_data()));
            if s.early_data().unwrap().is_pending() {
                send_bytes(&s, b"paid").await.unwrap();
                s.early_data().unwrap().finish().await.unwrap();
            }
        }
        peer.join().unwrap();
    });
}

/// A client whose early data was not taken (this server does not know its session) sends it again by itself.
#[test]
fn a_client_with_a_session_that_is_gone_is_served_as_ever() {
    run(async {
        let ca = ca();
        let own = leaf(&ca, &["localhost"]);
        let (l, config) = (listener(), client(&ca));
        visit(&l, &server(&own, |_| {}, None), &config).await;
        let another = server(&own, |_| {}, None);
        let (addr, config) = (l.local_addr().unwrap(), config.clone());
        let peer = std::thread::spawn(move || {
            let mut peer = Peer::new(addr, &config);
            assert!(peer.begin(b"early"));
            peer.conn.complete_io(&mut peer.tcp).unwrap();
            assert!(!peer.conn.is_early_data_accepted());
            peer.write(b"later");
            assert_eq!(peer.read(1).unwrap(), b"x");
        });
        let s = accept(&l, &another).await.unwrap();
        assert!(s.early_data().is_none());
        assert_eq!(recv_exact(&s, 5).await.unwrap(), b"later");
        send_bytes(&s, b"x").await.unwrap();
        peer.join().unwrap();
    });
}

/// Without the option no client is told that it may send early data. Nor is one that has to show a certificate, nor one
/// that speaks TLS 1.2.
#[test]
fn early_data_is_offered_only_where_it_is_wanted() {
    run(async {
        let ca = ca();
        let own = leaf(&ca, &["localhost"]);
        let cases = [
            ("off", server(&own, |p| p.early_data = false, None)),
            ("with client certificates", server(&own, |_| {}, Some(&ca))),
            ("TLS 1.2", server(&own, |p| p.max = TlsVersion::Tls12, None)),
        ];
        for (what, server) in &cases {
            let (l, config) = (listener(), client(&ca));
            visit(&l, server, &config).await;
            let (addr, config) = (l.local_addr().unwrap(), config.clone());
            let peer = std::thread::spawn(move || {
                let mut peer = Peer::new(addr, &config);
                assert!(!peer.begin(b"early"));
                assert_eq!(peer.read(1).unwrap(), b"x");
            });
            let s = accept(&l, server).await.unwrap();
            assert!(s.early_data().is_none(), "{what}");
            assert!(s.negotiated().unwrap().resumed, "{what}: sessions go on being resumed");
            send_bytes(&s, b"x").await.unwrap();
            peer.join().unwrap();
        }
    });
}

/// The other side of it: what we say to a server first goes with the first message, if the server has allowed it.
#[test]
fn a_server_gets_the_first_request_with_the_first_message() {
    use uniproxy_tls::{ClientOptions, RootsChoice, TlsClientStream, client_config_with};
    run(async {
        let ca = ca();
        let own = leaf(&ca, &["localhost"]);
        let options = |early_data| ClientOptions { roots: RootsChoice::CustomCaPem(ca.pem.as_bytes().to_vec()), alpn: vec![b"http/1.1".to_vec()], early_data, ..ClientOptions::default() };
        let l = listener();
        let (takes, takes_not) = (server(&own, |_| {}, None), server(&own, |p| p.early_data = false, None));
        let connect = async |server: &Arc<ServerConfig>, client: &Arc<ClientConfig>, first: &[u8]| {
            let addr = l.local_addr().unwrap();
            let ours = async {
                let tcp = rt::TcpStream::connect(addr).await.unwrap();
                let c = TlsClientStream::connect_saying(tcp, ServerName::try_from("localhost").unwrap(), client.clone(), first).await.unwrap();
                let said = c.take_said();
                assert!(!c.take_said(), "once");
                if !said {
                    send_bytes(&c, first).await.unwrap();
                }
                assert_eq!(recv_exact(&c, 2).await.unwrap(), b"ok");
                said
            };
            let theirs = async {
                let s = accept(&l, server).await.unwrap();
                let is_early = s.early_data().is_some();
                assert!(recv_exact(&s, first.len()).await.unwrap() == first, "all of it, and once");
                // (The next sessions come after the end of the handshake, and before the answer then.)
                if let Some(early) = s.early_data() {
                    early.finish().await.unwrap();
                }
                send_bytes(&s, b"ok").await.unwrap();
                let _ = recv_exact(&s, 1).await;
                is_early
            };
            both(ours, theirs).await
        };
        let client = client_config_with(options(true)).unwrap();
        assert_eq!(connect(&takes, &client, b"first").await, (false, false), "there is no session yet");
        assert_eq!(connect(&takes, &client, b"again").await, (true, true));
        assert_eq!(connect(&takes, &client, b"once more").await, (true, true));
        assert_eq!(connect(&takes, &client, &vec![b'x'; 40_000]).await, (false, true), "too much for the first message");
        assert_eq!(connect(&takes, &client, b"").await, (false, false), "nothing is announced when there is nothing to say");
        assert_eq!(connect(&takes_not, &client, b"elsewhere").await, (false, false), "this server does not know the session");
        assert_eq!(connect(&takes_not, &client, b"elsewhere").await, (false, false), "and allows nothing");
        let careful = client_config_with(options(false)).unwrap();
        for _ in 0..2 {
            assert_eq!(connect(&takes, &careful, b"later").await, (false, false));
        }
    });
}

/// Every KeyUpdate that asks for an answer costs us new keys and a record. A client that sends nothing else is let go
/// (`tune.ssl.keyupdate-rate-limit`), and one that changes its keys while it speaks is not.
#[test]
fn a_flood_of_key_updates_ends_the_connection() {
    run(async {
        let ca = ca();
        let own = leaf(&ca, &["localhost"]);
        let (l, server, config) = (listener(), server(&own, |p| p.early_data = false, None), client(&ca));
        for (each, is_fine) in [(1, true), (20, true), (100, false)] {
            let (addr, config) = (l.local_addr().unwrap(), config.clone());
            let peer = std::thread::spawn(move || {
                let mut peer = Peer::new(addr, &config);
                peer.write(b"x");
                for _ in 0..50 {
                    for _ in 0..each {
                        if peer.conn.refresh_traffic_keys().is_err() || peer.conn.write_tls(&mut peer.tcp).is_err() {
                            return;
                        }
                    }
                    if rustls::Stream::new(&mut peer.conn, &mut peer.tcp).write_all(b"x").is_err() {
                        return;
                    }
                }
                let _ = peer.read(1); // until the server has read all
            });
            let s = accept(&l, &server).await.unwrap();
            assert_eq!(recv_exact(&s, 51).await.is_ok(), is_fine, "{each} at once");
            drop(s);
            peer.join().unwrap();
        }
    });
}
