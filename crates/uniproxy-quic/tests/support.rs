//! Certificates, a server that echoes, and a client.

use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::PrivatePkcs8KeyDer;
use uniproxy_io::sock::ListenOpts;
use uniproxy_quic::{Attempt, Bytes, Connection, Dialer, Endpoint, Event, Listener, Lost, Read, Settings, Tls, Verdict};
use uniproxy_rt::{self as rt, ThreadCtx};

pub const NAME: &str = "site.test";
pub const PROTOCOL: &[u8] = b"echo";
pub const ONLY: ThreadCtx = ThreadCtx { index: 0, threads: 1 };

/// The configuration of a server, and of a client that trusts it.
pub fn tls() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let made = rcgen::generate_simple_self_signed([NAME.to_owned()]).unwrap();
    let cert = made.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key.into())
        .unwrap();
    server.alpn_protocols = vec![PROTOCOL.to_vec()];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![PROTOCOL.to_vec()];
    (Arc::new(server), Arc::new(client))
}

pub fn listener(threads: usize, tls: Arc<rustls::ServerConfig>, settings: Settings) -> Listener {
    Listener::open(([127, 0, 0, 1], 0).into(), threads, &ListenOpts::default(), tls, settings).unwrap()
}

pub fn everybody(_: &Attempt) -> Verdict {
    Verdict::Accept
}

/// A server and a client on this thread.
pub struct Pair {
    pub endpoint: Endpoint,
    pub dialer: Dialer,
    pub tls: Tls,
    pub addr: SocketAddr,
}

impl Pair {
    pub fn new(server: Settings, client: Settings, admit: impl Fn(&Attempt) -> Verdict + 'static) -> Pair {
        let (server_tls, client_tls) = tls();
        let listener = listener(1, server_tls, server);
        let dialer = Dialer::new(false, client).unwrap();
        Pair {
            addr: listener.local_addr(),
            endpoint: listener.local(&ONLY, admit).unwrap(),
            tls: dialer.tls(client_tls).unwrap(),
            dialer,
        }
    }

    /// Both ends of a new connection: the client's, and the server's.
    pub async fn connect(&self) -> (Connection, Connection) {
        let client = self.dialer.connect(self.addr, NAME, &self.tls).await.unwrap();
        (client, self.endpoint.accept().await.expect("not closed").expect("a whole handshake"))
    }
}

/// Sends back what comes on every stream of both ways, until the connection is over.
pub async fn echo(c: Connection) -> Lost {
    // What was read and not written yet: (stream, bytes, whether that is all).
    let mut held: Vec<(u64, Vec<Bytes>, bool)> = Vec::new();
    loop {
        while let Some(event) = c.event() {
            match event {
                Event::Opened(id) | Event::Readable(id) if !held.iter().any(|h| h.0 == id) => held.push((id, Vec::new(), false)),
                Event::Lost(why) => return why,
                _ => {}
            }
        }
        held.retain_mut(|(id, bytes, ended)| {
            loop {
                if !bytes.is_empty() {
                    if c.write(*id, bytes).is_err() {
                        return false;
                    }
                    bytes.retain(|b| !b.is_empty());
                    if !bytes.is_empty() {
                        return true;
                    }
                }
                if *ended {
                    return c.finish(*id).is_err();
                }
                match c.read(*id, 16 * 1024, bytes) {
                    Read::End => *ended = true,
                    Read::Nothing if bytes.is_empty() => return true,
                    Read::More | Read::Nothing => {}
                    Read::Reset(_) | Read::Unknown => return false,
                }
            }
        });
        c.changed().await;
    }
}

/// Sends `message` on a stream of its own and reads until the end of what comes back.
pub async fn ask(c: &Connection, message: Vec<u8>) -> Vec<u8> {
    let id = c.open(true).expect("a stream");
    let (mut rest, mut got) = ([Bytes::from(message)], Vec::new());
    let mut finished = false;
    loop {
        if !rest[0].is_empty() {
            c.write(id, &mut rest).unwrap();
        }
        if rest[0].is_empty() && !std::mem::replace(&mut finished, true) {
            c.finish(id).unwrap();
        }
        let mut pieces = Vec::new();
        let next = c.read(id, usize::MAX, &mut pieces);
        got.extend(pieces.into_iter().flatten());
        match next {
            Read::Nothing => {}
            Read::End => return got,
            other => panic!("{other:?} after {} bytes", got.len()),
        }
        c.changed().await;
        while let Some(event) = c.event() {
            assert!(!matches!(event, Event::Lost(_)), "{event:?} after {} bytes", got.len());
        }
    }
}

/// Waits until `find` finds something in an event.
pub async fn until<T>(c: &Connection, find: impl Fn(Event) -> Option<T>) -> T {
    let wait = async {
        loop {
            while let Some(event) = c.event() {
                if let Some(found) = find(event) {
                    return found;
                }
            }
            c.changed().await;
        }
    };
    rt::timeout(Duration::from_secs(20), wait).await.expect("the event comes")
}

/// [`until`], while the other end does its part.
pub async fn until_with<T>(c: &Connection, other: &Connection, find: impl Fn(Event) -> Option<T>) -> T {
    beside(other, until(c, find)).await
}

/// What `work` gives, while `other` sends and receives.
pub async fn beside<T>(other: &Connection, what: impl Future<Output = T>) -> T {
    let (mut what, mut others) = (pin!(what), pin!(work(other)));
    poll_fn(|cx| {
        let _ = others.as_mut().poll(cx);
        what.as_mut().poll(cx)
    })
    .await
}

/// Sends and receives for a connection, and leaves its events alone.
async fn work(c: &Connection) {
    loop {
        c.changed().await;
    }
}

pub fn lost(event: Event) -> Option<Lost> {
    match event {
        Event::Lost(why) => Some(why),
        _ => None,
    }
}

pub fn some_bytes(len: usize) -> Vec<u8> {
    (0..len as u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect()
}

/// Waits until the endpoint has forgotten all of its connections.
pub async fn settled(endpoint: &Endpoint) {
    for _ in 0..10_000 {
        if endpoint.connections() == 0 {
            return;
        }
        rt::sleep(Duration::from_millis(1)).await;
    }
    panic!("{} connections stay", endpoint.connections());
}
