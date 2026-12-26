//! A certificate that is not there when the client comes: the handshake waits for it, for a limited time.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use uniproxy_quic::{Bytes, Dialer, Event, IsOver, Settings};
use uniproxy_rt as rt;

use crate::early::heard;
use crate::support::{NAME, ONLY, PROTOCOL, ask, beside, echo, everybody, listener, some_bytes, until_with};

thread_local! {
    static LATE: RefCell<Option<IsOver>> = const { RefCell::new(None) };
}

fn take_late() -> Option<IsOver> {
    LATE.with(|l| l.borrow_mut().take())
}

/// Has a certificate from the moment on that somebody puts one there.
#[derive(Debug)]
struct Shelf {
    cert: Mutex<Option<Arc<CertifiedKey>>>,
    /// It will come, or it has.
    is_over: Arc<AtomicBool>,
    asked: AtomicUsize,
}

impl ResolvesServerCert for Shelf {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        assert_eq!(hello.server_name(), Some(NAME));
        self.asked.fetch_add(1, Ordering::Relaxed);
        let cert = self.cert.lock().unwrap().clone();
        if cert.is_none() && !self.is_over.load(Ordering::Relaxed) {
            let is_over = self.is_over.clone();
            LATE.with(|l| *l.borrow_mut() = Some(Box::new(move || is_over.load(Ordering::Relaxed))));
        }
        cert
    }
}

struct Setup {
    shelf: Arc<Shelf>,
    cert: Arc<CertifiedKey>,
    server: Arc<rustls::ServerConfig>,
    client: Arc<rustls::ClientConfig>,
}

/// `protocols`: how many the client names, for a ClientHello as long as one likes.
fn setup(protocols: usize) -> Setup {
    let made = rcgen::generate_simple_self_signed([NAME.to_owned()]).unwrap();
    let key = rustls::crypto::ring::sign::any_supported_type(&rustls::pki_types::PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()).into()).unwrap();
    let cert = Arc::new(CertifiedKey::new(vec![made.cert.der().clone()], key));
    let shelf = Arc::new(Shelf { cert: Mutex::new(None), is_over: Arc::default(), asked: AtomicUsize::new(0) });
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(shelf.clone());
    server.alpn_protocols = vec![PROTOCOL.to_vec()];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(made.cert.der().clone()).unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = (0..protocols).map(|i| format!("a protocol with the number {i}").into_bytes()).chain([PROTOCOL.to_vec()]).collect();
    Setup { shelf, cert, server: Arc::new(server), client: Arc::new(client) }
}

#[test]
fn a_handshake_goes_on_when_the_certificate_is_there() {
    // (The second one needs three datagrams for its first words.)
    for protocols in [0, 100] {
        rt::block_on(async move {
            let s = setup(protocols);
            let listener = listener(1, s.server.clone(), Settings { late: Some(take_late), ..Settings::default() });
            let endpoint = listener.local(&ONLY, everybody).unwrap();
            let dialer = Dialer::new(false, Settings::default()).unwrap();
            let tls = dialer.tls(s.client.clone()).unwrap();
            let (shelf, cert) = (s.shelf.clone(), s.cert.clone());
            let put = Rc::new(Cell::new(false));
            let is_put = put.clone();
            rt::spawn(async move {
                rt::sleep(Duration::from_millis(700)).await;
                *shelf.cert.lock().unwrap() = Some(cert);
                shelf.is_over.store(true, Ordering::Relaxed);
                is_put.set(true);
            });
            rt::spawn(async move {
                while let Some(Ok(c)) = endpoint.accept().await {
                    rt::spawn(async move { drop(echo(c).await) });
                }
            });
            let began = Instant::now();
            let c = dialer.connect(listener.local_addr(), NAME, &tls).await.unwrap_or_else(|e| panic!("{protocols}: {e:?}"));
            assert!(put.get() && began.elapsed() >= Duration::from_millis(700));
            assert!(began.elapsed() < Duration::from_secs(5), "the probes of the client are the occasion: {:?}", began.elapsed());
            assert_eq!(s.shelf.asked.load(Ordering::Relaxed), 2, "at the beginning, and when it was there");
            let message = some_bytes(100_000);
            assert!(ask(&c, message.clone()).await == message);
            // One that comes later does not wait.
            let began = Instant::now();
            dialer.connect(listener.local_addr(), NAME, &tls).await.unwrap();
            assert!(began.elapsed() < Duration::from_millis(500));
        });
    }
}

/// A client that comes back sends its request with the first message, and the certificate is on its way again. The
/// request comes when the handshake goes on: whole, once, and to somebody who can tell whether it may be a repetition.
#[test]
fn early_data_that_comes_before_the_certificate_is_not_lost() {
    rt::block_on(async {
        let s = setup(0);
        let put = |is_there: bool| {
            *s.shelf.cert.lock().unwrap() = is_there.then(|| s.cert.clone());
            s.shelf.is_over.store(is_there, Ordering::Relaxed);
        };
        put(true);
        let settings = Settings { late: Some(take_late), early_data: Some(Duration::from_secs(60)), ..Settings::default() };
        let listener = listener(1, s.server.clone(), settings);
        let (endpoint, addr) = (listener.local(&ONLY, everybody).unwrap(), listener.local_addr());
        let mut client = (*s.client).clone();
        client.enable_early_data = true;
        let dialer = Dialer::new(false, Settings::default()).unwrap();
        let tls = dialer.tls(Arc::new(client)).unwrap();
        // A visit that leaves a session behind.
        let client = dialer.connect(addr, NAME, &tls).await.unwrap();
        let server = endpoint.accept().await.expect("not closed").expect("a client");
        let id = server.open(true).unwrap();
        server.write_copy(id, b"x").unwrap();
        server.wake();
        until_with(&client, &server, |e| matches!(e, Event::Opened(_)).then_some(())).await;

        put(false);
        let before = s.shelf.asked.load(Ordering::Relaxed);
        let client = dialer.connect_early(addr, NAME, &tls).await.unwrap();
        assert!(client.is_early());
        let id = client.open(true).expect("a stream");
        client.write(id, &mut [Bytes::from_static(b"early")]).unwrap();
        client.finish(id).unwrap();
        client.wake();
        let waited = beside(&client, rt::timeout(Duration::from_millis(400), endpoint.accept())).await;
        assert!(waited.is_err() && s.shelf.asked.load(Ordering::Relaxed) == before + 1, "there is nothing to go on with");
        put(true);
        let server = beside(&client, rt::timeout(Duration::from_secs(5), endpoint.accept())).await.expect("in time").unwrap().unwrap();
        assert!(server.is_early() || !server.is_pending(), "who is not through is known to be early");
        let (asked, got) = heard(&server, &client).await;
        assert_eq!(got, b"early");
        assert!(beside(&client, rt::timeout(Duration::from_secs(5), server.established())).await.unwrap());
        server.write_copy(asked, b"answer").unwrap();
        server.finish(asked).unwrap();
        server.wake();
        until_with(&client, &server, |e| matches!(e, Event::Readable(of) if of == id).then_some(())).await;
        let mut pieces = Vec::new();
        client.read(id, usize::MAX, &mut pieces);
        assert_eq!(pieces.concat(), b"answer");
        // Nothing of it comes a second time.
        assert!(rt::timeout(Duration::from_millis(100), until_with(&server, &client, |e| matches!(e, Event::Opened(_)).then_some(()))).await.is_err());
    });
}

#[test]
fn one_that_never_comes_ends_with_the_time_of_the_handshake() {
    rt::block_on(async {
        for gives_up in [false, true] {
            let s = setup(0);
            let limit = Duration::from_millis(1500);
            let listener = listener(1, s.server.clone(), Settings { late: Some(take_late), handshake_timeout: limit, ..Settings::default() });
            let endpoint = listener.local(&ONLY, everybody).unwrap();
            let dialer = Dialer::new(false, Settings::default()).unwrap();
            let tls = dialer.tls(s.client.clone()).unwrap();
            let is_over = s.shelf.is_over.clone();
            rt::spawn(async move {
                rt::sleep(Duration::from_millis(200)).await;
                is_over.store(gives_up, Ordering::Relaxed);
            });
            let began = Instant::now();
            let addr = listener.local_addr();
            rt::spawn(async move { drop(dialer.connect(addr, NAME, &tls).await) });
            let failed = endpoint.accept().await.expect("not closed");
            assert!(failed.is_err());
            assert!(began.elapsed() < limit + Duration::from_secs(1), "{:?}", began.elapsed());
        }
    });
}

/// Without the setting it is as before: no certificate, no handshake.
#[test]
fn nobody_waits_unless_that_is_wanted() {
    rt::block_on(async {
        let s = setup(0);
        let listener = listener(1, s.server.clone(), Settings::default());
        let _endpoint = listener.local(&ONLY, everybody).unwrap();
        let dialer = Dialer::new(false, Settings::default()).unwrap();
        let tls = dialer.tls(s.client.clone()).unwrap();
        let began = Instant::now();
        assert!(dialer.connect(listener.local_addr(), NAME, &tls).await.is_err());
        assert!(began.elapsed() < Duration::from_secs(2));
        assert_eq!(s.shelf.asked.load(Ordering::Relaxed), 1);
    });
}
