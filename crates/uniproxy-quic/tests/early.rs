//! Clients that are heard before their handshake is over (0-RTT): only those that have shown that their address is their
//! own, and only once.

use std::net::UdpSocket;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use uniproxy_quic::{Bytes, Connection, Dialer, Endpoint, Event, Read, Settings, Tls};
use uniproxy_rt as rt;

use crate::relay::{Relay, relay};
use crate::support::{NAME, ONLY, beside, everybody, listener, tls, until_with};

const LIFETIME: Duration = Duration::from_secs(60);

struct Early {
    endpoint: Endpoint,
    dialer: Dialer,
    relay: Relay,
    tls: Tls,
    /// The same sessions, and nothing that shows the address.
    unproven: Tls,
}

impl Early {
    async fn new(early_data: Option<Duration>) -> Early {
        let (server, client) = tls();
        let mut client = (*client).clone();
        client.enable_early_data = true;
        let settings = Settings { early_data, handshake_timeout: Duration::from_millis(500), ..Settings::default() };
        let listener = listener(1, server, settings);
        let dialer = Dialer::new(false, Settings::default()).unwrap();
        let client = Arc::new(client);
        let (tls, unproven) = (dialer.tls(client.clone()).unwrap(), dialer.tls(client).unwrap());
        Early { endpoint: listener.local(&ONLY, everybody).unwrap(), relay: relay(listener.local_addr()), dialer, tls, unproven }
    }

    async fn accept(&self) -> Connection {
        self.endpoint.accept().await.expect("not closed").expect("a client")
    }

    /// A connection as always, which leaves a session behind.
    async fn visit(&self, tls: &Tls) {
        let client = self.dialer.connect(self.relay.addr, NAME, tls).await.unwrap();
        let server = self.accept().await;
        assert!(!server.is_early() && !server.is_pending());
        // (The session comes before this.)
        let id = server.open(true).unwrap();
        server.write_copy(id, b"x").unwrap();
        server.wake();
        until_with(&client, &server, |e| matches!(e, Event::Opened(_)).then_some(())).await;
    }

    fn holds(&self, on: bool) {
        self.relay.network.holds.store(on, Ordering::Relaxed);
    }

    /// Sends `message` with the first message.
    async fn begin(&self, tls: &Tls, message: &'static [u8]) -> (Connection, u64) {
        let client = self.dialer.connect_early(self.relay.addr, NAME, tls).await.unwrap();
        assert!(client.is_early() && client.is_pending());
        let id = client.open(true).expect("a stream");
        client.write(id, &mut [Bytes::from_static(message)]).unwrap();
        client.finish(id).unwrap();
        client.wake();
        (client, id)
    }
}

/// What has come on the first stream of `c`, as soon as there is an end to it.
pub async fn heard(c: &Connection, other: &Connection) -> (u64, Vec<u8>) {
    let id = until_with(c, other, |e| if let Event::Opened(id) = e { Some(id) } else { None }).await;
    let mut pieces = Vec::new();
    while c.read(id, usize::MAX, &mut pieces) == Read::Nothing {
        until_with(c, other, |e| matches!(e, Event::Readable(of) if of == id).then_some(())).await;
    }
    (id, pieces.concat())
}

#[test]
fn a_client_that_comes_back_is_heard_and_answered_before_the_handshake_is_over() {
    rt::block_on(async {
        let e = Early::new(Some(LIFETIME)).await;
        e.visit(&e.tls).await;
        e.holds(true);
        let (client, asked) = e.begin(&e.tls, b"early").await;
        let server = rt::timeout(Duration::from_secs(5), e.accept()).await.expect("it is there before the handshake is over");
        assert!(server.is_early() && server.is_pending());
        let (id, got) = heard(&server, &client).await;
        assert_eq!(got, b"early");
        server.write_copy(id, b"answer").unwrap();
        server.finish(id).unwrap();
        server.wake();
        rt::sleep(Duration::from_millis(50)).await;
        assert!(server.is_pending(), "the client has not heard anything");
        e.holds(false);
        until_with(&client, &server, |e| matches!(e, Event::Readable(of) if of == asked).then_some(())).await;
        until_with(&server, &client, |_| (!server.is_pending()).then_some(())).await;
        assert!(rt::timeout(Duration::from_secs(5), server.established()).await.unwrap());
        assert!(server.is_early() && !server.is_closed());
    });
}

/// A handshake that was broken off is not over: whoever waits for the end of it hears that there will be none.
#[test]
fn a_connection_that_ends_before_its_handshake_stays_an_early_one() {
    rt::block_on(async {
        let e = Early::new(Some(LIFETIME)).await;
        e.visit(&e.tls).await;
        e.holds(true);
        let (client, _) = e.begin(&e.tls, b"early").await;
        let server = e.accept().await;
        assert_eq!(heard(&server, &client).await.1, b"early");
        client.close(0, "");
        until_with(&server, &client, |e| matches!(e, Event::Lost(_)).then_some(())).await;
        assert!(server.is_pending() && !server.established().await);
    });
}

/// Rules look at the address, and the sender of a datagram can write there what it likes.
#[test]
fn a_client_that_has_not_shown_its_address_is_waited_for() {
    rt::block_on(async {
        let e = Early::new(Some(LIFETIME)).await;
        e.visit(&e.tls).await;
        e.holds(true);
        let (client, _) = e.begin(&e.unproven, b"early").await;
        assert!(rt::timeout(Duration::from_millis(200), e.accept()).await.is_err(), "nobody hears of it yet");
        e.holds(false);
        let server = beside(&client, e.accept()).await;
        assert!(!server.is_pending());
        // What it has sent is not lost.
        assert_eq!(heard(&server, &client).await.1, b"early");
    });
}

/// Somebody has recorded all that the client has sent, and sends it again when the client has gone.
#[test]
fn a_recording_is_not_heard() {
    rt::block_on(async {
        let e = Early::new(Some(LIFETIME)).await;
        e.visit(&e.tls).await;
        e.relay.network.sent.lock().unwrap().clear();
        let (client, _) = e.begin(&e.tls, b"early").await;
        let server = e.accept().await;
        assert_eq!(heard(&server, &client).await.1, b"early");
        client.close(0, "");
        until_with(&server, &client, |e| matches!(e, Event::Lost(_)).then_some(())).await;
        drop((client, server));
        crate::support::settled(&e.endpoint).await;

        let recording = e.relay.network.sent.lock().unwrap().clone();
        let thief = UdpSocket::bind("127.0.0.1:0").unwrap();
        for datagram in &recording {
            thief.send_to(datagram, e.endpoint.local_addr()).unwrap();
        }
        let next = rt::timeout(Duration::from_secs(5), e.endpoint.accept()).await.expect("a handshake that comes to nothing");
        assert!(next.unwrap().is_err());
    });
}

#[test]
fn without_the_setting_nobody_is_told_that_it_may() {
    rt::block_on(async {
        let e = Early::new(None).await;
        e.visit(&e.tls).await;
        let client = e.dialer.connect_early(e.relay.addr, NAME, &e.tls).await.unwrap();
        assert!(!client.is_early() && !client.is_pending());
        assert!(!e.accept().await.is_early());
    });
}
