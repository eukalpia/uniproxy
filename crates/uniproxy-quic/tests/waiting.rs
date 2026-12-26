//! Connections whose handshake is complete and that nobody has let in yet: a full proxy may let them wait for
//! seconds, and what they send meanwhile must not cost much.

use std::any::Any;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn_proto::congestion::{Controller, ControllerFactory};
use quinn_proto::crypto::rustls::QuicClientConfig;
use quinn_proto::{ClientConfig, Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig, Event as QuicEvent, TransportConfig};
use uniproxy_quic::{Event, Settings};
use uniproxy_rt as rt;

use crate::relay::relay;
use crate::support::{NAME, Pair, ask, echo, everybody, some_bytes, tls};

/// Sends without asking whether the other side has got anything.
#[derive(Clone)]
struct Reckless;

impl Controller for Reckless {
    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: u64) {}
    fn on_mtu_update(&mut self, _: u16) {}
    fn window(&self) -> u64 {
        1 << 40
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Reckless)
    }
    fn initial_window(&self) -> u64 {
        1 << 40
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

impl ControllerFactory for Reckless {
    fn build(self: Arc<Self>, _: Instant, _: u16) -> Box<dyn Controller> {
        Box::new(Reckless)
    }
}

/// A client on a thread of its own, with nothing of ours between it and the network.
struct Raw {
    socket: UdpSocket,
    endpoint: Endpoint,
    handle: ConnectionHandle,
    quic: Connection,
}

impl Raw {
    fn connect(to: SocketAddr, tls: Arc<rustls::ClientConfig>) -> Raw {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_millis(1))).unwrap();
        let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
        let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        let mut transport = TransportConfig::default();
        transport.congestion_controller_factory(Arc::new(Reckless));
        config.transport_config(Arc::new(transport));
        let (handle, quic) = endpoint.connect(Instant::now(), config, to, NAME).unwrap();
        let mut raw = Raw { socket, endpoint, handle, quic };
        let since = Instant::now();
        while raw.quic.is_handshaking() {
            assert!(since.elapsed() < Duration::from_secs(10), "no handshake");
            raw.turn();
        }
        raw.turn();
        raw
    }

    /// Sends what there is to send, and takes what has come.
    fn turn(&mut self) {
        self.send();
        let mut room = [0; 2048];
        while let Ok((n, from)) = self.socket.recv_from(&mut room) {
            let event = self.endpoint.handle(Instant::now(), from, None, None, room[..n].into(), &mut Vec::new());
            if let Some(DatagramEvent::ConnectionEvent(_, event)) = event {
                self.quic.handle_event(event);
            }
        }
        if self.quic.poll_timeout().is_some_and(|at| at <= Instant::now()) {
            self.quic.handle_timeout(Instant::now());
        }
        self.send();
    }

    fn send(&mut self) {
        while let Some(event) = self.quic.poll_endpoint_events() {
            if let Some(event) = self.endpoint.handle_event(self.handle, event) {
                self.quic.handle_event(event);
            }
        }
        let mut out = Vec::new();
        while let Some(t) = self.quic.poll_transmit(Instant::now(), 1, &mut out) {
            let _ = self.socket.send_to(&out[..t.size], t.destination);
            out.clear();
        }
    }
}

/// How many streams a client may have open at once.
const STREAMS: usize = 100;

#[test]
fn whoever_waits_and_sends_without_end_costs_little_and_is_served_when_it_is_let_in() {
    const ROUNDS: usize = 2000;
    let (server_tls, client_tls) = tls();
    let listener = crate::support::listener(1, server_tls, Settings::default());
    let to = listener.local_addr();
    let (tell, told) = std::sync::mpsc::channel();
    let flood = std::thread::spawn(move || {
        let mut raw = Raw::connect(to, client_tls);
        let ids: Vec<_> = (0..STREAMS).map(|_| raw.quic.streams().open(Dir::Bi).unwrap()).collect();
        // Every byte is a frame of its own.
        for round in 0..ROUNDS {
            for id in &ids {
                assert_eq!(raw.quic.send_stream(*id).write(&[round as u8]).unwrap(), 1);
            }
            raw.send();
            if round % 16 == 0 {
                std::thread::sleep(Duration::from_millis(1)); // the socket of the server is not endless
            }
        }
        tell.send(()).unwrap();
        // From now on it does what everybody does: what was not taken is sent again.
        ids.iter().for_each(|id| raw.quic.send_stream(*id).finish().unwrap());
        let (since, mut got) = (Instant::now(), vec![0; STREAMS]);
        while got.iter().any(|n| *n < ROUNDS) {
            assert!(since.elapsed() < Duration::from_secs(30), "{got:?}");
            raw.turn();
            while let Some(event) = raw.quic.poll() {
                assert!(!matches!(event, QuicEvent::ConnectionLost { .. }), "{event:?}");
            }
            for (id, got) in ids.iter().zip(&mut got) {
                let mut stream = raw.quic.recv_stream(*id);
                let Ok(mut chunks) = stream.read(true) else { continue };
                while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
                    *got += chunk.bytes.len();
                }
                let _ = chunks.finalize();
            }
        }
    });
    rt::block_on(async move {
        let endpoint = listener.local(&crate::support::ONLY, everybody).unwrap();
        while told.try_recv().is_err() {
            rt::sleep(Duration::from_millis(5)).await;
        }
        let waited = endpoint.accept().await.unwrap().unwrap();
        // Everything that has been kept for whoever takes it.
        let events = std::iter::from_fn(|| waited.event()).inspect(|e| assert!(!matches!(e, Event::Lost(_)), "{e:?}")).count();
        assert!(events < 2000, "{events} events were kept of {} frames", ROUNDS * STREAMS);
        rt::spawn(async { drop(echo(waited).await) });
        while !flood.is_finished() {
            rt::sleep(Duration::from_millis(5)).await;
        }
        flood.join().unwrap();
    });
}

/// Its time to wait begins when it is ready to, however long it took to come so far.
#[test]
fn a_slow_handshake_does_not_use_up_the_patience() {
    rt::block_on(async {
        let settings = Settings { admission_timeout: Duration::from_millis(400), ..Settings::default() };
        let pair = Pair::new(settings, Settings::default(), everybody);
        let way = relay(pair.addr);
        way.network.delays.store(500, std::sync::atomic::Ordering::Relaxed);
        let begun = Instant::now();
        let client = pair.dialer.connect(way.addr, NAME, &pair.tls).await.unwrap();
        let server = pair.endpoint.accept().await.unwrap().unwrap();
        assert!(begun.elapsed() > Duration::from_millis(900), "both flights of the client were on their way for long");
        let left = server.patience();
        assert!(left > Duration::from_millis(200), "{left:?}");
        rt::sleep(Duration::from_millis(500)).await;
        assert_eq!(server.patience(), Duration::ZERO);
        drop(client);
    });
}

/// What a browser sends at once, and an upload that is much longer than what is kept.
#[test]
fn honest_clients_that_waited_get_all_their_answers() {
    rt::block_on(async {
        let pair = Pair::new(Settings::default(), Settings::default(), everybody);
        let mut clients = Vec::new();
        for _ in 0..20 {
            clients.push(pair.dialer.connect(pair.addr, NAME, &pair.tls).await.unwrap());
        }
        let answered = std::rc::Rc::new(std::cell::Cell::new(0));
        for (i, client) in clients.into_iter().enumerate() {
            let (answered, message) = (answered.clone(), some_bytes(if i % 2 == 0 { 3000 } else { 300_000 }));
            rt::spawn(async move {
                assert!(ask(&client, message.clone()).await == message);
                answered.set(answered.get() + 1);
            });
        }
        rt::sleep(Duration::from_millis(1500)).await;
        let since = Instant::now();
        rt::spawn(async move {
            while let Some(Ok(server)) = pair.endpoint.accept().await {
                rt::spawn(async { drop(echo(server).await) });
            }
        });
        while answered.get() < 20 && since.elapsed() < Duration::from_secs(20) {
            rt::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(answered.get(), 20);
        assert!(since.elapsed() < Duration::from_secs(10), "{:?}", since.elapsed());
    });
}
