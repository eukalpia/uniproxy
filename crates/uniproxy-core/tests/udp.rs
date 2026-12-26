//! Datagrams through the proxy, over real sockets: whose they are, where they go, and when that ends.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use uniproxy_acl::cond::AclSet;
use uniproxy_config::model::{Balance, HashConfig, RuleText};
use uniproxy_core::gate::{Gate, Global};
use uniproxy_core::lb::{AdminState, Algo, Pool, ServerSpec};
use uniproxy_core::meter::Meter;
use uniproxy_core::sessions;
use uniproxy_core::tcp::SendProxy;
use uniproxy_core::tcp_rules::{PinLines, TcpRules};
use uniproxy_core::udp::{self, Listener, Lost, Settings};
use uniproxy_core::visit::Journal;
use uniproxy_io::sock::{self, ListenOpts, Sock};
use uniproxy_rt as rt;

const PATIENCE: Duration = Duration::from_secs(5);

/// What the journal has heard of a session: its end, the bytes both ways, the datagrams both ways.
type Line = (&'static str, [u64; 2], [u64; 2]);

/// A listener with threads of its own, until dropped. (Only on Linux the system spreads clients over threads. So each has
/// an address, and a client chooses.)
struct Proxy {
    addr: SocketAddr,
    addrs: Vec<SocketAddr>,
    listener: Arc<Listener>,
    gate: Arc<Gate>,
    pool: Arc<Pool>,
    lines: Arc<Mutex<Vec<Line>>>,
    stop: Vec<mpsc::Sender<()>>,
    threads: Vec<JoinHandle<()>>,
}

fn settings(sessions: u32) -> Settings {
    let gate = Gate::new("udp:test", sessions, Global::new(sessions));
    Settings { gate, rules: None, stick: None, timeout: PATIENCE, responses: None, per_client: sessions, threads: 1, kin: None }
}

fn start(at: &str, pool: Arc<Pool>, settings: Settings) -> Proxy {
    let opts = ListenOpts { v6only: Some(!at.starts_with("[::]")), ..ListenOpts::default() };
    start_on(sock::udp_open(at.parse().unwrap(), 1, &opts).unwrap().remove(0), pool, settings)
}

fn start_on(sock: Sock, pool: Arc<Pool>, settings: Settings) -> Proxy {
    start_all(vec![sock], pool, settings)
}

fn start_all(socks: Vec<Sock>, pool: Arc<Pool>, settings: Settings) -> Proxy {
    let addrs: Vec<SocketAddr> = socks.iter().map(|s| sock::local_addr(s).unwrap()).collect();
    let gate = settings.gate.clone();
    let listener = Listener::new(Settings { threads: socks.len(), ..settings });
    let lines: Arc<Mutex<Vec<Line>>> = Arc::default();
    let on_thread = |(i, sock): (usize, Sock)| {
        let (stop, stopped) = mpsc::channel::<()>();
        let (of_thread, picks, said) = (listener.clone(), pool.clone(), lines.clone());
        let thread = std::thread::spawn(move || {
            rt::block_on(async move {
                let journal: Journal = Rc::new(move |v| {
                    let line = (v.end, [v.up.get(), v.down.get()], v.datagrams.unwrap());
                    said.lock().unwrap().push(line);
                });
                rt::spawn(async move { udp::serve(sock, of_thread, i, picks.picker(i), Meter::default(), Some(journal)).await.unwrap() });
                while stopped.try_recv() != Err(mpsc::TryRecvError::Disconnected) {
                    rt::sleep(Duration::from_millis(5)).await;
                }
            });
        });
        (stop, thread)
    };
    let (stop, threads) = socks.into_iter().enumerate().map(on_thread).unzip();
    Proxy { addr: addrs[0], addrs, listener, gate, pool, lines, stop, threads }
}

fn proxy(servers: &[SocketAddr], settings: Settings) -> Proxy {
    start("127.0.0.1:0", Pool::with_limits(servers.iter().map(|a| ServerSpec::new(*a)).collect(), Algo::RoundRobin), settings)
}

impl Drop for Proxy {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let c = self.listener.counts();
            eprintln!("passed {:?}, lost {:?}, open {}, over {:?}", c.passed(), Lost::ALL.map(|(why, name)| (name, c.lost(why))), self.gate.open(), self.lines.lock().unwrap());
        }
        self.stop.clear();
        for thread in self.threads.drain(..) {
            assert!(thread.join().is_ok() || std::thread::panicking());
        }
    }
}

impl Proxy {
    fn lost(&self, why: Lost) -> u64 {
        self.listener.counts().lost(why)
    }

    /// Waits until so many sessions are over, and says how they ended.
    fn ended(&self, count: usize) -> Vec<Line> {
        until("the sessions are over", || self.lines.lock().unwrap().len() >= count);
        self.lines.lock().unwrap().clone()
    }
}

/// A port that the system gives to nobody by itself: neither to a client nor to a test that runs at the same
/// time.
fn port() -> u16 {
    static TAKEN: AtomicUsize = AtomicUsize::new(0);
    loop {
        let n = std::process::id() as usize * 50 + TAKEN.fetch_add(1, Ordering::Relaxed);
        let port = 10_000 + (n % 22_000) as u16;
        if UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// Nobody is there.
const GONE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let since = Instant::now();
    while !done() {
        assert!(since.elapsed() < PATIENCE, "{what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// A server that says `name` before what it was told, unless `quiet` says that it says nothing. It
/// remembers from which addresses it was asked.
struct Server {
    addr: SocketAddr,
    seen: Arc<Mutex<HashSet<SocketAddr>>>,
    count: Arc<AtomicUsize>,
}

fn server_at(at: &str, name: &'static str, quiet: fn(&[u8]) -> bool) -> Server {
    let s = UdpSocket::bind(at).unwrap();
    let (addr, seen) = (s.local_addr().unwrap(), Arc::new(Mutex::new(HashSet::new())));
    let (to, count) = (seen.clone(), Arc::new(AtomicUsize::new(0)));
    let counted = count.clone();
    std::thread::spawn(move || {
        let mut buf = vec![0; 65_536];
        while let Ok((n, from)) = s.recv_from(&mut buf) {
            to.lock().unwrap().insert(from);
            counted.fetch_add(1, Ordering::Relaxed);
            if !quiet(&buf[..n]) {
                let _ = s.send_to(&[name.as_bytes(), &buf[..n]].concat(), from);
            }
        }
    });
    Server { addr, seen, count }
}

fn server(name: &'static str) -> Server {
    server_at("127.0.0.1:0", name, |_| false)
}

struct Client(UdpSocket);

fn client(of: SocketAddr) -> Client {
    let s = UdpSocket::bind(if of.is_ipv4() { "127.0.0.1:0" } else { "[::1]:0" }).unwrap();
    s.connect(of).unwrap();
    s.set_read_timeout(Some(PATIENCE)).unwrap();
    Client(s)
}

impl Client {
    fn hears(&self) -> Vec<u8> {
        let mut buf = vec![0; 65_536];
        let n = self.0.recv(&mut buf).unwrap_or_else(|e| panic!("{:?} hears nothing: {e}", self.0));
        buf.truncate(n);
        buf
    }

    fn asks(&self, what: &[u8]) -> Vec<u8> {
        self.0.send(what).unwrap();
        self.hears()
    }

    fn hears_nothing(&self) {
        self.0.set_read_timeout(Some(Duration::from_millis(150))).unwrap();
        assert!(self.0.recv(&mut [0; 64]).is_err());
        self.0.set_read_timeout(Some(PATIENCE)).unwrap();
    }
}

fn text(line: &str) -> RuleText {
    RuleText { text: line.into(), file: "t.yaml".into(), line: 1, col: 1 }
}

#[test]
fn datagrams_go_both_ways_as_they_are() {
    for (at, of_server, to) in [("127.0.0.1", "127.0.0.1:0", "127.0.0.1"), ("[::1]", "[::1]:0", "::1"), ("[::]", "[::1]:0", "127.0.0.1"), ("0.0.0.0", "[::1]:0", "127.0.0.1")] {
        let s = server_at(of_server, "", |_| false);
        let pool = Pool::with_limits(vec![ServerSpec::new(s.addr)], Algo::RoundRobin);
        let p = start(&format!("{at}:{}", port()), pool, settings(10));
        // (It is connected: only what comes from the address that was asked is heard.)
        let c = client(SocketAddr::new(to.parse().unwrap(), p.addr.port()));
        for len in [1, 0, 1200, 8000] {
            let sent: Vec<u8> = (0..len).map(|i| i as u8).collect();
            assert_eq!(c.asks(&sent), sent, "{at} {len}");
        }
        // Several on their way at the same time.
        let sent: Vec<Vec<u8>> = (0..40u8).map(|i| vec![i; 100 + usize::from(i % 3)]).collect();
        sent.iter().for_each(|one| assert_eq!(c.0.send(one).unwrap(), one.len()));
        assert_eq!(sent.iter().map(|_| c.hears()).collect::<Vec<_>>(), sent);
        assert_eq!(p.listener.counts().passed(), (44, 44));
        assert_eq!((p.gate.open(), s.seen.lock().unwrap().len()), (1, 1), "one session, with one port");
    }
}

/// What came before anybody read the socket belongs to the same client as what comes after.
#[test]
fn a_client_that_was_early_has_one_session() {
    let (s, sock) = (server(""), sock::udp_open(SocketAddr::from(([0; 4], port())), 1, &ListenOpts::default()).unwrap().remove(0));
    let c = client(SocketAddr::from(([127, 0, 0, 1], sock::local_addr(&sock).unwrap().port())));
    c.0.send(b"early").unwrap();
    let p = start_on(sock, Pool::with_limits(vec![ServerSpec::new(s.addr)], Algo::RoundRobin), settings(10));
    assert_eq!(c.hears(), b"early");
    assert_eq!(c.asks(b"late"), b"late");
    assert_eq!((p.gate.open(), s.seen.lock().unwrap().len()), (1, 1));
}

#[test]
fn a_client_stays_at_its_server_and_the_next_one_goes_to_the_other() {
    let (a, b) = (server("a"), server("b"));
    let p = proxy(&[a.addr, b.addr], settings(100));
    let clients: Vec<Client> = (0..10).map(|_| client(p.addr)).collect();
    let first: Vec<u8> = clients.iter().map(|c| c.asks(b"1")[0]).collect();
    assert_eq!(first.iter().filter(|n| **n == b'a').count(), 5);
    for _ in 0..3 {
        assert_eq!(clients.iter().map(|c| c.asks(b"2")[0]).collect::<Vec<_>>(), first);
    }
}

#[test]
fn with_source_all_sessions_of_an_address_go_to_one_server() {
    let servers = [server("a"), server("b"), server("c")];
    let pool = Pool::with_limits(servers.iter().map(|s| ServerSpec::new(s.addr)).collect(), Algo::Source);
    let p = start("127.0.0.1:0", pool, settings(100));
    let names: HashSet<u8> = (0..20).map(|_| client(p.addr).asks(b"x")[0]).collect();
    assert_eq!(names.len(), 1);
}

/// `balance: hash req.payload(0,2)`: those that begin alike meet at one server.
#[test]
fn the_first_datagram_can_say_which_server_it_is() {
    let servers = [server("a"), server("b"), server("c")];
    let pool = Pool::with_limits(servers.iter().map(|s| ServerSpec::new(s.addr)).collect(), Algo::Hash);
    let (balance, hash, all) = (Balance::Hash("req.payload(0,2)".into()), HashConfig::default(), pool.servers());
    let pins = PinLines { named: Arc::default(), persist_rdp: None, servers: &all, use_server: Vec::new(), force_persist: &[], persist: false, redispatch: None, balance: &balance, hash: &hash };
    let rules = TcpRules::compile_with(&[], &[], AclSet::new(), None, Some(pins)).unwrap().map(Arc::new);
    let p = start("127.0.0.1:0", pool, Settings { rules, ..settings(100) });
    // (All of them stay, or the next one gets the port of one that has gone, and its session.)
    let clients: Vec<Client> = (0..60).map(|_| client(p.addr)).collect();
    let all: Vec<HashSet<u8>> = clients.chunks(5).zip(0u8..).map(|(few, key)| few.iter().zip(0u8..).map(|(c, more)| c.asks(&[key, key, more])[0]).collect()).collect();
    assert!(all.iter().all(|names| names.len() == 1), "{all:?}");
    assert!(all.iter().flatten().collect::<HashSet<_>>().len() > 1, "{all:?}");
}

#[test]
fn a_server_that_is_gone_costs_a_datagram_and_not_the_client() {
    let there = server("b");
    let p = proxy(&[GONE, there.addr], settings(100));
    for i in 0..6u8 {
        let c = client(p.addr);
        c.0.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        c.0.send(&[i]).unwrap();
        let mut buf = [0; 8];
        if c.0.recv(&mut buf).is_err() {
            // The first one has found out. Its next datagram goes to the other server.
            assert_eq!(i, 0, "nobody else is sent there");
            c.0.set_read_timeout(Some(PATIENCE)).unwrap();
            assert_eq!(c.asks(&[i]), [b'b', i]);
        }
    }
    assert_eq!(p.ended(1)[0], ("SC", [1, 0], [1, 0]));
}

/// With one server there is nobody else to go to. When it is back, it serves at once.
#[test]
fn a_server_that_comes_back_is_found_without_a_check() {
    let addr = SocketAddr::from(([127, 0, 0, 1], port()));
    let p = proxy(&[addr], settings(100));
    let c = client(p.addr);
    for _ in 0..3 {
        c.0.send(b"x").unwrap();
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(p.ended(3).iter().all(|line| line.0 == "SC"));
    let _back = server_at(&addr.to_string(), "b", |_| false);
    assert_eq!(c.asks(b"x"), b"bx");
}

#[test]
fn a_silent_session_ends_and_the_next_datagram_begins_another() {
    let s = server_at("127.0.0.1:0", "s", |said| said == b"quiet");
    let p = proxy(&[s.addr], Settings { timeout: Duration::from_millis(200), ..settings(10) });
    let c = client(p.addr);
    // Whoever talks stays, for longer than the timeout.
    for _ in 0..6 {
        assert_eq!(c.asks(b"x"), b"sx");
        std::thread::sleep(Duration::from_millis(60));
    }
    assert_eq!((p.gate.open(), p.lines.lock().unwrap().clone()), (1, Vec::new()));
    assert_eq!(p.ended(1), [("cD", [6, 12], [6, 6])]);
    until("the place is free", || p.gate.open() == 0);
    assert_eq!(c.asks(b"x"), b"sx");
    assert_eq!(s.seen.lock().unwrap().len(), 2, "from another port");
}

#[test]
fn a_session_ends_when_each_datagram_has_its_answer() {
    let s = server_at("127.0.0.1:0", "", |said| said == b"quiet");
    let p = proxy(&[s.addr], Settings { responses: Some(1), timeout: Duration::from_millis(200), ..settings(10) });
    let c = client(p.addr);
    assert_eq!(c.asks(b"A?"), b"A?");
    assert_eq!(p.ended(1), [("--", [2, 2], [1, 1])]);
    // Two questions from one port: the first answer does not end what the second one waits for.
    c.0.send(b"A?").unwrap();
    c.0.send(b"AAAA?").unwrap();
    let both = [c.hears(), c.hears()];
    assert!(both.contains(&b"A?".to_vec()) && both.contains(&b"AAAA?".to_vec()));
    // One without an answer is a failure of the server.
    c.0.send(b"quiet").unwrap();
    until("it is given up", || p.lines.lock().unwrap().iter().any(|l| l.0 == "sD"));
    assert_eq!(p.lines.lock().unwrap().iter().map(|l| l.2[0]).sum::<u64>(), 4);
}

/// However many come at once, the client gets as many as were to be expected.
#[test]
fn a_server_that_says_more_than_expected_is_cut_short() {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(PATIENCE)).unwrap();
    for expected in [1u8, 3] {
        let p = proxy(&[s.local_addr().unwrap()], Settings { responses: Some(expected.into()), ..settings(100) });
        let (c, other) = (client(p.addr), client(p.addr));
        let asked = |c: &Client| {
            c.0.send(b"x").unwrap();
            s.recv_from(&mut [0; 16]).unwrap().1
        };
        let (of_c, of_other) = (asked(&c), asked(&other));
        // The line about another session holds the thread up, until there is much to read.
        let held = p.lines.lock().unwrap();
        (0..expected).for_each(|_| _ = s.send_to(b"y", of_other).unwrap());
        std::thread::sleep(Duration::from_millis(50));
        (0..20u8).for_each(|i| _ = s.send_to(&[i; 100], of_c).unwrap());
        drop(held);
        (0..expected).for_each(|i| assert_eq!(c.hears(), [i; 100]));
        c.hears_nothing();
        let n = u64::from(expected);
        assert_eq!(p.ended(2)[1], ("--", [1, 100 * n], [1, n]));
    }
}

/// What did not get to the server is nothing that it could answer.
#[test]
fn a_datagram_that_was_not_sent_on_is_not_waited_for() {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let spec = ServerSpec { send_proxy: SendProxy::V2.into(), ..ServerSpec::new(s.local_addr().unwrap()) };
    let p = start("127.0.0.1:0", Pool::with_limits(vec![spec], Algo::RoundRobin), Settings { responses: Some(1), timeout: Duration::from_secs(60), ..settings(10) });
    let c = client(p.addr);
    // The longest that this machine lets a client send is too long with a header before it.
    let longest = (1..=65_507).rev().find(|len| c.0.send(&vec![7; *len]).is_ok()).unwrap();
    assert!(longest > 1000);
    until("it is lost and its session is over", || p.lost(Lost::Size) + p.lost(Lost::Buffer) == 1 && p.gate.open() == 0);
    c.0.send(b"x").unwrap();
    let (n, from) = s.recv_from(&mut [0; 65_536]).unwrap();
    assert!(n < 100);
    s.send_to(b"y", from).unwrap();
    assert_eq!(c.hears(), b"y");
}

/// `responses: 0`, for syslog: every datagram goes to the next server.
#[test]
fn without_answers_every_datagram_has_a_server_of_its_own() {
    let servers = [(); 2].map(|()| server_at("127.0.0.1:0", "", |_| true));
    let count = |at: usize| servers[at].count.load(Ordering::Relaxed);
    let p = proxy(&[servers[0].addr, servers[1].addr], Settings { responses: Some(0), ..settings(10) });
    let c = client(p.addr);
    for _ in 0..10 {
        c.0.send(b"x").unwrap();
        std::thread::sleep(Duration::from_millis(2));
    }
    until("all have come", || count(0) + count(1) == 10);
    assert_eq!(count(0), 5);
    assert_eq!((p.ended(10).len(), p.gate.open()), (10, 0));
}

/// Forged addresses are many, and nobody is there to go on talking.
#[test]
fn a_flood_of_new_addresses_does_not_push_out_those_who_talk() {
    let s = server_at("127.0.0.1:0", "", |said| said.starts_with(b"flood"));
    // (Here all of them are of one address.)
    let p = proxy(&[s.addr], Settings { per_client: 1000, ..settings(20) });
    let talks: Vec<Client> = (0..5).map(|_| client(p.addr)).collect();
    talks.iter().for_each(|c| assert_eq!(c.asks(b"hello"), b"hello"));
    let ports = s.seen.lock().unwrap().clone();
    for _ in 0..10 {
        for _ in 0..50 {
            client(p.addr).0.send(b"flood").unwrap();
        }
        // (So that none is lost for want of room in the system.)
        std::thread::sleep(Duration::from_millis(5));
    }
    until("the flood is through", || p.listener.counts().passed().0 >= 505);
    assert!(p.gate.open() <= 20);
    // (The system gives a port to a few of them twice.)
    assert!((450..=500 - 15).contains(&p.listener.counts().evicted()), "{}", p.listener.counts().evicted());
    let again = Mutex::new(HashSet::new());
    talks.iter().for_each(|c| {
        assert_eq!(c.asks(b"still here"), b"still here");
        again.lock().unwrap().insert(c.0.local_addr().unwrap());
    });
    assert_eq!(p.lines.lock().unwrap().iter().filter(|l| l.0 != "RD").count(), 0, "none of theirs has ended");
    assert_eq!(s.seen.lock().unwrap().intersection(&ports).count(), 5);
}

/// `count` threads of one listener.
fn proxy_of(count: usize, server: SocketAddr, settings: Settings) -> Proxy {
    let sock = |_| sock::udp_open("127.0.0.1:0".parse().unwrap(), 1, &ListenOpts::default()).unwrap().remove(0);
    start_all((0..count).map(sock).collect(), Pool::with_limits(vec![ServerSpec::new(server)], Algo::RoundRobin), settings)
}

/// Those who are nobody take the places of one thread, and the clients of the others are served all the same.
#[test]
fn a_flood_on_one_thread_does_not_keep_the_clients_of_another_out() {
    let s = server_at("127.0.0.1:0", "", |said| said.starts_with(b"flood"));
    let p = proxy_of(3, s.addr, Settings { per_client: 1000, ..settings(16) });
    let floods = |n: usize| (0..n).for_each(|_| assert!(client(p.addrs[0]).0.send(b"flood").is_ok()));
    floods(40);
    until("the flood is through", || s.count.load(Ordering::Relaxed) >= 36);
    assert_eq!(p.gate.open(), 16);
    let talk: Vec<Client> = (0..12).map(|i| client(p.addrs[1 + i % 2])).collect();
    for c in &talk {
        assert_eq!(c.asks(b"hello"), b"hello");
        floods(20);
    }
    // Nobody of those has gone for others, nor for what still comes.
    talk.iter().for_each(|c| assert_eq!(c.asks(b"still here"), b"still here"));
    assert_eq!(p.lost(Lost::Sessions), 0);
    assert!(p.lines.lock().unwrap().iter().all(|l| l.0 == "RD"));
    until("there are no more than there may be", || p.gate.open() <= 16);
    // When there is nobody to send away, a new one has to wait, whatever thread it is on.
    let last: Vec<Client> = (0..4).map(|i| client(p.addrs[i % 3])).collect();
    last.iter().for_each(|c| assert_eq!(c.asks(b"me"), b"me"));
    for addr in &p.addrs {
        client(*addr).0.send(b"me").unwrap();
    }
    until("they are turned away", || p.lost(Lost::Sessions) == 3);
    assert_eq!(p.gate.open(), 16);
}

/// The flood is on all threads at once, and goes on while clients come. Whoever asks again after a second, as
/// a resolver does, is served.
#[test]
fn a_flood_on_all_threads_leaves_new_clients_their_turn() {
    let s = server_at("127.0.0.1:0", "", |said| said.starts_with(b"flood"));
    let p = proxy_of(4, s.addr, Settings { per_client: 100_000, ..settings(64) });
    let (stop, addrs) = (Arc::new(AtomicUsize::new(0)), p.addrs.clone());
    let floods: Vec<JoinHandle<()>> = (0..4)
        .map(|i| {
            let (stop, addrs, passed, heard) = (stop.clone(), addrs.clone(), p.listener.clone(), s.count.clone());
            std::thread::spawn(move || {
                while stop.load(Ordering::Relaxed) == 0 {
                    // (A server that is seconds behind answers when the places have gone to others, and nobody is served.)
                    if passed.counts().passed().0 as usize > heard.load(Ordering::Relaxed) + 10 {
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    // (Most of it goes to one of them.)
                    (0..5).for_each(|n| assert!(client(addrs[if n < 4 { 0 } else { i }]).0.send(b"flood").is_ok()));
                    std::thread::sleep(Duration::from_millis(1));
                }
            })
        })
        .collect();
    until("all places are taken", || p.gate.open() >= 64);
    let mut talk = Vec::new();
    for i in 0..40 {
        let c = client(addrs[1 + i % 3]);
        c.0.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        let served = (0..4).any(|_| {
            c.0.send(b"hello").unwrap();
            c.0.recv(&mut [0; 64]).is_ok()
        });
        let lost = Lost::ALL.map(|(why, name)| (name, p.lost(why)));
        assert!(served, "client {i}: lost {lost:?}, {:?} passed, {} evicted, {} open", p.listener.counts().passed(), p.listener.counts().evicted(), p.gate.open());
        talk.push(c);
    }
    assert!(p.gate.open() <= 64 + 8, "{}", p.gate.open());
    stop.store(1, Ordering::Relaxed);
    floods.into_iter().for_each(|f| f.join().unwrap());
    until("there are no more than there may be", || p.gate.open() <= 64);
}

#[test]
fn when_all_places_talk_a_new_one_has_to_wait() {
    let s = server("");
    let p = proxy(&[s.addr], Settings { timeout: Duration::from_millis(500), ..settings(3) });
    let talks: Vec<Client> = (0..3).map(|_| client(p.addr)).collect();
    talks.iter().for_each(|c| assert_eq!(c.asks(b"x"), b"x"));
    let new = client(p.addr);
    new.0.send(b"x").unwrap();
    until("it is turned away", || p.lost(Lost::Sessions) == 1);
    until("they have gone", || p.gate.open() == 0);
    assert_eq!(new.asks(b"y"), b"y");
    assert_eq!(p.listener.counts().evicted(), 0);
}

#[test]
fn one_client_has_its_share_and_no_more() {
    let s = server("");
    let p = proxy(&[s.addr], Settings { per_client: 3, timeout: Duration::from_millis(300), ..settings(100) });
    let clients: Vec<Client> = (0..5).map(|_| client(p.addr)).collect();
    clients.iter().for_each(|c| assert_eq!(c.0.send(b"x").unwrap(), 1));
    until("two are turned away", || p.lost(Lost::Client) == 2);
    assert_eq!(p.gate.open(), 3);
    until("the places are free", || p.gate.open() == 0);
    assert_eq!(clients[4].asks(b"x"), b"x");
}

#[test]
fn rules_turn_clients_away_and_the_others_come() {
    let s = server("");
    let rules = |line: &str| TcpRules::compile(&[], &[text(line)], AclSet::new()).unwrap().map(Arc::new);
    for (line, comes) in [
        ("connection reject if { src 127.0.0.0/8 }", false),
        ("connection silent-drop if { src 127.0.0.0/8 }", false),
        ("connection reject if { src 10.0.0.0/8 }", true),
        ("connection accept if { dst 127.0.0.1 }", true),
        ("connection reject unless { dst_port 1 }", false),
    ] {
        let p = proxy(&[s.addr], Settings { rules: rules(line), ..settings(10) });
        let c = client(p.addr);
        if comes {
            assert_eq!(c.asks(b"x"), b"x", "{line}");
        } else {
            c.0.send(b"x").unwrap();
            until(line, || p.lost(Lost::Rules) == 1);
            c.hears_nothing();
            assert_eq!((p.gate.open(), p.lines.lock().unwrap().len()), (0, 0), "{line}");
        }
    }
}

#[test]
fn the_sessions_of_a_server_that_goes_down_end_if_it_is_said_so() {
    for cut in [true, false] {
        let (a, b) = (server("a"), server("b"));
        let specs = [&a, &b].map(|s| ServerSpec { cut_when_down: cut, ..ServerSpec::new(s.addr) });
        let p = start("127.0.0.1:0", Pool::with_limits(specs.into(), Algo::First), settings(10));
        let c = client(p.addr);
        assert_eq!(c.asks(b"1"), b"a1");
        p.pool.servers()[0].set_admin_state(AdminState::Maint);
        if cut {
            assert_eq!(p.ended(1)[0].0, "DD");
            assert_eq!(c.asks(b"2"), b"b2");
        } else {
            assert_eq!(c.asks(b"2"), b"a2");
            assert_eq!(client(p.addr).asks(b"3"), b"b3", "a new one goes elsewhere");
        }
    }
}

#[test]
fn a_server_without_a_place_takes_nobody_and_a_disabled_listener_no_one_new() {
    let s = server("");
    let pool = Pool::with_limits(vec![ServerSpec { max_connections: Some(1), ..ServerSpec::new(s.addr) }], Algo::RoundRobin);
    let p = start("127.0.0.1:0", pool, settings(10));
    let (first, second) = (client(p.addr), client(p.addr));
    assert_eq!(first.asks(b"x"), b"x");
    second.0.send(b"x").unwrap();
    until("there is no server", || p.lost(Lost::Server) == 1);
    assert_eq!(p.gate.open(), 1, "its place is free again");
    p.pool.servers()[0].set_max_connections(0);
    p.gate.set_enabled(false);
    second.0.send(b"x").unwrap();
    until("the listener is closed", || p.lost(Lost::Closed) == 1);
    assert_eq!(first.asks(b"y"), b"y");
    p.gate.set_enabled(true);
    assert_eq!(second.asks(b"z"), b"z");
}

#[test]
fn the_server_hears_once_who_the_client_is() {
    let s = server("");
    for (at, family, len) in [("127.0.0.1:0", 0x12, 12), ("[::1]:0", 0x22, 36)] {
        let pool = Pool::with_limits(vec![ServerSpec { send_proxy: SendProxy::V2.into(), ..ServerSpec::new(s.addr) }], Algo::RoundRobin);
        let p = start(at, pool, settings(10));
        let c = client(p.addr);
        let said = c.asks(b"first");
        // PROXY, over datagrams.
        assert_eq!((&said[..12], said[12], said[13], said[15]), (&b"\r\n\r\n\0\r\nQUIT\n"[..], 0x21, family, len));
        let (header, rest) = said.split_at(16 + usize::from(len));
        assert_eq!(rest, b"first");
        let ports = &header[header.len() - 4..];
        assert_eq!(u16::from_be_bytes([ports[0], ports[1]]), c.0.local_addr().unwrap().port());
        assert_eq!(u16::from_be_bytes([ports[2], ports[3]]), p.addr.port());
        let second = c.asks(b"second");
        assert_eq!(second, b"second", "{:?} {}", p.lines.lock().unwrap(), s.seen.lock().unwrap().len());
        assert_eq!(p.listener.counts().lost(Lost::Size), 0);
    }
}

#[test]
fn sessions_are_shown_and_ended_like_connections() {
    let s = server("");
    let p = proxy(&[s.addr], settings(10));
    let c = client(p.addr);
    assert_eq!(c.asks(b"x"), b"x");
    let mine = c.0.local_addr().unwrap();
    let find = || rt::block_on(sessions::list(Default::default(), 1000)).0.into_iter().find(|v| v.client.inet() == Some(mine));
    let shown = find().unwrap();
    assert_eq!((shown.frontend.as_str(), shown.server), ("udp:test", Some(p.pool.servers()[0].number())));
    assert!(rt::block_on(sessions::kill(shown.id)));
    assert_eq!(p.ended(1)[0].0, "KD");
    assert!(find().is_none() && !rt::block_on(sessions::kill(shown.id)));
    assert_eq!(c.asks(b"y"), b"y", "the next datagram begins anew");
}

/// Whatever the system says of a datagram, the next one goes through.
#[test]
fn a_datagram_that_is_too_long_is_lost_alone() {
    let s = server("");
    let p = proxy(&[s.addr], Settings { timeout: Duration::from_secs(60), ..settings(10) });
    let c = client(p.addr);
    // What this machine lets a client send may still be too much with a header before it, or as an answer.
    let longest = (1..=65).rev().map(|k| k * 1000).find(|len| c.0.send(&vec![7; *len]).is_ok()).unwrap();
    c.0.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    let mut buf = vec![0; 65_536];
    let came = c.0.recv(&mut buf).is_ok_and(|n| n == longest);
    assert!(came || p.lost(Lost::Size) + p.lost(Lost::Buffer) > 0);
    c.0.set_read_timeout(Some(PATIENCE)).unwrap();
    assert_eq!(c.asks(b"x"), b"x");
}

/// A burst that is longer than one call takes, and one that is longer than a server's.
#[test]
fn a_server_may_say_much_for_one_question() {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = s.local_addr().unwrap();
    std::thread::spawn(move || {
        let (_, from) = s.recv_from(&mut [0; 16]).unwrap();
        for i in 0..200u8 {
            s.send_to(&[i; 300], from).unwrap();
            if i % 40 == 39 {
                std::thread::sleep(Duration::from_millis(3));
            }
        }
    });
    let p = proxy(&[addr], settings(10));
    let c = client(p.addr);
    c.0.send(b"all").unwrap();
    for i in 0..200u8 {
        assert_eq!(c.hears(), [i; 300]);
    }
    until("all are counted", || p.listener.counts().passed() == (1, 200));
}

#[test]
fn a_client_of_ipv4_is_the_same_at_a_socket_for_both() {
    let s = server("");
    let rules = TcpRules::compile(&[], &[text("connection reject unless { src 127.0.0.1 } { dst 127.0.0.1 }")], AclSet::new()).unwrap().map(Arc::new);
    let pool = Pool::with_limits(vec![ServerSpec::new(s.addr)], Algo::RoundRobin);
    let p = start(&format!("[::]:{}", port()), pool, Settings { rules, ..settings(10) });
    assert_eq!(client(SocketAddr::new(IpAddr::from([127, 0, 0, 1]), p.addr.port())).asks(b"x"), b"x");
}
