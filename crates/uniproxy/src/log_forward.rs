//! The `log_forwards` of the configuration at run time: each one receives syslog messages, over
//! TCP and UDP, and passes them on to its targets. It runs on the event loop like every other
//! listener. Writing to a target never waits, so there is no queue in between to overflow.

use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use uniproxy_config::model::{Address, ListenOptions, LogForwardDef, RuleText};
use uniproxy_io::datagrams;
use uniproxy_io::inherit::{self, Place};
use uniproxy_io::sock::{self, Sock};
use uniproxy_log::{Around, Found, Framer, HostPolicy, LogTargets, MAX_MESSAGE, Received, Timestamp};
use uniproxy_rt::{self as rt, KeepAlive, ListenOpts, LocalAccept, Runtime, SharedListener, StreamOpts, TcpStream, ThreadCtx, UdpListener, note};

use crate::sockopts;

/// Datagrams are taken into a buffer of this size, several at a time.
const DATAGRAM_BUFFER: usize = 4 * MAX_MESSAGE;
/// How long a sender is listened to after it was told that this process ends: until it is silent
/// for so long, and at most for so long in all.
const LAST_WORDS: (Duration, Duration) = (Duration::from_millis(500), Duration::from_secs(5));
/// A connection beyond `maxconn` looks for a place this often.
const NO_PLACE: Duration = Duration::from_millis(50);
/// A sender that is gone without a word gives its place back.
const KEEPALIVE: KeepAlive = KeepAlive { idle: Some(60), interval: Some(15), count: Some(4) };

/// One forwarder with its ports open.
pub(crate) struct Forwarder {
    relay: Arc<Relay>,
    streams: Vec<SharedListener>,
    /// Each is read by one thread, which takes it: so messages stay in their order.
    datagrams: Vec<Mutex<Option<Sock>>>,
}

/// Where the UDP listener `address` takes its datagrams, and how the socket is opened.
pub(crate) fn datagram_place(address: &Address) -> Result<(SocketAddr, ListenOpts), String> {
    let (addr, opts) = sockopts::listener(address, &ListenOptions::default())?;
    let addr = addr.inet().ok_or_else(|| format!("{addr}: syslog datagrams are received over UDP only"))?;
    Ok((addr, opts))
}

/// Opens the ports and the targets of every forwarder. (Without the names of the log servers in `around`,
/// [`check_loops`] is to be asked again when they are known.)
pub(crate) fn open(defs: &[LogForwardDef], global: &[RuleText], tag: &str, hostname: Option<&str>, around: &Around, runtime: &Runtime) -> Result<Vec<Forwarder>, String> {
    check_loops(defs, global, &around.names)?;
    defs.iter()
        .map(|def| {
            let own = if def.global { global } else { &[] };
            let texts = own.iter().chain(&def.targets).map(|t| t.text.as_str());
            let targets = uniproxy_log::syslog_targets_in(tag, hostname.map(str::to_string), around, texts).map_err(|e| format!("log_forwards {}: log: {e}", def.name))?;
            let relay = Arc::new(Relay {
                name: def.name.clone(),
                targets,
                host: (!def.dont_parse).then_some(def.host),
                lines_only: def.assume_ntf,
                silence: def.timeout_client,
                most: def.maxconn as usize,
                open: AtomicUsize::new(0),
                told_full: AtomicBool::new(false),
                told_bad: AtomicBool::new(false),
            });
            Forwarder::open(def, relay, runtime).map_err(|e| format!("log_forwards {}: {e}", def.name))
        })
        .collect()
}

/// One address a forwarder sends to or listens on, for cycle detection.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Endpoint {
    Ip(SocketAddr),
    Unix(std::path::PathBuf),
}

/// Stops a configuration in which messages go round: a target that is the port or unix path of a
/// listener of the same forwarder, or a chain of forwarders that leads back to the first. A loop
/// through another machine is not seen here.
pub(crate) fn check_loops(defs: &[LogForwardDef], global: &[RuleText], names: &Found) -> Result<(), String> {
    let outs: Vec<Vec<Endpoint>> = defs
        .iter()
        .map(|def| {
            let own = if def.global { global } else { &[] };
            own.iter()
                .chain(&def.targets)
                .filter_map(|t| uniproxy_log::LogDirective::parse(&t.text).ok())
                .flat_map(|d| match (d.destination.server(), &d.destination) {
                    (Some(server), _) => names.of(server).unwrap_or_default().into_iter().map(Endpoint::Ip).collect(),
                    (None, uniproxy_log::Destination::Unix(path)) => vec![Endpoint::Unix(path.clone())],
                    _ => Vec::new(),
                })
                .collect()
        })
        .collect();
    let listens: Vec<Vec<Endpoint>> = defs
        .iter()
        .map(|def| {
            def.bind
                .iter()
                .chain(&def.dgram_bind)
                .filter_map(|a| match a {
                    Address::Ip(addr) => Some(Endpoint::Ip(*addr)),
                    Address::Any { port } => Some(Endpoint::Ip(SocketAddr::from(([0, 0, 0, 0], *port)))),
                    Address::Unix(u) => u.path().map(|p| Endpoint::Unix(p.to_path_buf())),
                    Address::Name { .. } => None,
                })
                .collect()
        })
        .collect();
    match loop_edge(&outs, &listens) {
        None => Ok(()),
        Some((from, to)) => {
            let (a, b) = (&defs[from], &defs[to]);
            Err(format!("{}:{}: log_forwards {}: messages go round: a target sends to log_forwards {}, which leads back here", a.file, a.line, a.name, b.name))
        }
    }
}

/// An edge of a cycle among the forwarders, as (sender, receiver): forwarder `from` has a target
/// that a listener of forwarder `to` takes. `None` when the forwarders form no cycle.
fn loop_edge(outs: &[Vec<Endpoint>], listens: &[Vec<Endpoint>]) -> Option<(usize, usize)> {
    let takes = |dest: &Endpoint, listen: &Endpoint| match (dest, listen) {
        (Endpoint::Ip(d), Endpoint::Ip(l)) => {
            d.port() == l.port() && (l.ip().is_unspecified() || l.ip().to_canonical() == d.ip().to_canonical())
        }
        (Endpoint::Unix(d), Endpoint::Unix(l)) => d == l,
        _ => false,
    };
    let adj: Vec<Vec<usize>> = outs
        .iter()
        .map(|dests| (0..listens.len()).filter(|&g| dests.iter().any(|d| listens[g].iter().any(|l| takes(d, l)))).collect())
        .collect();
    // 0: not visited, 1: on the path being searched, 2: done.
    fn visit(f: usize, adj: &[Vec<usize>], state: &mut [u8]) -> Option<(usize, usize)> {
        state[f] = 1;
        for &g in &adj[f] {
            match state[g] {
                1 => return Some((f, g)),
                0 => {
                    if let Some(edge) = visit(g, adj, state) {
                        return Some(edge);
                    }
                }
                _ => {}
            }
        }
        state[f] = 2;
        None
    }
    let mut state = vec![0u8; adj.len()];
    for f in 0..adj.len() {
        if state[f] == 0
            && let Some(edge) = visit(f, &adj, &mut state)
        {
            return Some(edge);
        }
    }
    None
}

impl Forwarder {
    /// What is done before the process ends.
    pub(crate) fn last_words(&self) -> impl FnOnce() + Send + 'static {
        let relay = self.relay.clone();
        move || relay.targets.finish()
    }

    fn open(def: &LogForwardDef, relay: Arc<Relay>, runtime: &Runtime) -> Result<Forwarder, String> {
        let accepted = StreamOpts { keepalive: Some(KEEPALIVE), ..StreamOpts::default() };
        let mut streams = Vec::new();
        for address in &def.bind {
            let (addr, opts) = sockopts::listener(address, &ListenOptions::default())?;
            let shared = runtime.listen_with(addr, &opts, accepted).map_err(|e| sockopts::listen_error(addr, &e))?;
            note!("log_forwards {} listens on {}", def.name, shared.local_addr());
            streams.push(shared);
        }
        let mut datagrams = Vec::new();
        for address in &def.dgram_bind {
            let (addr, opts) = datagram_place(address)?;
            let sock = match inherit::take_udp(addr).and_then(|mut socks| socks.pop()) {
                Some(sock) => {
                    // The master may have had it for something else before the reload.
                    datagrams::take_in_pieces(&sock, false);
                    sock
                }
                None => sock::udp_at(&addr, opts.v6only.unwrap_or(true)).map_err(|e| sockopts::listen_error(addr.into(), &e))?,
            };
            note!("log_forwards {} listens on {}", def.name, Place::Udp(addr));
            datagrams.push(Mutex::new(Some(sock)));
        }
        Ok(Forwarder { relay, streams, datagrams })
    }

    /// Starts this thread's share.
    pub(crate) fn run_on(&self, ctx: &ThreadCtx) {
        for l in &self.streams {
            rt::spawn(accept(l.local(ctx), self.relay.clone()));
        }
        let mine = self.datagrams.iter().skip(ctx.index).step_by(ctx.threads);
        for sock in mine.filter_map(|s| s.lock().unwrap().take()) {
            rt::spawn(datagrams(UdpListener::from_sock(sock), self.relay.clone()));
        }
    }
}

/// What the listeners of a forwarder share.
struct Relay {
    name: String,
    targets: LogTargets,
    /// What is done to the host name of a message. `None`: messages are passed on unread.
    host: Option<HostPolicy>,
    lines_only: bool,
    /// How long a connection may be silent.
    silence: Duration,
    /// How many connections may be open, and how many are.
    most: usize,
    open: AtomicUsize,
    told_full: AtomicBool,
    told_bad: AtomicBool,
}

impl Relay {
    /// Passes one message on. `sender` is the address it came from, if there is one.
    fn pass(&self, message: &mut [u8], sender: &str, now: Timestamp) {
        match self.host {
            None => self.targets.relay(&Received::unread(message), b"", now),
            Some(policy) => {
                let got = Received::parse(message);
                self.targets.relay(&got, &policy.apply(got.host, sender), now)
            }
        };
    }
}

/// The seat of an open connection among `maxconn`.
struct Seat(Arc<Relay>);

impl Seat {
    fn take(relay: &Arc<Relay>, most: usize) -> Option<Seat> {
        relay.open.try_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < most).then_some(n + 1)).ok()?;
        Some(Seat(relay.clone()))
    }

    /// Waits for a place. When the process ends there is one for everybody: who was accepted has
    /// perhaps sent something already.
    async fn wait(relay: &Arc<Relay>) -> Seat {
        loop {
            let most = if rt::shutdown_requested() { usize::MAX } else { relay.most };
            if let Some(place) = Seat::take(relay, most) {
                return place;
            }
            if !relay.told_full.swap(true, Ordering::Relaxed) {
                note!("log_forwards {}: {} connections are open (maxconn), others wait; this is told once", relay.name, relay.most);
            }
            rt::sleep(NO_PLACE).await;
        }
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn accept(from: LocalAccept, relay: Arc<Relay>) {
    let _alive = rt::AcceptLoop::enter();
    while let Some((client, peer)) = from.accept_until_shutdown().await {
        // A place is awaited after the accept: a place taken before it would sit idle on a listener
        // that has no connection, while the other listeners of this forwarder wait for one.
        let place = Seat::wait(&relay).await;
        // The process does not end before the connection is read to its end.
        let alive = rt::AcceptLoop::enter();
        rt::spawn(async move {
            let _alive = alive;
            let sender = peer.ip().map_or_else(String::new, |ip| ip.to_string());
            listen_to(&client, &place.0, &sender).await;
        });
    }
}

/// Reads messages until the sender ends the connection, is silent for too long, or sends what is
/// no message.
async fn listen_to(client: &TcpStream, relay: &Relay, sender: &str) {
    let mut framer = Framer::new(relay.lines_only);
    let mut stop = pin!(rt::wait_shutdown());
    let mut ends: Option<Instant> = None;
    loop {
        let patience = ends.map_or(relay.silence, |at| LAST_WORDS.0.min(at.saturating_duration_since(rt::now())));
        // Small, so that a flood of tiny messages does not hold the thread for long.
        let mut read = pin!(rt::timeout(patience, client.recv(rt::small_buf_pool().get())));
        let next = std::future::poll_fn(|cx| match read.as_mut().poll(cx) {
            Poll::Ready(got) => Poll::Ready(Some(got)),
            Poll::Pending if ends.is_none() => stop.as_mut().poll(cx).map(|()| None),
            Poll::Pending => Poll::Pending,
        });
        match next.await {
            // The sender learns that it has to connect again, and what is on its way still counts.
            None => {
                let _ = client.shutdown_write();
                ends = Some(rt::now() + LAST_WORDS.1);
            }
            Some(Ok((Ok(1..), mut buf))) => {
                let now = Timestamp::now();
                if framer.push(buf.as_mut_slice(), |m| relay.pass(m, sender, now)).is_err() {
                    if !relay.told_bad.swap(true, Ordering::Relaxed) {
                        note!("log_forwards {}: {sender} sends a message that is too long or no syslog at all, its connection was closed; this is told once", relay.name);
                    }
                    return;
                }
            }
            Some(Ok((Ok(0), _))) => return framer.finish(|m| relay.pass(m, sender, Timestamp::now())),
            Some(Ok((Err(_), _)) | Err(_)) => return,
        }
    }
}

/// Every datagram is a message. When the process ends, those that wait are left to the next one,
/// which has the same socket.
async fn datagrams(from: UdpListener, relay: Arc<Relay>) {
    let _alive = rt::AcceptLoop::enter();
    let mut stop = pin!(rt::wait_shutdown());
    let mut buf = uniproxy_buf::BufPool::new(DATAGRAM_BUFFER, 0).get();
    let mut sender: (Option<IpAddr>, String) = (None, String::new());
    loop {
        buf.clear();
        let mut read = pin!(from.recv(buf, MAX_MESSAGE));
        let next = std::future::poll_fn(|cx| match read.as_mut().poll(cx) {
            Poll::Ready(got) => Poll::Ready(Some(got)),
            Poll::Pending => stop.as_mut().poll(cx).map(|()| None),
        });
        let Some((taken, back)) = next.await else { return };
        buf = back;
        let Ok(taken) = taken else {
            rt::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let now = Timestamp::now();
        for (length, client) in taken {
            let ip = client.map(|a| a.ip());
            if ip != sender.0 {
                sender = (ip, ip.map_or_else(String::new, |ip| ip.to_string()));
            }
            relay.pass(&mut buf.as_mut_slice()[..length], &sender.1, now);
            buf.advance(length);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Endpoint, loop_edge};
    use std::net::SocketAddr;

    fn addr(s: &str) -> Endpoint {
        Endpoint::Ip(s.parse::<SocketAddr>().unwrap())
    }

    #[test]
    fn a_target_that_is_a_listener_of_the_same_forwarder_is_a_loop() {
        let outs = vec![vec![addr("127.0.0.1:514")]];
        let listens = vec![vec![addr("127.0.0.1:514")]];
        assert_eq!(loop_edge(&outs, &listens), Some((0, 0)));
    }

    #[test]
    fn a_wildcard_listener_takes_the_targets_of_its_port() {
        let outs = vec![vec![addr("127.0.0.1:514")]];
        let listens = vec![vec![addr("0.0.0.0:514")]];
        assert_eq!(loop_edge(&outs, &listens), Some((0, 0)));
    }

    #[test]
    fn two_forwarders_that_pass_messages_to_each_other_are_a_loop() {
        // 0 sends to 1 and 1 sends to 0: the edge that closes the cycle is reported.
        let outs = vec![vec![addr("127.0.0.1:601")], vec![addr("127.0.0.1:600")]];
        let listens = vec![vec![addr("127.0.0.1:600")], vec![addr("127.0.0.1:601")]];
        assert!(loop_edge(&outs, &listens).is_some());
    }

    #[test]
    fn a_chain_of_forwarders_is_no_loop() {
        let outs = vec![vec![addr("127.0.0.1:601")], vec![addr("127.0.0.1:602")], vec![]];
        let listens = vec![vec![addr("127.0.0.1:600")], vec![addr("127.0.0.1:601")], vec![addr("127.0.0.1:602")]];
        assert_eq!(loop_edge(&outs, &listens), None);
    }

    #[test]
    fn a_unix_socket_target_looping_back_to_its_listener_is_detected() {
        let cfg = uniproxy_config::from_yaml(
            "log_forwards:\n  in:\n    bind: [\"unix:/tmp/uniproxy-loop-test.sock\"]\n    log: [\"unix:/tmp/uniproxy-loop-test.sock local0\"]\n",
            "t.yaml",
        )
        .unwrap();
        assert!(
            super::check_loops(&cfg.log_forwards, &[], &uniproxy_log::Found::default()).is_err(),
            "a forwarder targeting its own unix listener must be refused"
        );
    }
}
