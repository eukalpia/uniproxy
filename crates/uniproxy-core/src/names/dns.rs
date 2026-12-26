//! Asks DNS servers itself, on a thread of its own.
//!
//! Every query leaves from a new port that the system picks, and only the server it went to can
//! answer there: whoever wants to forge an answer has to guess the port as well as the id. An
//! answer that does not fit into a datagram is asked for again over TCP.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use uniproxy_buf::Buf;
use uniproxy_dns::{Config, Family, Network, Resolvers, Rng, SrvOptions, Status, Verdict, wire};
use uniproxy_rt as rt;

use super::stats::{Count, Counts, Resolver};
use super::table::{Found, Known, Table};
use super::{Asker, Target};

/// Which servers are asked, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsConfig {
    pub client: Config,
    /// Which addresses go first: of this family, in one of these networks.
    pub prefer: Family,
    pub networks: Vec<Network>,
}

/// Most queries on their way. Each has a socket.
const QUERIES: usize = 64;
/// News is passed on at most this often: hundreds of answers may come at once.
const REPORT_EVERY: Duration = Duration::from_millis(20);
/// The least time between two lookups of a name that somebody wants to know at once.
const SOON: Duration = Duration::from_secs(1);

enum Event {
    /// A server of this target cannot be reached.
    Hurry(usize),
    /// A query is over, with an answer or without.
    Asked(Option<Answer>),
    Stop,
}

struct Answer {
    server: usize,
    message: Vec<u8>,
    /// It came over TCP.
    stream: bool,
}

struct Thread {
    to: rt::Sender<Event>,
    /// What it does, until it begins.
    work: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Asker for Thread {
    fn begin(self: Arc<Self>) -> Result<(), String> {
        let Some(work) = self.work.lock().unwrap_or_else(|p| p.into_inner()).take() else { return Ok(()) };
        let thread = std::thread::Builder::new().name("uniproxy-dns".into()).stack_size(1024 * 1024);
        thread.spawn(work).map(drop).map_err(|e| format!("cannot start a thread to ask DNS servers: {e}"))
    }
    fn hurry(&self, i: usize) {
        self.to.send(Event::Hurry(i));
    }
    fn stop(&self) {
        self.to.send(Event::Stop);
    }
}

/// Will look up the targets `share` of `table`, and count what the servers of `config` answer.
pub(super) fn prepare(table: Arc<Table>, share: Vec<usize>, config: DnsConfig, counts: Resolver, ignore_weight: bool) -> Result<Arc<dyn Asker>, String> {
    let mut resolvers = Resolvers::new(config.client.clone(), OsRng).map_err(|e| format!("dns: {e:?}"))?;
    for &i in &share {
        let target = &table.targets()[i].target;
        let added = match target {
            Target::One { host, .. } | Target::Each { host, .. } | Target::Apart { host, .. } => resolvers.add_name(host, config.prefer, &config.networks),
            Target::Srv { name, most } => {
                let opts = SrvOptions {
                    family_prefer: config.prefer,
                    net_prefer: config.networks.clone(),
                    ignore_weight,
                    allow_dup_ip: true,
                };
                resolvers.add_srv(name, *most, opts)
            }
        };
        added.map_err(|e| format!("dns: {}: {e:?}", target.host()))?;
    }
    let (to_thread, events) = rt::channel();
    let answers = to_thread.clone();
    let work = move || {
        rt::block_on(async move {
            let client = Client {
                table,
                share,
                resolvers,
                servers: config.client.nameservers.iter().map(|n| n.addr).zip(counts.servers.into_iter().map(|s| s.1)).collect(),
                latest: 0,
                patience: config.client.timeout_retry,
                answers,
                waiting: VecDeque::new(),
                on_their_way: 0,
                reported: HashMap::new(),
                hurries: Vec::new(),
                hurried: HashMap::new(),
            };
            client.run(events).await;
        });
    };
    Ok(Arc::new(Thread { to: to_thread, work: Mutex::new(Some(Box::new(work))) }))
}

/// Query ids must not be guessed.
pub(super) struct OsRng;

impl Rng for OsRng {
    fn next_u32(&mut self) -> u32 {
        getrandom::u32().expect("the system gives random numbers")
    }
}

/// Cryptographically random 16-bit DNS transaction id from the operating system CSPRNG.
pub fn random_u16() -> u16 {
    (getrandom::u32().expect("the system gives random numbers") & 0xffff) as u16
}

struct Query {
    server: usize,
    message: Vec<u8>,
    since: Instant,
}

struct Client {
    table: Arc<Table>,
    share: Vec<usize>,
    resolvers: Resolvers<OsRng>,
    servers: Vec<(SocketAddr, Arc<Counts>)>,
    /// The one that gave the last valid answer.
    latest: usize,
    /// How long an answer is waited for.
    patience: Duration,
    answers: rt::Sender<Event>,
    waiting: VecDeque<Query>,
    on_their_way: usize,
    /// What the table has been told about each target.
    reported: HashMap<usize, Report>,
    /// Targets to look up out of turn, and when.
    hurries: Vec<(Instant, usize)>,
    hurried: HashMap<usize, Instant>,
}

#[derive(Clone, PartialEq, Eq)]
struct Report {
    status: Status,
    servers: Vec<Known>,
    all: usize,
}

impl Client {
    async fn run(mut self, events: rt::Receiver<Event>) {
        let mut report_at = None;
        loop {
            let now = Instant::now();
            self.resolvers.accept(super::accepted());
            self.hurry_due(now);
            for (server, message) in self.resolvers.poll(now) {
                self.waiting.push_back(Query { server, message, since: now });
            }
            self.send(now);
            if report_at.is_some_and(|at| at <= now) {
                report_at = None;
                self.report();
            }
            let turns = [self.resolvers.next_due(), report_at, self.hurries.iter().map(|h| h.0).min()];
            let next = turns.into_iter().flatten().min().unwrap_or(now + Duration::from_secs(60));
            // Never quite at once: no mistake in the times may make the thread spin.
            let wait = next.saturating_duration_since(now).max(Duration::from_millis(1));
            match rt::timeout(wait, events.recv()).await {
                Ok(None | Some(Event::Stop)) => return,
                Ok(Some(Event::Hurry(i))) => {
                    let at = self.hurried.get(&i).map_or(now, |t| *t + SOON);
                    self.hurries.push((at, i));
                }
                Ok(Some(Event::Asked(answer))) => {
                    self.on_their_way -= 1;
                    if let Some(Answer { server, message, stream }) = answer {
                        let now = Instant::now();
                        let verdict = match stream {
                            true => self.resolvers.on_message(server, &message, now),
                            false => self.resolvers.on_datagram(server, &message, now),
                        };
                        self.servers[server].1.add_verdict(verdict);
                        if verdict == Verdict::Valid {
                            self.latest = server;
                        }
                    }
                    report_at.get_or_insert(now + REPORT_EVERY);
                }
                // A resolution may have ended for want of an answer.
                Err(_) => {
                    report_at.get_or_insert(now);
                }
            }
        }
    }

    fn hurry_due(&mut self, now: Instant) {
        let due: Vec<_> = self.hurries.extract_if(.., |(at, _)| *at <= now).collect();
        for (_, i) in due {
            self.table.asking(i);
            self.hurried.insert(i, now);
            let target = &self.table.targets()[i].target;
            self.resolvers.hurry(target.host(), matches!(target, Target::Srv { .. }));
        }
    }

    /// Sends what waits, as far as there is room.
    fn send(&mut self, now: Instant) {
        while self.on_their_way < QUERIES
            && let Some(q) = self.waiting.pop_front()
        {
            if now.saturating_duration_since(q.since) >= self.patience {
                continue; // another query has taken its place
            }
            self.on_their_way += 1;
            let ((to, counts), patience, answers) = (self.servers[q.server].clone(), self.patience, self.answers.clone());
            rt::spawn(async move {
                let answer = match rt::timeout(patience, ask(to, &q.message, &counts)).await {
                    Ok(Ok(answer)) => Some(answer),
                    Ok(Err(_)) => {
                        counts.add(Count::SendError);
                        None
                    }
                    Err(_) => {
                        counts.add(Count::Timeout);
                        None
                    }
                };
                answers.send(Event::Asked(answer.map(|(message, stream)| Answer { server: q.server, message, stream })));
            });
        }
    }

    /// Tells the table about every name whose resolution has ended.
    fn report(&mut self) {
        for &i in &self.share {
            let Some(report) = self.look_at(&self.table.targets()[i].target) else { continue };
            if self.reported.get(&i) == Some(&report) {
                continue;
            }
            let before = self.reported.insert(i, report.clone());
            if before.is_none_or(|b| b.servers != report.servers) && report.status == Status::Valid {
                self.servers[self.latest].1.add(Count::Update);
            }
            let trouble = match report.status {
                Status::Valid | Status::None => None,
                Status::Nx => Some("there is no such name"),
                Status::Refused => Some("the DNS server refuses to answer"),
                Status::Timeout => Some("no answer from the DNS servers"),
                Status::Other => Some("the DNS servers give no usable answer"),
            };
            let found = match &self.table.targets()[i].target {
                Target::Srv { .. } => Found::Servers(report.servers, report.all),
                _ => Found::Addrs(report.servers.into_iter().flat_map(|k| k.addrs).collect()),
            };
            self.table.learn(i, found, trouble.map(str::to_string));
        }
    }

    fn addresses_of(&self, host: &str, port: u16) -> (Status, Vec<Known>, usize) {
        let found = self.resolvers.results(host);
        let addrs: Vec<_> = found.addrs.into_iter().map(|ip| SocketAddr::new(ip, port)).collect();
        let all = addrs.len();
        (found.status, vec![Known { addrs, ..Known::default() }], all)
    }

    /// What is known about `target`; `None` before its first resolution has ended.
    fn look_at(&self, target: &Target) -> Option<Report> {
        let (status, servers, all) = match target {
            Target::One { host, port } | Target::Each { host, port, .. } => self.addresses_of(host, *port),
            // (Each of them has a port of its own.)
            Target::Apart { host, .. } => self.addresses_of(host, 0),
            Target::Srv { name, .. } => {
                let slots = self.resolvers.srv_slots(name);
                let most = slots.iter().filter_map(|s| s.dns_weight).max().unwrap_or(0);
                let known = |s: &uniproxy_dns::Slot| Known {
                    addrs: s.addr.map(|ip| SocketAddr::new(ip, s.port)).into_iter().collect(),
                    weight: s.dns_weight.map(|w| scaled(w, most)),
                    borrowed: false,
                };
                // Its targets may have to be resolved first.
                let half = slots.iter().any(|s| s.target.is_some() && s.addr.is_none());
                if half && !self.resolvers.is_settled() {
                    return None;
                }
                (self.resolvers.srv_status(name), slots.iter().map(known).collect(), self.resolvers.srv_count(name))
            }
        };
        (status != Status::None).then_some(Report { status, servers, all })
    }
}

/// The weight `w` of an SRV record as a server's, 1 to 256, when the greatest one is `most`.
/// Zero, which some name services give to all, is not "no requests" but the least there is.
fn scaled(w: u16, most: u16) -> u16 {
    let w = if most > 256 { (u32::from(w) * 256 / u32::from(most)) as u16 } else { w };
    w.max(1)
}

/// The answer to `query` from the server at `to`, and whether it came over TCP.
pub(super) async fn ask(to: SocketAddr, query: &[u8], counts: &Counts) -> io::Result<(Vec<u8>, bool)> {
    let socket = rt::UdpSocket::connect(to)?;
    socket.send(Buf::from_vec(query.to_vec())).await.0?;
    counts.add(Count::Sent);
    loop {
        let (r, buf) = socket.recv(rt::buf_pool().get()).await;
        r?;
        let message = buf.as_slice();
        if !wire::is_reply(query, message) {
            counts.add(Count::Invalid);
            continue;
        }
        if wire::is_truncated(message) {
            counts.add(Count::Truncated);
            counts.add(Count::TcpFallback);
            return Ok((ask_over_tcp(to, query).await?, true));
        }
        return Ok((message.to_vec(), false));
    }
}

/// The answer to `query` over TCP, for one that no datagram holds. The caller limits the time.
pub async fn ask_over_tcp(to: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
    let stream = rt::TcpStream::connect(to).await?;
    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(query);
    stream.send_all(Buf::from_vec(framed)).await.0?;
    let mut got = Vec::new();
    loop {
        if let Some((len, message)) = got.split_first_chunk::<2>() {
            let len = usize::from(u16::from_be_bytes(*len));
            if message.len() >= len {
                return Ok(message[..len].to_vec());
            }
        }
        let (r, buf) = stream.recv(rt::buf_pool().get()).await;
        if r? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        got.extend_from_slice(buf.as_slice());
    }
}
