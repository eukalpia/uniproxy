//! What has to be asked of the DNS to prove a name by a record: what the name of the record stands for, the
//! zone that it is in, the servers of that zone, and whether they show the record already.
//!
//! Every question has a limit, every list a bound. The answers are not trusted with anything: a server that
//! lies makes an order fail and no more.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::Poll;
use std::time::{Duration, Instant};

use uniproxy_buf::Buf;
use uniproxy_dns::wire::{self, CLASS_IN, Message, RCODE_NOERROR, RCODE_NXDOMAIN, RData, TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_NS, TYPE_SOA, TYPE_TXT};
use uniproxy_dns::Name;
use uniproxy_rt::{self as rt, TcpStream, UdpSocket};

use crate::error::Error;

/// How long one server has to answer.
const PATIENCE: Duration = Duration::from_secs(3);
/// The largest answer that a datagram may bring: one that no network has to cut into pieces.
const PAYLOAD: u16 = 1232;
/// How many names one name may lead to, one after the other.
const MOST_ALIASES: usize = 8;
/// Servers of a zone that are asked. (The root has 13.)
const MOST_SERVERS: usize = 16;
/// Between two looks at the servers: from the first, doubled, up to the last.
const LOOK_AGAIN: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(10));
/// A wait that is longer is said in the log.
const QUIET: Duration = Duration::from_secs(30);

/// A TXT record that proves a name: where it is in the end, and its value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Record {
    /// The name in lower case, without a dot at the end.
    pub name: String,
    pub value: String,
}

/// The servers that are asked.
#[derive(Debug, Clone)]
pub struct DnsNet {
    resolvers: Vec<SocketAddr>,
    /// The port of the servers of a zone; not 53 only in tests.
    port: u16,
}

/// Records that the same servers are asked for.
struct OfZone<'a> {
    servers: Vec<SocketAddr>,
    /// The names and the values.
    wanted: Vec<(Name, &'a str)>,
}

/// What the servers of a zone say of the records.
#[derive(Debug, PartialEq, Eq)]
enum Look {
    /// Those that answer have them all, and there is one that does.
    Seen,
    /// This server does not have them.
    Missing(SocketAddr),
    /// Nobody answers.
    Silent,
}

impl DnsNet {
    /// `resolvers`: those that look further for their clients. Without one those of the system are asked.
    pub fn new(resolvers: Vec<SocketAddr>) -> DnsNet {
        let system = || std::fs::read_to_string("/etc/resolv.conf").map(|t| uniproxy_dns::parse_resolv_conf(&t)).unwrap_or_default();
        DnsNet { resolvers: if resolvers.is_empty() { system() } else { resolvers }, port: 53 }
    }

    #[cfg(test)]
    pub(crate) fn with_port(mut self, port: u16) -> DnsNet {
        self.port = port;
        self
    }

    /// The name that `name` stands for (CNAME), or itself.
    pub(crate) async fn alias(&self, name: &Name) -> Result<Name, Error> {
        let mut at = name.clone();
        for _ in 0..MOST_ALIASES {
            let m = self.look_up(&at, TYPE_CNAME).await?;
            let next = m.answers.iter().find_map(|r| match &r.data {
                RData::Cname(to) if r.name == at && r.class == CLASS_IN => Some(to.clone()),
                _ => None,
            });
            match next {
                Some(next) => at = next,
                None => return Ok(at),
            }
        }
        Err(Error::Failed(format!("{name} leads from name to name (CNAME) more than {MOST_ALIASES} times")))
    }

    /// The zone that `name` is in, as the resolvers see it.
    pub(crate) async fn zone(&self, name: &Name) -> Result<Name, Error> {
        let mut at = Some(name.clone());
        while let Some(asked) = at.filter(|n| !n.labels().is_empty()) {
            if let Some(zone) = zone_in(&self.look_up(&asked, TYPE_SOA).await?, &asked) {
                return Ok(zone);
            }
            at = asked.parent();
        }
        Err(Error::Failed(format!("no DNS server says which zone {name} is in")))
    }

    /// As [`zone`](Self::zone), but by what this one server has.
    pub(crate) async fn zone_at(&self, server: SocketAddr, name: &Name) -> Option<Name> {
        let mut at = Some(name.clone());
        while let Some(asked) = at.filter(|n| !n.labels().is_empty()) {
            let m = ask(server, &asked, TYPE_SOA, true).await.ok()?;
            if let Some(zone) = zone_in(&m, &asked) {
                return Some(zone);
            }
            at = asked.parent();
        }
        None
    }

    /// The addresses of the servers of `zone`.
    async fn servers(&self, zone: &Name) -> Vec<SocketAddr> {
        let Ok(m) = self.look_up(zone, TYPE_NS).await else { return Vec::new() };
        let names = m.answers.iter().filter(|r| r.name == *zone && r.class == CLASS_IN).filter_map(|r| match &r.data {
            RData::Ns(server) => Some(server.clone()),
            _ => None,
        });
        let asked = names.take(MOST_SERVERS).flat_map(|n| [(n.clone(), TYPE_A), (n, TYPE_AAAA)]);
        let found = all(asked.map(|(name, kind)| async move { self.addresses(&name, kind).await }).collect()).await;
        let mut out: Vec<SocketAddr> = found.into_iter().flatten().map(|ip| SocketAddr::new(ip, self.port)).collect();
        out.sort_unstable();
        out.dedup();
        out.truncate(2 * MOST_SERVERS);
        out
    }

    async fn addresses(&self, name: &Name, kind: u16) -> Vec<IpAddr> {
        let Ok(m) = self.look_up(name, kind).await else { return Vec::new() };
        let of_answer = m.answers.iter().filter_map(|r| match r.data {
            RData::A(ip) => Some(IpAddr::V4(ip)),
            RData::Aaaa(ip) => Some(IpAddr::V6(ip)),
            _ => None,
        });
        of_answer.take(4).collect()
    }

    /// Waits until the servers of the zones show `records`, so that whoever asks one of them finds what he
    /// looks for. `also`: a server that is known to have the zone. When no server of the zone can be reached
    /// from here, the resolvers are asked instead.
    pub(crate) async fn wait_until_seen(&self, records: &[Record], also: Option<SocketAddr>, limit: Instant) -> Result<(), Error> {
        let mut by_zone: Vec<OfZone<'_>> = Vec::new();
        for r in records {
            let name = parse(&r.name)?;
            let mut servers = match self.zone(&name).await {
                Ok(zone) => self.servers(&zone).await,
                Err(_) => Vec::new(),
            };
            if servers.is_empty() {
                servers.extend(also);
            }
            match by_zone.iter_mut().find(|z| z.servers == servers) {
                Some(z) => z.wanted.push((name, &r.value)),
                None => by_zone.push(OfZone { servers, wanted: vec![(name, &r.value)] }),
            }
        }
        let (mut pause, since, mut is_told) = (LOOK_AGAIN.0, Instant::now(), false);
        loop {
            let mut wrong = None;
            for OfZone { servers, wanted } in &by_zone {
                let seen = match look(servers, wanted, true).await {
                    Look::Silent => look(&self.resolvers, wanted, false).await,
                    seen => seen,
                };
                match seen {
                    Look::Seen => {}
                    Look::Missing(server) => wrong = Some(format!("{server} does not show the TXT record {}", wanted[0].0)),
                    Look::Silent => wrong = Some(format!("no DNS server answers for the TXT record {}", wanted[0].0)),
                }
            }
            let Some(wrong) = wrong else { return Ok(()) };
            if Instant::now() + pause >= limit {
                return Err(Error::Failed(format!("{wrong}: the time for that is up (dns_timeout)")));
            }
            // It may take minutes, and somebody may be sitting before the log.
            if !is_told && since.elapsed() >= QUIET {
                is_told = true;
                rt::note!("acme: still waiting: {wrong}; at most {} seconds more", limit.saturating_duration_since(Instant::now()).as_secs());
            }
            rt::sleep(pause).await;
            pause = (pause * 2).min(LOOK_AGAIN.1);
        }
    }

    /// Asks the resolvers in turn; the first that knows an answer decides, and that there is none is one.
    async fn look_up(&self, name: &Name, kind: u16) -> Result<Message, Error> {
        let mut last = "there is no DNS server to ask (dns.servers, /etc/resolv.conf)".to_string();
        // (Once more, for datagrams get lost.)
        for &server in self.resolvers.iter().chain(&self.resolvers) {
            match ask(server, name, kind, false).await {
                Ok(m) if matches!(m.header.rcode, RCODE_NOERROR | RCODE_NXDOMAIN) => return Ok(m),
                Ok(m) => last = format!("{server}: error {}", m.header.rcode),
                Err(e) => last = format!("{server}: {e}"),
            }
        }
        Err(Error::Failed(format!("DNS lookup of {name}: {last}")))
    }
}

/// A name of the DNS from its text.
pub(crate) fn parse(name: &str) -> Result<Name, Error> {
    Name::parse(name).map_err(|e| Error::Config(format!("{name}: no DNS name: {e:?}")))
}

/// The zone of `name` by the answer to a question about its SOA. The root and what is beside the name is none.
fn zone_in(m: &Message, name: &Name) -> Option<Name> {
    let mut of_zone = m.answers.iter().chain(&m.authority).filter(|r| matches!(r.data, RData::Soa(_)) && r.class == CLASS_IN);
    of_zone.find(|r| !r.name.labels().is_empty() && name.is_in(&r.name)).map(|r| r.name.clone())
}

/// Asks all of `servers` at the same time for all of `wanted`.
async fn look(servers: &[SocketAddr], wanted: &[(Name, &str)], direct: bool) -> Look {
    let of_server = |server: SocketAddr| async move {
        for (name, value) in wanted {
            match ask(server, name, TYPE_TXT, direct).await {
                // One that does not serve the zone, or cannot now, would send the CA to another as well.
                Ok(m) if !matches!(m.header.rcode, RCODE_NOERROR | RCODE_NXDOMAIN) => return Look::Silent,
                Ok(m) if shows(&m, name, value) => {}
                Ok(_) => return Look::Missing(server),
                Err(_) => return Look::Silent,
            }
        }
        Look::Seen
    };
    let said = all(servers.iter().map(|s| of_server(*s)).collect()).await;
    let mut seen = Look::Silent;
    for look in said {
        match look {
            Look::Missing(_) => return look,
            Look::Seen => seen = Look::Seen,
            Look::Silent => {}
        }
    }
    seen
}

fn shows(m: &Message, name: &Name, value: &str) -> bool {
    m.answers.iter().any(|r| r.name == *name && r.class == CLASS_IN && matches!(&r.data, RData::Txt(strings) if strings.concat() == value.as_bytes()))
}

/// The answer of `server`, over TCP if no datagram holds it.
async fn ask(server: SocketAddr, name: &Name, kind: u16, direct: bool) -> Result<Message, String> {
    let encode = if direct { wire::encode_direct_query } else { wire::encode_query };
    let query = encode(random_id()?, name, kind, PAYLOAD);
    let answer = rt::timeout(PATIENCE, async {
        let socket = UdpSocket::connect(server)?;
        socket.send(Buf::from_vec(query.clone())).await.0?;
        loop {
            let (r, buf) = socket.recv(rt::buf_pool().get()).await;
            r?;
            let message = buf.as_slice();
            // Whatever is no answer to this is as if it had not come.
            if !wire::is_reply(&query, message) {
                continue;
            }
            return if wire::is_truncated(message) { over_tcp(server, &query).await } else { Ok(message.to_vec()) };
        }
    });
    let bytes = answer.await.map_err(|_| "no answer".to_string())?.map_err(|e| e.to_string())?;
    Message::decode(&bytes).map_err(|e| format!("a broken answer: {e:?}"))
}

/// An id that nobody can guess.
pub(crate) fn random_id() -> Result<u16, String> {
    use ring::rand::SecureRandom;
    let mut id = [0; 2];
    ring::rand::SystemRandom::new().fill(&mut id).map_err(|_| "no random numbers".to_string())?;
    Ok(u16::from_be_bytes(id))
}

/// The answer to `message` over TCP. The caller limits the time.
pub(crate) async fn over_tcp(server: SocketAddr, message: &[u8]) -> std::io::Result<Vec<u8>> {
    let len = u16::try_from(message.len()).map_err(|_| std::io::Error::other("the message is too long"))?;
    let stream = TcpStream::connect(server).await?;
    stream.send_all(Buf::from_vec([&len.to_be_bytes(), message].concat())).await.0?;
    let mut got = Vec::new();
    loop {
        if let Some((len, message)) = got.split_first_chunk::<2>()
            && let Some(whole) = message.get(..usize::from(u16::from_be_bytes(*len)))
        {
            return Ok(whole.to_vec());
        }
        let (r, buf) = stream.recv(rt::buf_pool().get()).await;
        if r? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        got.extend_from_slice(buf.as_slice());
    }
}

/// Waits for all of `futures`, which run at the same time.
async fn all<F: Future>(futures: Vec<F>) -> Vec<F::Output> {
    let mut running: Vec<Pin<Box<F>>> = futures.into_iter().map(Box::pin).collect();
    let mut done: Vec<Option<F::Output>> = running.iter().map(|_| None).collect();
    std::future::poll_fn(move |cx| {
        for (f, out) in running.iter_mut().zip(&mut done) {
            if out.is_none()
                && let Poll::Ready(v) = f.as_mut().poll(cx)
            {
                *out = Some(v);
            }
        }
        if done.iter().all(Option::is_some) { Poll::Ready(done.iter_mut().filter_map(Option::take).collect()) } else { Poll::Pending }
    })
    .await
}
