//! `tls: on_demand`: a certificate for a name is got when the first client asks for it (`on_demand_tls` in Caddy).
//! For people who host domains of their customers and do not know them when they write the configuration.
//!
//! Here is what the threads with the clients use: which names may have one, those that are there, and the line of the
//! names that somebody waits for. The work is done on another thread, by the [`Engine`](engine::Engine).
//!
//! Anybody can come and ask for any name. So it costs him more than us: a name that is no host name, one that was refused
//! a moment ago or one too many of the same address ends here, with a look into a map.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use uniproxy_config::Config;
use uniproxy_config::model::{OnDemand, Site, TlsMode};
use uniproxy_rt as rt;
use uniproxy_tls::on_demand::{Late, late};
use uniproxy_tls::{CertStore, Certs, CrtShared, ListenerCerts, SignatureScheme};

use super::acme::{now_secs, publicly_certifiable};

pub(super) mod engine;

/// Names in the line for `ask`. (It has a place for a moment only: the service of the operator answers that fast.)
const LINE: usize = 1024;
/// Of these, those that clients of one address have asked for. One client who tries names does not fill the line
/// for the others; one that has many customers behind his address, or visits many of them, still gets them all: the
/// line moves on.
const OF_ONE_ADDRESS: usize = 128;
/// Names that are asked about or ordered now, those in the line too.
const UNDER_WAY: usize = 4096;
/// Refusals that are remembered, and failed orders.
const REMEMBERED: usize = 10_000;

/// Whose certificates come on demand: a section and, if a site has its own, a provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Source {
    pub section: String,
    /// The label of the provider that proves the names by dns-01 (see [`super::providers`]).
    pub provider: Option<String>,
}

/// The state that the listeners and the engine share.
pub(super) struct Shared {
    pub settings: OnDemand,
    /// What the sites of all listeners use.
    pub sources: Vec<Source>,
    kept: RwLock<HashMap<String, Arc<Kept>>>,
    line: Mutex<Line>,
    /// Tells the engine that there is something in the line.
    bell: rt::Sender<()>,
}

/// A certificate that is served.
pub(super) struct Kept {
    pub certs: CertStore,
    /// The certificate itself, PEM, without its chain: when it is to be renewed is asked with it.
    pub leaf: Vec<u8>,
    /// Seconds since the epoch.
    pub expires: i64,
    /// When a client has last asked for it, to the minute.
    used: AtomicI64,
    /// When it is to be renewed, and when its authority is asked about that again.
    pub due: AtomicI64,
    pub ask_again: AtomicI64,
    /// Of [`Shared::sources`].
    pub source: usize,
}

impl Kept {
    pub fn new(certs: CertStore, chain: &[u8], expires: i64, used: i64, source: usize) -> Kept {
        const END: &[u8] = b"-----END CERTIFICATE-----";
        let end = chain.windows(END.len()).position(|w| w == END).map_or(chain.len(), |at| at + END.len());
        let leaf = [&chain[..end], b"\n"].concat();
        Kept { certs, leaf, expires, used: AtomicI64::new(used), due: AtomicI64::new(i64::MAX), ask_again: AtomicI64::new(0), source }
    }

    pub fn last_used(&self) -> i64 {
        self.used.load(Ordering::Relaxed)
    }

    /// (Not written each time: all threads would take the memory from each other.)
    fn is_used(&self, now: i64) {
        if now - self.last_used() > 60 {
            self.used.store(now, Ordering::Relaxed);
        }
    }
}

/// A name that somebody waits for.
#[derive(Default)]
pub(super) struct Wait {
    is_over: AtomicBool,
    wakers: Mutex<Wakers>,
}

#[derive(Default)]
struct Wakers {
    next: u64,
    all: HashMap<u64, Waker>,
}

impl Wait {
    /// All that wait go on.
    pub fn end(&self) {
        self.is_over.store(true, Ordering::Release);
        let wakers = std::mem::take(&mut self.wakers().all);
        wakers.into_values().for_each(Waker::wake);
    }

    fn wakers(&self) -> MutexGuard<'_, Wakers> {
        self.wakers.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl Late for Wait {
    fn is_over(&self) -> bool {
        self.is_over.load(Ordering::Acquire)
    }
}

/// Until a [`Wait`] is over.
struct Waiting {
    wait: Arc<Wait>,
    number: Option<u64>,
}

impl Future for Waiting {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let wait = self.wait.clone();
        let mut wakers = wait.wakers();
        // (Under the lock: it does not end between this look and the waker.)
        if wait.is_over() {
            return Poll::Ready(());
        }
        let number = *self.number.get_or_insert_with(|| {
            wakers.next += 1;
            wakers.next
        });
        wakers.all.insert(number, cx.waker().clone());
        Poll::Pending
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        if let Some(number) = self.number {
            self.wait.wakers().all.remove(&number);
        }
    }
}

/// Things that are true for a while. When there are too many, the oldest are forgotten.
struct Memory<V> {
    all: HashMap<String, (V, Instant)>,
    order: VecDeque<(String, Instant)>,
}

impl<V> Memory<V> {
    fn new() -> Memory<V> {
        Memory { all: HashMap::new(), order: VecDeque::new() }
    }

    fn holds(&self, name: &str, now: Instant) -> bool {
        self.all.get(name).is_some_and(|(_, until)| *until > now)
    }

    fn get(&self, name: &str) -> Option<&V> {
        self.all.get(name).map(|(v, _)| v)
    }

    fn put(&mut self, name: &str, value: V, until: Instant) {
        self.all.insert(name.to_owned(), (value, until));
        self.order.push_back((name.to_owned(), until));
        // (An entry that was written again has an older place, which is not it any more.)
        while self.order.len() > REMEMBERED {
            let Some((name, until)) = self.order.pop_front() else { break };
            if self.all.get(&name).is_some_and(|(_, u)| *u == until) {
                self.all.remove(&name);
            }
        }
    }

    fn forget(&mut self, name: &str) {
        self.all.remove(name);
    }
}

/// A name in the line.
pub(super) struct Wanted {
    pub name: String,
    pub source: usize,
    from: Neighbourhood,
}

/// Who counts as one client: an IPv4 address, or a network of IPv6 as one customer of a provider has it. All that have
/// no address, and those of HTTP/3, whose address is not proven yet, are one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Neighbourhood {
    V4([u8; 4]),
    V6([u8; 8]),
    Unknown,
}

impl Neighbourhood {
    fn of(from: Option<IpAddr>) -> Neighbourhood {
        match from.map(|ip| ip.to_canonical()) {
            Some(IpAddr::V4(ip)) => Neighbourhood::V4(ip.octets()),
            Some(IpAddr::V6(ip)) => Neighbourhood::V6(first_half(ip)),
            None => Neighbourhood::Unknown,
        }
    }
}

fn first_half(ip: Ipv6Addr) -> [u8; 8] {
    let mut half = [0; 8];
    half.copy_from_slice(&ip.octets()[..8]);
    half
}

struct Line {
    names: VecDeque<Wanted>,
    of_address: HashMap<Neighbourhood, usize>,
    /// Those in the line and those that are worked on.
    under_way: HashMap<String, Arc<Wait>>,
    /// `ask` has said no, or nothing.
    refused: Memory<()>,
    /// The order has failed, so many times in a row.
    failed: Memory<u32>,
    /// `acme renew` has asked for these.
    by_hand: Vec<String>,
}

impl Shared {
    /// What is there of a name.
    pub fn kept(&self, name: &str) -> Option<Arc<Kept>> {
        self.kept.read().unwrap_or_else(|p| p.into_inner()).get(name).cloned()
    }

    /// Everything that is served, with its name.
    pub fn all(&self) -> Vec<(String, Arc<Kept>)> {
        self.kept.read().unwrap_or_else(|p| p.into_inner()).iter().map(|(n, k)| (n.clone(), k.clone())).collect()
    }

    pub fn keep(&self, name: &str, kept: Kept) {
        self.kept.write().unwrap_or_else(|p| p.into_inner()).insert(name.to_owned(), Arc::new(kept));
    }

    pub fn let_go(&self, name: &str) {
        self.kept.write().unwrap_or_else(|p| p.into_inner()).remove(name);
    }

    fn line(&self) -> MutexGuard<'_, Line> {
        self.line.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The first of the line. It stays under way until [`done`](Self::done).
    pub fn next(&self) -> Option<Wanted> {
        let mut line = self.line();
        let wanted = line.names.pop_front()?;
        if let Some(n) = line.of_address.get_mut(&wanted.from) {
            *n -= 1;
            if *n == 0 {
                line.of_address.remove(&wanted.from);
            }
        }
        Some(wanted)
    }

    /// Whoever waits for `name` goes on, with what there is now.
    pub fn done(&self, name: &str) {
        let wait = self.line().under_way.remove(name);
        if let Some(wait) = wait {
            wait.end();
        }
    }

    /// Nobody is asked about `name` again for this long.
    pub fn refuse(&self, name: &str, pause: Duration) {
        self.line().refused.put(name, (), Instant::now() + pause);
    }

    /// The order for `name` has failed: how many times in a row, this one counted. `pause` says how long there is none.
    pub fn failed(&self, name: &str, pause: impl FnOnce(u32) -> Duration) -> u32 {
        let mut line = self.line();
        let n = line.failed.get(name).copied().unwrap_or(0);
        line.failed.put(name, n.saturating_add(1), Instant::now() + pause(n));
        n.saturating_add(1)
    }

    pub fn succeeded(&self, name: &str) {
        self.line().failed.forget(name);
    }

    /// Whether an order for `name` has failed a short time ago.
    pub fn rests(&self, name: &str) -> bool {
        self.line().failed.holds(name, Instant::now())
    }

    /// `name`, which has no certificate, is wanted by a client at `from`. `None`: it will not get one now.
    fn want(&self, name: &str, source: usize, from: Option<IpAddr>) -> Option<Arc<Wait>> {
        let now = Instant::now();
        let mut line = self.line();
        if let Some(wait) = line.under_way.get(name) {
            return Some(wait.clone());
        }
        if line.refused.holds(name, now) || line.failed.holds(name, now) || line.names.len() >= LINE || line.under_way.len() >= UNDER_WAY {
            return None;
        }
        let from = Neighbourhood::of(from);
        let of_address = line.of_address.entry(from).or_default();
        if *of_address >= OF_ONE_ADDRESS {
            return None;
        }
        *of_address += 1;
        let wait = Arc::<Wait>::default();
        line.under_way.insert(name.to_owned(), wait.clone());
        line.names.push_back(Wanted { name: name.to_owned(), source, from });
        drop(line);
        self.bell.send(());
        Some(wait)
    }

    /// `acme renew <name>`. `None`: there is no such certificate here.
    pub fn renew(&self, name: &str) -> Option<Result<String, String>> {
        self.kept(name)?;
        let mut line = self.line();
        if line.under_way.contains_key(name) || line.by_hand.iter().any(|n| n == name) {
            return Some(Err(format!("A task is already running for {name}.")));
        }
        line.by_hand.push(name.to_owned());
        drop(line);
        self.bell.send(());
        Some(Ok(format!("Task started for {name}.")))
    }

    /// What `acme renew` has asked for since the last call.
    pub fn take_by_hand(&self) -> Vec<String> {
        std::mem::take(&mut self.line().by_hand)
    }

    /// Whether somebody is at work for `name`.
    pub fn is_under_way(&self, name: &str) -> bool {
        self.line().under_way.contains_key(name)
    }

    /// `name` is worked on without anybody who waits, for a renewal. `false`: it is already.
    pub fn begin(&self, name: &str) -> bool {
        let mut line = self.line();
        if line.under_way.contains_key(name) {
            return false;
        }
        line.under_way.insert(name.to_owned(), Arc::default());
        true
    }
}

/// The state for the sites of `config` with `tls: on_demand`, and what the engine hears the bell with. `None`: there
/// is no such site.
pub(super) fn shared(config: &Config) -> Option<(Arc<Shared>, rt::Receiver<()>)> {
    let mut sources: Vec<Source> = Vec::new();
    for site in &config.sites {
        if let Some(source) = source_of(site).filter(|s| !sources.contains(s)) {
            sources.push(source);
        }
    }
    let settings = config.tls.on_demand.clone().filter(|_| !sources.is_empty())?;
    let (bell, heard) = rt::channel();
    let line = Line { names: VecDeque::new(), of_address: HashMap::new(), under_way: HashMap::new(), refused: Memory::new(), failed: Memory::new(), by_hand: Vec::new() };
    Some((Arc::new(Shared { settings, sources, kept: RwLock::default(), line: Mutex::new(line), bell }), heard))
}

fn source_of(site: &Site) -> Option<Source> {
    let TlsMode::OnDemand { section } = &site.tls else { return None };
    Some(Source { section: section.clone(), provider: site.dns_provider.as_ref().map(|_| super::providers::of_site(&site.host)) })
}

/// The names of one listener that may have a certificate on demand, and those that are there.
pub(super) struct Gate {
    shared: Arc<Shared>,
    /// By the host of the site: where its certificates come from. `None`: from elsewhere.
    exact: HashMap<String, Option<usize>>,
    /// By what is after `*.`.
    wildcard: HashMap<String, Option<usize>>,
    any: Option<usize>,
    /// The certificates that the configuration names. A name of theirs needs no other.
    certs: ListenerCerts,
    crt: Option<Arc<CrtShared>>,
}

impl Gate {
    /// For the `sites` of a listener that serves `certs` and the lines `crt`. `None`: no site of them is on demand.
    pub fn of<'a>(shared: &Arc<Shared>, sites: impl Iterator<Item = &'a Site>, certs: &ListenerCerts, crt: Option<Arc<CrtShared>>) -> Option<Arc<Gate>> {
        let mut gate = Gate { shared: shared.clone(), exact: HashMap::new(), wildcard: HashMap::new(), any: None, certs: certs.clone(), crt };
        let mut has_one = false;
        for site in sites {
            let source = source_of(site).and_then(|s| shared.sources.iter().position(|x| *x == s));
            has_one |= source.is_some();
            match site.host.strip_prefix("*.") {
                _ if site.host == "*" => gate.any = source,
                Some(parent) => _ = gate.wildcard.insert(parent.to_owned(), source),
                None => _ = gate.exact.insert(site.host.clone(), source),
            }
        }
        has_one.then(|| Arc::new(gate))
    }

    /// Where the certificate for `name` comes from, by the site that a request for it goes to.
    fn source(&self, name: &str) -> Option<usize> {
        let of_parent = || self.wildcard.get(name.split_once('.')?.1);
        self.exact.get(name).or_else(of_parent).copied().unwrap_or(self.any)
    }

    fn is_covered(&self, name: &str) -> bool {
        self.certs.covers(name) || self.crt.as_ref().is_some_and(|crt| crt.current().names(name))
    }

    /// The certificate for `name` that is there.
    fn found(&self, name: &str) -> Option<Arc<Kept>> {
        let now = now_secs();
        let kept = self.shared.kept(name).filter(|k| k.expires > now && self.source(name).is_some() && !self.is_covered(name))?;
        kept.is_used(now);
        Some(kept)
    }

    /// Begins to get a certificate for `name`, if it may have one. `None`: there is nothing to wait for.
    fn want(&self, name: &str, from: Option<IpAddr>) -> Option<Arc<Wait>> {
        let source = self.source(name)?;
        let is_name = || uniproxy_acme::check_dns_name(name, false).is_ok() && publicly_certifiable(name);
        if self.is_covered(name) || !is_name() {
            return None;
        }
        self.shared.want(name, source, from)
    }
}

impl uniproxy_tls::on_demand::Gate for Gate {
    fn wait_for(&self, name: &str, from: Option<IpAddr>) -> Option<Pin<Box<dyn Future<Output = ()>>>> {
        let name = name.to_ascii_lowercase();
        if self.found(&name).is_some() {
            return None;
        }
        let wait = self.want(&name, from)?;
        let limit = self.shared.settings.wait;
        Some(Box::pin(async move {
            // (Without it in time the handshake fails, and the order goes on.)
            let _ = rt::timeout(limit, Waiting { wait, number: None }).await;
        }))
    }
}

/// The certificates of a listener with sites on demand: those that have come, before those of `base`.
pub(super) struct Resolver {
    gate: Arc<Gate>,
    base: Arc<dyn Certs>,
}

impl Resolver {
    pub fn over(gate: Arc<Gate>, base: Arc<dyn Certs>) -> Arc<dyn Certs> {
        Arc::new(Resolver { gate, base })
    }
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OnDemand({:?})", self.base)
    }
}

impl Certs for Resolver {
    fn choose(&self, sni: Option<&str>, schemes: &[SignatureScheme]) -> Option<Arc<uniproxy_tls::CertifiedKey>> {
        let Some(name) = sni.map(str::to_ascii_lowercase) else { return self.base.choose(sni, schemes) };
        if let Some(kept) = self.gate.found(&name) {
            return kept.certs.choose(Some(&name), schemes);
        }
        // Over TCP the client has waited for it before. HTTP/3 comes here first, and waits now. The default certificate
        // is not for a name whose own one is on its way.
        if let Some(wait) = self.gate.want(&name, None) {
            late(wait);
            return None;
        }
        self.base.choose(sni, schemes)
    }
}


#[cfg(test)]
mod tests;
