//! Servers that are given by name: finds their addresses at the start and keeps them up to date.
//!
//! A container that is restarted gets another address, and a proxy that looked its name up once
//! goes on asking at the old one. Here every name is looked up again and again, and at once when
//! its server cannot be reached.
//!
//! - [`table`]: what is known about every name, and which servers live by it.
//! - [`system`]: asks the system (`/etc/hosts`, DNS with search domains, whatever it is set up for).
//! - [`dns`]: asks DNS servers itself: other servers than the system's, and SRV records.
//! - [`stats`]: what became of the queries to them.

use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use crate::lb::{Addrs, Server};
use table::Table;

mod dns;
mod family;
pub mod lookup;
mod stats;
mod system;
mod table;
mod wish;

pub use dns::{DnsConfig, ask_over_tcp, random_u16};
pub use family::{accept_only, accepted};
pub use stats::{Counts, Resolver};
pub use system::{Lookup, Pace};
pub use wish::{Wanted, Wish};

/// The system's answer.
pub fn system(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let accept = accepted();
    Ok((host, port).to_socket_addrs()?.filter(|a| accept.takes(&a.ip())).collect())
}

/// What the configuration gives by one name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Target {
    /// One server. If the name has several addresses, the others are for when the first does
    /// not answer.
    One { host: String, port: u16 },
    /// A server for each address of the name, `most` at most.
    Each { host: String, port: u16, most: usize },
    /// A server for each SRV record of the name, `most` at most.
    Srv { name: String, most: usize },
    /// Servers of one backend that have the same name and are to have different addresses: the port of
    /// each, and whether it may have the address of another one when there are not enough.
    Apart { host: String, servers: Vec<(u16, bool)> },
}

impl Target {
    /// The name that is looked up.
    fn host(&self) -> &str {
        match self {
            Target::One { host, .. } | Target::Each { host, .. } | Target::Apart { host, .. } => host,
            Target::Srv { name, .. } => name,
        }
    }

    /// The names of its servers.
    fn servers(&self) -> Vec<String> {
        match self {
            Target::One { host, port } => vec![format!("{host}:{port}")],
            Target::Each { host, port, most } => (1..=*most).map(|i| format!("{host}:{port}/{i}")).collect(),
            Target::Srv { name, most } => (1..=*most).map(|i| format!("{name}/{i}")).collect(),
            Target::Apart { host, servers } => servers.iter().map(|(port, _)| format!("{host}:{port}")).collect(),
        }
    }
}

/// Who is asked about a name.
#[derive(Clone)]
pub enum Source {
    System { lookup: Arc<Lookup>, pace: Pace },
    Dns(DnsConfig),
}

/// Who is asked about which names.
#[derive(Clone)]
pub struct Sources {
    /// About every name that is in none of the zones.
    pub main: Source,
    /// About a domain and what is below it: `consul`, `corp.example`.
    pub zones: Vec<(String, Source)>,
    /// About SRV records, if the source of the name is the system, which cannot tell.
    pub records: Option<DnsConfig>,
}

impl Sources {
    /// Everything from the system.
    pub fn system() -> Sources {
        let main = Source::System { lookup: Arc::new(system), pace: Pace::default() };
        Sources { main, zones: Vec::new(), records: None }
    }

    /// The source for `target`: its zone, the longest if there are several, is the index less
    /// one; 0 is `main`, and the last is `records`.
    fn pick(&self, target: &Target) -> Result<(usize, Source), String> {
        let host = target.host();
        let below = |zone: &str| host.strip_suffix(zone).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'));
        let zone = (0..self.zones.len()).filter(|&i| below(&self.zones[i].0)).max_by_key(|&i| self.zones[i].0.len());
        let (at, source) = zone.map_or((0, &self.main), |i| (i + 1, &self.zones[i].1));
        match (target, source, &self.records) {
            (Target::Srv { .. }, Source::System { .. }, Some(dns)) => Ok((self.zones.len() + 1, Source::Dns(dns.clone()))),
            (Target::Srv { name, .. }, Source::System { .. }, None) => {
                Err(format!("no DNS server to ask for the SRV records of {name}: set dns.servers"))
            }
            _ => Ok((at, source.clone())),
        }
    }

    /// What the source with this number is for.
    fn name(&self, id: usize) -> String {
        match id.checked_sub(1) {
            None => "dns".into(),
            Some(i) => self.zones.get(i).map_or("system".into(), |(zone, _)| zone.clone()),
        }
    }
}

/// Something that looks names up, one after the other or all at once.
trait Asker: Send + Sync {
    /// Starts its threads. Once.
    fn begin(self: Arc<Self>) -> Result<(), String>;
    /// Looks target `i` up as soon as the pace allows. Called once until [`Table::asking`].
    fn hurry(&self, i: usize);
    /// Ends the lookups.
    fn stop(&self);
}

/// The names of all servers. Lookups end when it is dropped.
pub struct Names {
    table: Arc<Table>,
    /// By source; and which one is asked about each target.
    askers: Vec<Arc<dyn Asker>>,
    asker_of: Vec<usize>,
    resolvers: Vec<Resolver>,
    asks_system: bool,
    begun: AtomicBool,
}

impl Names {
    /// Begins to look up `targets`.
    pub fn watch(targets: impl IntoIterator<Item = impl Into<Wanted>>, sources: &Sources) -> Result<Names, String> {
        let names = Names::of(targets, sources)?;
        names.begin()?;
        Ok(names)
    }

    /// The names `targets`. Nobody is asked about them before [`begin`](Names::begin).
    pub fn of(targets: impl IntoIterator<Item = impl Into<Wanted>>, sources: &Sources) -> Result<Names, String> {
        let table = Arc::new(Table::new(targets));
        // The targets of each source, by its number, that want the same.
        let mut shares: Vec<(usize, &Wish, Source, Vec<usize>)> = Vec::new();
        for (i, Wanted { target, wish }) in table.targets().iter().enumerate() {
            let (id, source) = sources.pick(target)?;
            match shares.iter_mut().find(|(other, theirs, ..)| (*other, *theirs) == (id, wish)) {
                Some((.., share)) => share.push(i),
                None => shares.push((id, wish, source, vec![i])),
            }
        }
        let asks_system = shares.iter().any(|(_, _, source, _)| matches!(source, Source::System { .. }));
        let shares: Vec<_> = shares.into_iter().map(|(id, wish, source, share)| (id, wish.clone(), source, share)).collect();
        let mut names = Names { asker_of: vec![0; table.targets().len()], table, askers: Vec::new(), resolvers: Vec::new(), asks_system, begun: AtomicBool::new(false) };
        for (id, wish, source, share) in shares {
            for &i in &share {
                names.asker_of[i] = names.askers.len();
            }
            let table = names.table.clone();
            names.askers.push(match source {
                Source::System { lookup, pace } if wish.is_plain() => system::prepare(table, share, lookup, pace),
                Source::System { lookup, pace } => {
                    let ordered = move |host: &str, port: u16| {
                        let mut list = lookup(host, port)?;
                        wish.order(&mut list);
                        Ok(list)
                    };
                    system::prepare(table, share, Arc::new(ordered), pace)
                }
                Source::Dns(mut config) => {
                    config.prefer = wish.prefer.unwrap_or(config.prefer);
                    config.networks = wish.networks.unwrap_or(config.networks);
                    // The same DNS servers are counted together, whoever asks them.
                    let name = sources.name(id);
                    let known = names.resolvers.iter().find(|r| r.name == name).cloned();
                    let resolver = known.unwrap_or_else(|| {
                        let servers = config.client.nameservers.iter().map(|n| (n.name.clone(), Arc::default())).collect();
                        let resolver = Resolver { name, servers };
                        names.resolvers.push(resolver.clone());
                        resolver
                    });
                    dns::prepare(table, share, config, resolver, wish.ignore_weight)?
                }
            });
        }
        Ok(names)
    }

    /// Begins to look up the names, unless that has begun already.
    pub fn begin(&self) -> Result<(), String> {
        if self.begun.swap(true, Ordering::Relaxed) { Ok(()) } else { self.askers.iter().try_for_each(|a| a.clone().begin()) }
    }

    /// Whether the system is asked about one of them: it reads files of its own for that.
    pub fn asks_system(&self) -> bool {
        self.asks_system
    }

    /// The DNS servers that are asked, and how they do.
    pub fn resolvers(&self) -> &[Resolver] {
        &self.resolvers
    }

    /// Waits until every name has been looked up once, `limit` at most.
    pub fn settle(&self, limit: Duration) {
        self.settle_for(limit, |_| true);
    }

    /// The same for those that `matters` says yes to.
    pub fn settle_for(&self, limit: Duration, matters: impl Fn(&Target) -> bool) {
        self.table.settle(limit, matters);
    }

    /// The servers of `target`, with the addresses that are known by now.
    pub fn servers(&self, target: &Target) -> Vec<Addrs> {
        self.servers_as(&target.clone().into())
    }

    /// The same for servers that want something.
    pub fn servers_as(&self, wanted: &Wanted) -> Vec<Addrs> {
        let mark = wanted.mark();
        let of = |name: String| {
            let asked_as = format!("{name}{mark}");
            Addrs { list: self.table.addresses(&asked_as), name, unix: None, asked_as: (!mark.is_empty()).then_some(asked_as) }
        };
        wanted.target.servers().into_iter().map(of).collect()
    }

    /// Keeps the address of `server`, which nobody uses yet, up to date, if it is given by one of the names. What is
    /// known by now it has at once, as if it had been made with it.
    pub fn attach(&self, server: &Arc<Server>) {
        let Some(i) = self.table.attach(server) else { return };
        let table = Arc::downgrade(&self.table);
        let asker = Arc::downgrade(&self.askers[self.asker_of[i]]);
        server.when_unreachable(Box::new(move || hurry(&table, &asker, i)));
    }
}

impl Drop for Names {
    fn drop(&mut self) {
        self.askers.iter().for_each(|a| a.stop());
    }
}

/// Every request to a server that is gone comes by here: only the first one asks.
fn hurry(table: &Weak<Table>, asker: &Weak<dyn Asker>, i: usize) {
    if let (Some(table), Some(asker)) = (table.upgrade(), asker.upgrade())
        && table.first_to_hurry(i)
    {
        asker.hurry(i);
    }
}
