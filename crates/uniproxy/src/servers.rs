//! The servers of the configuration: which names stand for them, and who is asked about these names.

use std::sync::Arc;
use std::time::Duration;

use uniproxy_addr::Addr;
use uniproxy_config::Config;
use uniproxy_config::model::{Address, Backend, IpFamily, IpNet, Replicas, Resolver};
use uniproxy_core::lb::Addrs;
use uniproxy_core::names::lookup::{LookupSet, Section};
use uniproxy_core::names::{self, DnsConfig, Names, Pace, Source, Sources, Target, Wanted, Wish};
use uniproxy_dns::{Family, Hold, Nameserver, Network};
use uniproxy_rt::note;

use crate::sockopts::known_here;

const RESOLV_CONF: &str = "/etc/resolv.conf";

/// The names of all servers. Nobody is asked about them before [`look_up`].
pub(crate) fn names(config: &Config) -> Result<Names, String> {
    warn_of_files(config, backends(config).map(|b| &b.addr).chain(config.spoe.iter().flat_map(|e| &e.to)));
    let (servers, mail) = targets(config);
    if servers.is_empty() && mail.is_empty() {
        return Names::of(servers, &Sources::system());
    }
    let sources = sources(config);
    warn_of_chroot(config, &sources);
    Names::of(servers.into_iter().chain(mail.into_iter().map(Wanted::from)), &sources)
}

/// Looks up the names of all servers. Whoever is not found within a few seconds gets no requests
/// until it is.
pub(crate) fn look_up(config: &Config, names: &Names) -> Result<(), String> {
    names.begin()?;
    let (_, mail) = targets(config);
    names.settle_for(Duration::from_secs(5), |t| !mail.contains(t));
    Ok(())
}

fn backends(config: &Config) -> impl Iterator<Item = &Backend> {
    let of_sites = config.sites.iter().flat_map(|s| &s.routes).filter_map(|r| r.action.proxy()).map(|p| &p.backends);
    of_sites.chain(config.streams().flat_map(|t| t.pools()).map(|p| &p.backends)).flatten()
}

/// What is asked for: the servers, and the mail servers that are none of them. Those are followed too, for an alert is
/// sent to what they are now; but nobody waits for them, as they are not needed to serve.
fn targets(config: &Config) -> (Vec<Wanted>, Vec<Target>) {
    let servers: Vec<Wanted> = backends(config).filter_map(wanted).collect();
    let mail = config.mailers.iter().flat_map(|m| &m.servers).filter_map(|a| match a {
        Address::Name { host, port } => Some(Target::One { host: host.clone(), port: *port }),
        Address::Ip(_) | Address::Any { .. } | Address::Unix(_) => None,
    });
    // Nobody waits for the mail servers: they are not needed to serve.
    let mail = mail.filter(|m| !servers.contains(&m.clone().into())).collect();
    (servers, mail)
}

/// The servers that a backend of the configuration stands for.
pub(crate) fn of_backend(names: &Names, b: &Backend) -> Result<Vec<Addrs>, String> {
    if let Some(w) = wanted(b) {
        let mut servers = names.servers_as(&w);
        if let (Target::Apart { servers: all, .. }, Address::Name { port, .. }) = (&w.target, &b.addr) {
            // They were asked for together, and this one has a part of the answer.
            servers = all.iter().zip(servers).filter(|((p, _), _)| p == port).map(|(_, addrs)| addrs).collect();
        }
        return Ok(servers);
    }
    match &b.addr {
        Address::Ip(addr) => Ok(vec![(*addr).into()]),
        Address::Unix(a) => Ok(vec![Addr::Unix(known_here(*a)?).into()]),
        Address::Name { .. } | Address::Any { .. } => Err(format!("a backend needs a host: {}", b.addr)),
    }
}

fn wanted(b: &Backend) -> Option<Wanted> {
    let Address::Name { host, port } = &b.addr else { return None };
    let (host, port, most) = (host.clone(), *port, b.replicas.count());
    let said = b.resolve.as_deref();
    let wish = said.map_or_else(Wish::default, |r| Wish { prefer: r.prefer.map(family), networks: r.networks.as_deref().map(networks), ignore_weight: r.ignore_weight });
    let target = match b.replicas {
        Replicas::One if said.is_some_and(|r| r.apart.len() > 1) => Target::Apart { host, servers: said.map(|r| r.apart.clone()).unwrap_or_default() },
        Replicas::One => Target::One { host, port },
        Replicas::Addresses(_) => Target::Each { host, port, most },
        Replicas::Records(_) => Target::Srv { name: host, most },
    };
    Some(Wanted { target, wish })
}

fn family(f: IpFamily) -> Family {
    match f {
        IpFamily::V4 => Family::Ipv4,
        IpFamily::V6 => Family::Ipv6,
    }
}

fn networks(list: &[IpNet]) -> Vec<Network> {
    list.iter().map(|n| n.parts()).filter_map(|(ip, prefix)| Network::new(ip, prefix)).collect()
}

pub(crate) fn sources(config: &Config) -> Sources {
    let dns = &config.dns;
    uniproxy_core::names::accept_only(dns.accept);
    // SRV records cannot be had from the system, only from the servers that it asks itself.
    let of_system = std::fs::read_to_string(RESOLV_CONF).map(|t| uniproxy_dns::parse_resolv_conf(&t)).unwrap_or_default();
    let mut zones: Vec<_> = dns.zones.iter().map(|(zone, r)| (zone.clone(), source(r))).collect();
    const LOCALHOST: &str = "localhost";
    if !zones.iter().any(|(zone, _)| zone == LOCALHOST) {
        // This machine, whatever a DNS server says (RFC 6761).
        zones.push((LOCALHOST.into(), source(&Resolver { servers: None, ..dns.main.clone() })));
    }
    Sources {
        main: source(&dns.main),
        zones,
        records: (!of_system.is_empty()).then(|| client(&dns.main, &of_system)),
    }
}

fn source(r: &Resolver) -> Source {
    match &r.servers {
        Some(servers) => Source::Dns(client(r, servers)),
        None => Source::System { lookup: Arc::new(names::system), pace: Pace { every: r.every, ..Pace::default() } },
    }
}

/// The lookups of the `resolvers` sections, which `do-resolve` asks.
pub(crate) fn lookups(config: &Config) -> Result<LookupSet, String> {
    let sections = config
        .resolvers
        .iter()
        .map(|(name, r)| {
            let servers = r.servers.clone().unwrap_or_default();
            (name.clone(), Section { config: client(r, &servers).client, valid: r.hold.valid })
        })
        .collect();
    LookupSet::start(sections)
}

fn client(r: &Resolver, servers: &[std::net::SocketAddr]) -> DnsConfig {
    /// Longer than any process runs, and short enough to be added to a time.
    const FOREVER: Duration = Duration::from_secs(100 * 365 * 24 * 3600);
    let hold = |d: Option<Duration>| d.unwrap_or(FOREVER);
    DnsConfig {
        client: uniproxy_dns::Config {
            // (Set again before each round, see `names::accepted`.)
            accept: Default::default(),
            nameservers: servers.iter().map(|&addr| Nameserver { name: addr.to_string(), addr }).collect(),
            accepted_payload_size: u32::from(r.packet_size),
            resolve_retries: r.attempts,
            timeout_resolve: r.every,
            timeout_retry: r.timeout,
            hold: Hold {
                nx: hold(r.hold.nx),
                refused: hold(r.hold.refused),
                timeout: hold(r.hold.timeout),
                other: hold(r.hold.other),
                obsolete: r.hold.obsolete,
                ..Hold::default()
            },
        },
        prefer: family(r.prefer),
        networks: networks(&r.networks),
    }
}

/// The file of a unix socket is looked for again with every connection, from inside a chroot.
fn warn_of_files<'a>(config: &Config, mut servers: impl Iterator<Item = &'a Address>) {
    let Some(dir) = &config.run.chroot else { return };
    let missing = servers.find_map(|server| match server {
        Address::Unix(a) => a.path().filter(|p| !dir.join(p.strip_prefix("/").unwrap_or(p)).exists()),
        _ => None,
    });
    if let Some(path) = missing {
        note!("warning: run.chroot: the server unix:{0} is looked for in {1}{0}, and nothing is there now", path.display(), dir.display());
    }
}

/// The system reads its settings again and again, and finds none after a chroot.
fn warn_of_chroot(config: &Config, sources: &Sources) {
    let asks_system = std::iter::once(&sources.main).chain(sources.zones.iter().map(|z| &z.1)).any(|s| matches!(s, Source::System { .. }));
    if let Some(dir) = &config.run.chroot
        && asks_system
        && !dir.join("etc/resolv.conf").exists()
    {
        note!(
            "warning: servers that move will not be found: run.chroot leaves {} without etc/resolv.conf. \
             Copy it there, or name the DNS servers in dns.servers",
            dir.display()
        );
    }
}
