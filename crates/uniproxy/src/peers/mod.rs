//! The `peers` sections at run time: stick tables that several proxies keep the same. Each
//! section with tables has one task for its copy, one for each member that is connected to, one
//! for the connections that members open to this machine, and one that hands the tables to a new
//! process at shutdown. All of them run on a dedicated background thread (`uniproxy-peers`) so
//! peer traffic and table expiry never block client threads.

mod hub;
mod link;
mod mirror;
mod seats;
mod tls;
#[cfg(test)]
mod talk;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use uniproxy_api::peers::PeersShared;
use uniproxy_config::Config;
use uniproxy_config::model::{Address, ListenOptions, PeersDef};
use uniproxy_core::names::{Names, Target};
use uniproxy_core::stick::{Shared, Tables};
use uniproxy_rt::{self as rt, Runtime, SharedListener, StreamOpts, ThreadCtx, note};

use self::hub::{Hub, Parts, Remote};
use self::mirror::Mirror;
use self::tls::Tls;
use crate::servers;
use crate::sockopts;

/// What a section needs to run: its listener, its remote members and its tables.
struct Section {
    name: String,
    local: String,
    epoch: Instant,
    /// Our own address, as the connections of a handover go to it.
    listen: Option<(SharedListener, SocketAddr)>,
    remotes: Vec<(String, Remote)>,
    /// The names of the members that are host names, followed from start to end.
    names: Option<Arc<Names>>,
    /// The shard of each remote member (0: none).
    member_shards: Vec<(String, u32)>,
    mirrors: Vec<Mirror>,
    tls: Option<Tls>,
    max_frames: usize,
    allow: Vec<uniproxy_config::model::Net>,
    reloading: bool,
    /// The members in the order of the configuration, for `show peers`.
    member_list: Vec<(String, bool, String)>,
    teach: Duration,
}

/// Every `peers` section of the configuration that has a table, until the peers thread starts them.
pub(crate) struct Peers {
    sections: Mutex<Option<Vec<Section>>>,
    /// The snapshot `show peers` reads.
    shared: PeersShared,
}

/// The addresses this machine listens on for its `peers` sections: the supervisor opens them, so a
/// new process can take them over at a reload. A section without tables does nothing, so it has none.
pub(crate) fn local_addresses(config: &Config) -> Vec<&Address> {
    let has_tables = |def: &&PeersDef| config.stick_tables.iter().any(|t| t.peers.as_ref().is_some_and(|r| r.name == def.name));
    config.peers.iter().filter(has_tables).filter_map(|def| local_member(def).map(|m| &m.address)).collect()
}

/// The member that is this machine: `localpeer`, or the name of the host.
fn local_member(def: &PeersDef) -> Option<&uniproxy_config::model::PeerDef> {
    let local = def.localpeer.clone().unwrap_or_else(system_name);
    def.members.iter().find(|m| m.name == local)
}

/// An address as the configuration writes it, for `show peers` when it is not resolved.
fn written_address(address: &Address) -> String {
    match address {
        Address::Ip(a) => a.to_string(),
        Address::Any { port } => format!(":{port}"),
        Address::Name { host, port } => format!("{host}:{port}"),
        Address::Unix(_) => String::new(),
    }
}

impl Peers {
    /// The snapshot that `show peers` reads.
    pub(crate) fn shared(&self) -> PeersShared {
        self.shared.clone()
    }

    /// Opens the listeners of the local members. `None` when no table names a section.
    pub(crate) fn build(config: &Config, stick: &Shared, dir: Option<&Path>) -> Result<Option<Peers>, String> {
        let Shared { tables, epoch } = stick;
        let reloading = std::env::var_os(crate::supervisor::RELOAD_ENV).is_some();
        // A handover ends before the process is killed for not ending.
        let teach = link::TEACH.min(config.run.hard_stop_after);
        let mut sections = Vec::new();
        for def in &config.peers {
            let mirrors = mirrors_of(config, def, tables)?;
            if mirrors.is_empty() {
                continue;
            }
            let tls = def.tls.as_ref().map(|t| tls::load(t, dir)).transpose()?;
            let local = def.localpeer.clone().unwrap_or_else(system_name);
            let mut listen = None;
            let mut remotes = Vec::new();
            for m in &def.members {
                if m.name == local {
                    if let Address::Name { .. } | Address::Unix(_) = m.address {
                        return Err(format!("{}:{}: peers {}: the address of this machine (\"{local}\") must be an IP address and a port", m.file, m.line, def.name));
                    }
                    let (addr, opts) = sockopts::listener(&m.address, &ListenOptions::default())?;
                    // One thread accepts: a socket for each would keep the clients that the others get.
                    let shared = Runtime::new(1).listen_with(addr, &opts, StreamOpts::default()).map_err(|e| format!("peers {}: {}", def.name, sockopts::listen_error(addr, &e)))?;
                    note!("peers {} listens on {}", def.name, shared.local_addr());
                    let own = match shared.local_addr().inet() {
                        Some(a) => connect_to(a),
                        None => return Err(format!("peers {}: the address of \"{local}\" must be IP:port", def.name)),
                    };
                    listen = Some((shared, own));
                    continue;
                }
                let remote = match &m.address {
                    Address::Ip(addr) => Remote::Fixed(*addr),
                    Address::Name { host, port } => Remote::Named { host: host.clone(), port: *port },
                    _ => return Err(format!("{}:{}: peers {}: the address of \"{}\" must be IP:port or host:port", m.file, m.line, def.name, m.name)),
                };
                remotes.push((m.name.clone(), remote));
            }
            let named: Vec<Target> = remotes
                .iter()
                .filter_map(|(_, r)| match r {
                    Remote::Named { host, port } => Some(Target::One { host: host.clone(), port: *port }),
                    Remote::Fixed(_) => None,
                })
                .collect();
            let names = if named.is_empty() {
                None
            } else {
                Some(Arc::new(Names::of(named, &servers::sources(config)).map_err(|e| format!("peers {}: {e}", def.name))?))
            };
            if listen.is_none() {
                note!("peers {}: \"{local}\" is not a member, so this machine only connects out", def.name);
            }
            let public = |m: &uniproxy_config::model::PeerDef| match m.address {
                Address::Ip(a) => !tls::private(a.ip()),
                Address::Name { .. } => true,
                _ => false,
            };
            if tls.is_none() && def.members.iter().any(public) {
                note!("warning: peers {} has a member on a public address and no tls: its tables go over the network in the clear. Add tls: {{cert, key, ca}}.", def.name);
            }
            let max_frames = config.limits.peers_max_updates as usize;
            let allow = def.allow.clone();
            let member_shards = def.members.iter().filter(|m| m.name != local).map(|m| (m.name.clone(), m.shard)).collect();
            let member_list = def.members.iter().map(|m| (m.name.clone(), m.name == local, written_address(&m.address))).collect();
            sections.push(Section { name: def.name.clone(), local, epoch: *epoch, listen, remotes, names, member_shards, member_list, mirrors, tls, max_frames, allow, reloading, teach });
        }
        Ok((!sections.is_empty()).then(|| Peers { sections: Mutex::new(Some(sections)), shared: PeersShared::default() }))
    }

    /// Looks up the names of the members, of those sections for whose names `now` says yes.
    pub(crate) fn find_members(&self, now: impl Fn(&Names) -> bool) -> Result<(), String> {
        let sections = self.sections.lock().unwrap_or_else(|p| p.into_inner());
        for (section, names) in sections.iter().flatten().filter_map(|s| s.names.as_ref().filter(|n| now(n)).map(|n| (s, n))) {
            names.begin().map_err(|e| format!("peers {}: {e}", section.name))?;
            // (After a crash the clients wait; a member that is found later is connected to then.)
            if !crate::lifecycle::after_crash() {
                names.settle(Duration::from_secs(2));
            }
        }
        Ok(())
    }

    /// Starts every peers section on its own background event-loop thread so peer sync and expiry
    /// never compete with client-serving threads.
    pub(crate) fn start(&self) -> std::io::Result<()> {
        let Some(sections) = self.sections.lock().unwrap().take() else {
            return Ok(());
        };
        let shared = self.shared.clone();
        rt::beside("uniproxy-peers", move || async move {
            for s in sections {
                let listen_ip = s.listen.as_ref().and_then(|(l, _)| l.local_addr().ip());
                let names_of: Vec<String> = s.remotes.iter().map(|(n, _)| n.clone()).collect();
                let hub = Rc::new(Hub::new(Parts {
                    name: s.name,
                    local: s.local,
                    epoch: s.epoch,
                    mirrors: s.mirrors,
                    remotes: s.remotes,
                    names: s.names,
                    member_shards: s.member_shards,
                    listen_ip,
                    tls: s.tls,
                    max_frames: s.max_frames,
                    allow: s.allow,
                    reloading: s.reloading,
                    member_list: s.member_list,
                    shared: shared.clone(),
                }));
                rt::spawn(link::bridge(hub.clone()));
                if let Some((l, own)) = s.listen {
                    rt::spawn(link::accept(hub.clone(), l.local(&ThreadCtx { index: 0, threads: 1 })));
                    rt::spawn(link::handover(hub.clone(), own, s.teach));
                }
                for name in names_of {
                    rt::spawn(link::connect(hub.clone(), name));
                }
            }
            std::future::pending::<()>().await
        })
    }
}

/// The address a connection to our own listener goes to: an unspecified address means this
/// machine, so loopback.
fn connect_to(addr: SocketAddr) -> SocketAddr {
    let ip = match addr.ip() {
        IpAddr::V4(v) if v == Ipv4Addr::UNSPECIFIED => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v) if v == Ipv6Addr::UNSPECIFIED => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, addr.port())
}

/// The copies of the stick tables that name `def`.
fn mirrors_of(config: &Config, def: &PeersDef, tables: &Tables) -> Result<Vec<Mirror>, String> {
    let mut out = Vec::new();
    for t in config.stick_tables.iter().filter(|t| t.peers.as_ref().is_some_and(|r| r.name == def.name)) {
        let Some(table) = tables.get(&t.name) else {
            return Err(format!("{}:{}: stick_tables.{}: the table is not built", t.file, t.line, t.name));
        };
        out.push(Mirror::new(table.clone(), t.recv_only, def.shards).map_err(|e| format!("{}:{}: peers {}: {e}", t.file, t.line, def.name))?);
    }
    Ok(out)
}

/// The name of this machine, when `localpeer` is not set.
fn system_name() -> String {
    uniproxy_log::system_hostname().unwrap_or_default()
}

/// Checks the sections without opening anything: the tables must fit the protocol and the
/// addresses must be IP addresses.
pub(crate) fn check(config: &Config, stick: &Shared, dir: Option<&Path>) -> Result<(), String> {
    for def in &config.peers {
        mirrors_of(config, def, &stick.tables)?;
        if let Some(t) = &def.tls {
            tls::load(t, dir)?;
        }
    }
    Ok(())
}
