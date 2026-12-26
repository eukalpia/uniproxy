//! The UDP listeners of the process: each one with its sockets, which the master keeps open over reloads,
//! its servers and its rules.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use uniproxy_acl::cond::AclSet;
use uniproxy_config::Config;
use uniproxy_config::model::{Balance, PoolState, TcpLogging, UdpListener};
use uniproxy_core::gate::{Gate, Global};
use uniproxy_core::health::Checks;
use uniproxy_core::lb::Pool;
use uniproxy_core::meter::{self, Meter, Meters};
use uniproxy_core::overview::Overview;
use uniproxy_core::tcp_rules::TcpRules;
use uniproxy_core::udp::handover::Kin;
use uniproxy_core::udp::{self, Listener, Settings};
use uniproxy_core::upstream::TlsBuilder;
use uniproxy_core::visit::Journal;
use uniproxy_io::inherit;
use uniproxy_io::sock::{self, ListenOpts, Sock};
use uniproxy_rt::{self as rt, ThreadCtx, note};

use crate::services::Common;
use crate::{sockopts, tcp_listeners as tcpl};

/// One UDP listener, ready to run on every thread.
pub(crate) struct Udp {
    listener: Arc<Listener>,
    addr: SocketAddr,
    /// One for each thread if the system spreads the clients over them, or else one. Each thread takes its
    /// own.
    socks: Vec<Mutex<Option<Sock>>>,
    pub(crate) pool: Arc<Pool>,
    pub(crate) checks: Checks,
    pub(crate) gate: Arc<Gate>,
    pub(crate) logging: TcpLogging,
    /// The file that the state of its servers is read from, if it has one of its own.
    pub(crate) state_file: Option<(String, PathBuf)>,
    number: u32,
    guid: Option<Box<str>>,
}

/// All of them, with their statistics.
pub(crate) struct Udps {
    pub(crate) each: Vec<Udp>,
    meters: Meters,
    /// The workers before and after this one.
    kin: Option<Arc<Kin>>,
}

/// Where a listener takes its datagrams, and how the sockets are opened.
pub(crate) fn place(u: &UdpListener) -> Result<(SocketAddr, ListenOpts), String> {
    let (addr, opts) = sockopts::listener(&u.base.listen, &u.base.listen_opts)?;
    let addr = addr.inet().ok_or_else(|| format!("{addr}: datagrams are received over UDP only"))?;
    Ok((addr, opts))
}

impl Udps {
    pub(crate) fn build(all: &Common<'_>) -> Result<Udps, String> {
        // (Also without listeners: the worker before this one may have some, and is to hear that they are gone.)
        let kin = Kin::inherited().map(Arc::new);
        let each = all.config.udp.iter().map(|u| Udp::build(all, u, kin.clone())).collect::<Result<Vec<_>, _>>()?;
        let meters = Meters::new(each.iter().map(Udp::metered).collect(), all.threads)?;
        Ok(Udps { each, meters, kin })
    }

    /// Tells the worker before this one whose sessions it takes. Nothing may fail after it.
    pub(crate) fn take_over(&self) {
        if let Some(kin) = &self.kin {
            kin.take_over(self.each.iter().map(|u| u.addr).collect());
        }
    }

    /// `None`: there are none.
    pub(crate) fn overview(&self) -> Option<Overview> {
        (!self.each.is_empty()).then(|| self.meters.overview().clone())
    }

    /// What `/metrics` says of them beside the statistics of all listeners.
    pub(crate) fn prometheus(&self) -> Option<uniproxy_admin::Saying> {
        let all: Vec<Arc<Listener>> = self.each.iter().map(|u| u.listener.clone()).collect();
        (!all.is_empty()).then(|| Box::new(move |out: &mut String| udp::prometheus(all.iter().map(|l| (l.name(), l.counts())), out)) as _)
    }

    /// Starts this thread's share. `journal` makes the log of the listener with this index.
    pub(crate) fn run_on(&self, ctx: &ThreadCtx, journal: impl Fn(usize, &Udp, &Meter) -> Option<Journal>) {
        if self.each.is_empty() {
            return;
        }
        if ctx.index == 0
            && let Some(kin) = self.kin.clone()
        {
            let threads = ctx.threads;
            rt::spawn(async move { kin.receive(threads).await });
        }
        for (i, (u, meter)) in self.each.iter().zip(self.meters.of_thread(ctx.index)).enumerate() {
            let mine = u.socks.get(ctx.index).and_then(|s| s.lock().unwrap_or_else(|p| p.into_inner()).take());
            let Some(sock) = mine else { continue };
            let journal = journal(i, u, &meter);
            let (listener, picker, index) = (u.listener.clone(), u.pool.picker(ctx.index), ctx.index);
            rt::spawn(async move {
                let name = listener.name().to_owned();
                if let Err(e) = udp::serve(sock, listener, index, picker, meter, journal).await {
                    note!("{name}: thread {index}: {e}");
                }
            });
        }
    }
}

impl Udp {
    fn build(all: &Common<'_>, u: &UdpListener, kin: Option<Arc<Kin>>) -> Result<Udp, String> {
        let base = &u.base;
        let (addr, opts) = place(u)?;
        let socks = match inherit::take_udp(addr) {
            Some(socks) => socks,
            None => sock::udp_open(addr, all.threads, &opts).map_err(|e| sockopts::listen_error(addr.into(), &e))?,
        };
        let addr = sock::local_addr(&socks[0]).map_err(|e| format!("udp {}: {e}", base.listen))?;
        let name = format!("udp:{}", u.name.clone().unwrap_or_else(|| addr.to_string()));
        let mut tls = TlsBuilder::new(all.dir.map(std::path::Path::to_path_buf));
        let built = tcpl::build_pool(all, &name, &name, base, &base.pool, &mut tls, all.acls)?;
        let servers = built.pool.servers();
        let pins = tcpl::pin_lines(&base.pool, &built.starts, &servers);
        let rules = TcpRules::compile_with(&base.acls, &base.tcp_request, tcpl::with_servers(all.acls, built.wanted), None, pins)?;
        // Sessions of datagrams do not take the places of connections: anybody can begin one.
        let sessions = u.max_sessions.unwrap_or(UdpListener::DEFAULT_SESSIONS);
        let gate = Gate::new(name.clone(), sessions, Global::new(sessions));
        let listener = Listener::new(Settings {
            gate: gate.clone(),
            rules: rules.map(Arc::new),
            stick: (!all.stick.tables.is_empty()).then(|| all.stick.clone()),
            timeout: u.timeout,
            responses: u.responses,
            per_client: u.per_client(sessions),
            threads: all.threads,
            kin,
        });
        let at = if u.name.is_some() { format!(" {addr}") } else { String::new() };
        note!("{name}{at} -> {} server(s), {} socket(s), at most {sessions} sessions", servers.len(), socks.len());
        let state_file = match &base.pool.server_state {
            PoolState::File(file) => Some((name, file.clone())),
            _ => None,
        };
        Ok(Udp {
            listener,
            addr,
            socks: socks.into_iter().map(|s| Mutex::new(Some(s))).collect(),
            pool: built.pool,
            checks: built.checks,
            gate,
            logging: base.logging,
            state_file,
            number: base.ident.id,
            guid: base.ident.guid.as_ref().map(|g| g.value.as_str().into()),
        })
    }

    pub(crate) fn name(&self) -> String {
        self.listener.name().to_owned()
    }

    /// What the statistics show of it.
    fn metered(&self) -> meter::Listener {
        meter::Listener { filters: Default::default(), name: self.name(), pool: self.pool.clone(), gate: self.gate.clone(), number: self.number, guid: self.guid.clone(), routes: Vec::new(), socket: None }
    }
}

/// `--check`: what can be known without the servers and the ports.
pub(crate) fn check(config: &Config, names: &uniproxy_core::names::Names, acls: &AclSet, spoe: &uniproxy_rules::spoe::SpoeRegistry) -> Result<(), String> {
    for u in &config.udp {
        place(u).map_err(|e| format!("udp {}: {e}", u.base.listen))?;
        tcpl::check_rules(config, names, acls, spoe, &u.base, &Default::default())?;
        if let Balance::Hash(text) = &u.base.pool.balance {
            acls.expr(text).map_err(|e| format!("udp {}: balance hash {text}: {}", u.base.listen, e.message))?;
        }
    }
    Ok(())
}
