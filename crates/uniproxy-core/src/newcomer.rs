//! A server that is added while the proxy runs: what it is made of.

use std::path::PathBuf;

use uniproxy_acl::cond::AclSet;
use uniproxy_config::model::{Backend, BackendTls, HealthCheck, ServerSocket};

use crate::announce::Introduction;
use crate::health::{CheckParams, ChecksBuilder};
use crate::mail::Alert;
use crate::lb::{Addrs, ServerSpec};
use crate::upstream::TlsBuilder;

/// What is wanted, as the configuration would say it of a route with this one server.
#[derive(Debug, Clone)]
pub struct Wanted {
    pub backend: Backend,
    pub tls: BackendTls,
    pub socket: ServerSocket,
    pub health: HealthCheck,
}

/// A server that is ready to join a pool.
pub struct Newcomer {
    pub spec: ServerSpec,
    /// `None`: it is not checked.
    pub check: Option<CheckParams>,
    /// Where the changes of its state are mailed: the alerts of its route or listener.
    pub alert: Option<Alert>,
}

impl Newcomer {
    /// `shared` are the check and the `server_socket` of the route it joins, `dir` is where relative
    /// paths begin.
    pub fn new(wanted: &Wanted, addrs: Addrs, shared: (&HealthCheck, &ServerSocket), acls: &AclSet, dir: Option<PathBuf>) -> Result<Newcomer, String> {
        let Wanted { backend, tls, socket, health } = wanted;
        let (shared, around) = shared;
        let socket = backend.socket_as(socket).clone().or(around);
        let backend = &Backend { own_socket: Some(Box::new(socket)), ..backend.clone() };
        let mut builder = TlsBuilder::new(dir);
        let to_server = builder.server(backend, tls)?;
        let health = joined(health, shared);
        let mut checks = ChecksBuilder::new(&health, tls, acls)?;
        checks.add(backend, 1, &mut builder)?;
        let introduction = Introduction::compile(backend, tls, around, acls)?;
        Ok(Newcomer { spec: ServerSpec::of(backend, around, addrs, to_server, introduction), check: checks.done().of(0).cloned(), alert: None })
    }
}

/// As in HAProxy: what is asked and what must be answered is said once for all servers, when and
/// where by each of them.
fn joined(own: &HealthCheck, shared: &HealthCheck) -> HealthCheck {
    HealthCheck {
        enabled: own.enabled,
        every: own.every,
        timeout: if shared.enabled { shared.timeout } else { own.timeout },
        rise: own.rise,
        fall: own.fall,
        fastinter: own.fastinter,
        downinter: own.downinter,
        init_state: own.init_state,
        agent: own.agent.clone(),
        sni: own.sni.clone(),
        observe: own.observe,
        error_limit: own.error_limit,
        on_error: own.on_error,
        port: own.port,
        addr: own.addr,
        tls: own.tls,
        send_proxy: own.send_proxy,
        h2: own.h2 || shared.h2,
        ..shared.clone()
    }
}
