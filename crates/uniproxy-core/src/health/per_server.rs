//! The checks of a pool: what the route says, with what each server has set differently.

use std::sync::Arc;

use uniproxy_acl::cond::AclSet;
use uniproxy_config::model::{Backend, BackendTls, HealthCheck};

use super::{CheckParams, HttpProbe, Probe};
use super::target::wants_tls;
use crate::overview::CheckLayer;
use crate::upstream::TlsBuilder;

/// The check of each server of a pool; `None` for one that is not checked and counts as up.
#[derive(Debug, Clone, Default)]
pub struct Checks(Arc<[Option<CheckParams>]>);

impl Checks {
    /// The same check for each of `servers` servers.
    pub fn alike(check: CheckParams, servers: usize) -> Checks {
        Checks(vec![Some(check); servers].into())
    }

    /// The check of server `i`.
    pub fn of(&self, i: usize) -> Option<&CheckParams> {
        self.0.get(i)?.as_ref()
    }

    /// How far the checks go; `None` if no server has one.
    pub fn layer(&self) -> Option<CheckLayer> {
        self.0.iter().flatten().next().map(|c| CheckLayer::of(&c.probe))
    }
}

/// Collects the [`Checks`] while the servers of a route are made.
pub struct ChecksBuilder<'a> {
    /// `None`: `health: off`.
    route: Option<CheckParams>,
    backend_tls: &'a BackendTls,
    /// The acl set that formats and expressions of the checks are compiled with.
    acls: &'a AclSet,
    each: Vec<Option<CheckParams>>,
}

impl<'a> ChecksBuilder<'a> {
    /// Compiles the route's check. An error is a format or an expression that does not compile.
    pub fn new(health: &HealthCheck, backend_tls: &'a BackendTls, acls: &'a AclSet) -> Result<ChecksBuilder<'a>, String> {
        let route = health.enabled.then(|| CheckParams::compile(health, acls)).transpose()?;
        Ok(ChecksBuilder { route, backend_tls, acls, each: Vec::new() })
    }

    /// The next `servers` servers are those of `b`.
    pub fn add(&mut self, b: &Backend, servers: usize, tls: &mut TlsBuilder) -> Result<(), String> {
        // A server with a named check (`check: NAME`) is checked by it, whatever the route says.
        let named = b.check.as_ref().and_then(|c| c.base.as_deref());
        let check = match (named, &self.route) {
            (Some(base), _) if base.enabled => of_server(&CheckParams::compile(base, self.acls)?, b, self.backend_tls, tls)?,
            (Some(_), _) => None,
            (None, Some(route)) => of_server(route, b, self.backend_tls, tls)?,
            (None, None) => None,
        };
        self.each.extend(std::iter::repeat_n(check, servers));
        Ok(())
    }

    pub fn done(self) -> Checks {
        Checks(self.each.into())
    }
}

/// Whether the probe speaks HTTP/2: its TLS must offer `h2`.
pub(super) fn needs_h2(probe: &Probe) -> bool {
    match probe {
        Probe::Grpc(_) => true,
        Probe::Http(h) => h.h2,
        _ => false,
    }
}

fn of_server(route: &CheckParams, b: &Backend, backend_tls: &BackendTls, tls: &mut TlsBuilder) -> Result<Option<CheckParams>, String> {
    let mut p = route.clone();
    if let Some(own) = &b.check {
        if own.off {
            return Ok(None);
        }
        p.port = own.port.or(p.port);
        p.addr = own.addr.or(p.addr);
        p.tls = own.tls.or(p.tls);
        p.send_proxy = own.send_proxy.or(p.send_proxy);
        p.sni = own.sni.clone().or(p.sni);
        p.every = own.every.unwrap_or(p.every);
        p.timeout = own.timeout.unwrap_or(p.timeout);
        p.fastinter = own.fastinter.or(p.fastinter);
        p.downinter = own.downinter.or(p.downinter);
        p.rise = own.rise.unwrap_or(p.rise);
        p.fall = own.fall.unwrap_or(p.fall);
        if let Some(agent) = &own.agent {
            p.agent = agent.clone();
        }
        if let Some(h2) = own.h2 {
            p.probe = match &p.probe {
                Probe::Http(h) => Probe::Http(Arc::new(HttpProbe { h2, ..(**h).clone() })),
                _ if h2 => return Err("check-proto h2 is for an HTTP check".into()),
                other => other.clone(),
            };
        }
        if let Some(observe) = own.observe {
            p.observe = observe;
        }
        p.error_limit = own.error_limit.unwrap_or(p.error_limit);
        p.on_error = own.on_error.unwrap_or(p.on_error);
        p.init_state = own.init_state.unwrap_or(p.init_state);
    }
    if needs_h2(&p.probe) && wants_tls(p.tls, p.is_moved(), b.tls) {
        // HTTP/2 by ALPN: the check's own TLS, whatever the traffic speaks.
        p.own_tls = tls.server(&Backend { tls: true, http2: true, ..b.clone() }, backend_tls)?;
    } else if !b.tls && wants_tls(p.tls, p.is_moved(), false) {
        p.own_tls = tls.server(&Backend { tls: true, ..b.clone() }, backend_tls)?;
    }
    Ok(Some(p))
}
