//! The checks of a pool: what the route says, with what each server has set differently.

use std::sync::Arc;

use uniproxy_acl::cond::AclSet;
use uniproxy_config::model::{Address, Backend, BackendTls, HealthCheck, Sni};
use uniproxy_tls::ServerName;

use super::{CheckParams, HttpProbe, Probe};
use super::target::wants_tls;
use crate::mail::Alert;
use crate::upstream::TlsBuilder;

/// The check of each server of a pool; `None` for one that is not checked and counts as up.
/// With `alert`, a change of state of any of the servers is mailed (see [`crate::mail`]).
#[derive(Debug, Clone, Default)]
pub struct Checks {
    each: Arc<[Option<CheckParams>]>,
    alert: Option<Alert>,
}

impl Checks {
    /// The same check for each of `servers` servers.
    pub fn alike(check: CheckParams, servers: usize) -> Checks {
        Checks { each: vec![Some(check); servers].into(), alert: None }
    }

    /// The check of server `i`.
    pub fn of(&self, i: usize) -> Option<&CheckParams> {
        self.each.get(i)?.as_ref()
    }

    /// Where the changes of the servers are mailed, if anywhere.
    pub fn alert(&self) -> Option<&Alert> {
        self.alert.as_ref()
    }
}

/// Collects the [`Checks`] while the servers of a route are made.
pub struct ChecksBuilder<'a> {
    /// The check of the route, and the `Host` that it sends. `None`: `health: off`.
    route: Option<(CheckParams, Option<String>)>,
    backend_tls: &'a BackendTls,
    /// The acl set that formats and expressions of the checks are compiled with.
    acls: &'a AclSet,
    each: Vec<Option<CheckParams>>,
    alert: Option<Alert>,
    /// The backend's name for the state header of each check.
    backend: Option<String>,
}

impl<'a> ChecksBuilder<'a> {
    /// Compiles the route's check. An error is a format or an expression that does not compile.
    pub fn new(health: &HealthCheck, backend_tls: &'a BackendTls, acls: &'a AclSet) -> Result<ChecksBuilder<'a>, String> {
        let route = health.enabled.then(|| Ok::<_, String>((CheckParams::compile(health, acls)?, host_of(health)))).transpose()?;
        Ok(ChecksBuilder { route, backend_tls, acls, each: Vec::new(), alert: None, backend: None })
    }

    /// The name of the backend that the state header names its servers by.
    pub fn backend(&mut self, name: impl Into<String>) {
        self.backend = Some(name.into());
    }

    /// Where the changes of the servers of this route are mailed.
    pub fn alert(&mut self, alert: Option<Alert>) {
        self.alert = alert;
    }

    /// The next `servers` servers are those of `b`.
    pub fn add(&mut self, b: &Backend, servers: usize, tls: &mut TlsBuilder) -> Result<(), String> {
        // A server with a named check (`check: NAME`) is checked by it, whatever the route says.
        let named = b.check.as_ref().and_then(|c| c.base.as_deref());
        let check = match (named, &self.route) {
            (Some(base), _) if base.enabled => of_server(&CheckParams::compile(base, self.acls)?, host_of(base), b, self.backend_tls, tls)?,
            (Some(_), _) => None,
            (None, Some((route, host))) => of_server(route, host.clone(), b, self.backend_tls, tls)?,
            (None, None) => None,
        };
        let check = check.map(|mut c| {
            c.links.iter_mut().for_each(|link| link.backend = self.backend.clone());
            c.backend = self.backend.clone();
            c
        });
        self.each.extend(std::iter::repeat_n(check, servers));
        Ok(())
    }

    pub fn done(self) -> Checks {
        Checks { each: self.each.into(), alert: self.alert }
    }
}

/// The name in the `Host` that a check sends, if it is always the same.
fn host_of(health: &HealthCheck) -> Option<String> {
    let host = health.host.as_deref()?;
    let name = host.rsplit_once(':').map_or(host, |(name, _)| name).to_ascii_lowercase();
    ServerName::try_from(name.as_str()).is_ok().then_some(name)
}

/// A check over TLS of a server that has no name at all would fail each time.
fn has_a_name(p: &CheckParams, b: &Backend, tls: &BackendTls) -> Result<(), String> {
    let nameless = matches!(tls.sni, Some(Sni::Format(_))) && matches!(b.addr, Address::Ip(_)) && p.sni.is_none();
    if nameless && tls.verify && tls.verify_host.is_none() && wants_tls(p.tls, p.is_moved(), b.tls) {
        return Err(format!("backend_tls.sni is a name of each request, so the check of {} has none: set health.sni (or health.host), or health: off", b.addr));
    }
    Ok(())
}

/// Whether the probe speaks HTTP/2: its TLS must offer `h2`.
pub(super) fn needs_h2(probe: &Probe) -> bool {
    match probe {
        Probe::Grpc(_) => true,
        Probe::Http(h) => h.h2,
        _ => false,
    }
}

/// Whether the TLS of a check offers something else than that of the traffic: HTTP/2, or what `alpn` says.
pub(super) fn offers_its_own(p: &CheckParams) -> bool {
    !p.alpn.is_empty() || needs_h2(&p.probe)
}

fn of_server(route: &CheckParams, host: Option<String>, b: &Backend, backend_tls: &BackendTls, tls: &mut TlsBuilder) -> Result<Option<CheckParams>, String> {
    let backend_tls = b.tls_as(backend_tls);
    let mut p = route.clone();
    if let Some(own) = &b.check {
        if own.off {
            return Ok(None);
        }
        p.port = own.port.or(p.port);
        p.addr = own.addr.or(p.addr);
        p.tls = own.tls.or(p.tls);
        p.send_proxy = own.send_proxy.or(p.send_proxy);
        p.socks4 = own.socks4.or(p.socks4);
        p.sni = own.sni.clone().or(p.sni);
        if own.alpn.is_some() {
            p.alpn = super::compile::protocols_of(own.alpn.as_deref());
        }
        p.reuse = own.reuse.unwrap_or(p.reuse);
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
    // Where each request has a name of its own for TLS, a check goes by the name that it asks for
    // itself (HAProxy `check-sni-auto`).
    if matches!(backend_tls.sni, Some(Sni::Format(_))) {
        p.sni = p.sni.or(host);
    }
    settle_tls(&mut p, b, backend_tls, tls)?;
    if p.links.is_empty() {
        has_a_name(&p, b, backend_tls)?;
    }
    // Each link is a connection of its own: its values, else the check's, then its TLS.
    let links = std::mem::take(&mut p.links);
    let mut resolved = Vec::with_capacity(links.len());
    for link in links {
        let mut view = super::links::resolve(&p, link);
        if !view.alpn.is_empty() && !wants_tls(view.tls, view.is_moved(), b.tls) {
            return Err("alpn needs TLS on this connection".into());
        }
        settle_tls(&mut view, b, backend_tls, tls)?;
        has_a_name(&view, b, backend_tls)?;
        resolved.push(view);
    }
    p.links = resolved;
    Ok(Some(p))
}

/// The check's own TLS when the connection has none to use: one that offers what `alpn` says, or `h2` for a
/// check over HTTP/2, whatever the traffic speaks; a check to a server without TLS takes the route's TLS.
fn settle_tls(p: &mut CheckParams, b: &Backend, backend_tls: &BackendTls, tls: &mut TlsBuilder) -> Result<(), String> {
    if !p.alpn.is_empty() && wants_tls(p.tls, p.is_moved(), b.tls) {
        p.own_tls = tls.offering(&Backend { tls: true, ..b.clone() }, backend_tls, p.alpn.to_vec())?;
    } else if needs_h2(&p.probe) && wants_tls(p.tls, p.is_moved(), b.tls) {
        p.own_tls = tls.server(&Backend { tls: true, http2: true, ..b.clone() }, backend_tls)?;
    } else if !b.tls && wants_tls(p.tls, p.is_moved(), false) {
        p.own_tls = tls.server(&Backend { tls: true, ..b.clone() }, backend_tls)?;
    }
    Ok(())
}
