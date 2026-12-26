//! HTTP/3 beside HTTPS: its UDP sockets, which stay open over reloads, and its place after the
//! workers before this one.

use std::net::SocketAddr;
use std::sync::Arc;

use uniproxy_config::Config;
use uniproxy_config::model::{Advertise, Http3Listen, Limits, TlsMode};
use uniproxy_io::inherit::{self, Place};
use uniproxy_io::sock::{self, ListenOpts};
use uniproxy_quic::Listener;
use uniproxy_quic::generation::Generation;
use uniproxy_rt::note;
use uniproxy_tls::ServerConfig;

use crate::sockopts;

/// The protocol that clients ask for in the handshake.
pub(crate) const ALPN: &[u8] = b"h3";

/// Where it listens.
pub(crate) fn place(h: &Http3Listen) -> Result<(SocketAddr, ListenOpts), String> {
    let (addr, opts) = sockopts::listener(&h.address, &h.opts)?;
    let addr = addr.inet().ok_or_else(|| format!("{addr}: HTTP/3 is spoken over UDP only"))?;
    Ok((addr, opts))
}

/// Whether HTTP/3 can be spoken with this TLS configuration.
pub(crate) fn check(limits: &Limits, tls: Arc<ServerConfig>) -> Result<(), String> {
    uniproxy_http::http3_transport(limits).check(tls).map_err(|e| format!("listen.http3: {e}"))
}

/// Opens the sockets, or takes those of the master.
pub(crate) fn open(h: &Http3Listen, config: &Config, tls: Arc<ServerConfig>, threads: usize) -> Result<Listener, String> {
    let (addr, opts) = place(h)?;
    let socks = match inherit::take_udp(addr) {
        Some(socks) => socks,
        None => sock::udp_open(addr, threads, &opts).map_err(|e| sockopts::listen_error(addr.into(), &e))?,
    };
    let generation = Generation::inherited().unwrap_or_else(Generation::only);
    let cluster = config.run.cluster_secret.as_ref().map(|s| uniproxy_quic::ClusterSecret::of(&s.0));
    // (The session lives for so long, and without it the token is not asked for.)
    let early_data = h.early_data.then_some(config.tls.policy.session_lifetime);
    // (A site with certificates on demand: its first client waits.)
    let on_demand = config.sites.iter().any(|s| matches!(s.tls, TlsMode::OnDemand { .. }));
    let late = on_demand.then_some(take_late as uniproxy_quic::TakeLate);
    let transport = uniproxy_quic::Settings { cluster, early_data, late, ..uniproxy_http::http3_transport(&config.limits) };
    let listener = Listener::on(socks, threads, tls, transport, generation)
        .map_err(|e| format!("listen.http3: {e}"))?;
    note!("http3 {}", Place::Udp(listener.local_addr()));
    Ok(listener)
}

/// What the certificates of the listener have said of one that is on its way.
fn take_late() -> Option<uniproxy_quic::IsOver> {
    uniproxy_tls::on_demand::take_late().map(|late| Box::new(move || late.is_over()) as _)
}

/// The port that the answers over HTTPS name.
pub(crate) fn advertised(h: &Http3Listen, listener: &Listener) -> Option<u16> {
    match h.advertise {
        Advertise::Off => None,
        Advertise::Own => Some(listener.local_addr().port()),
        Advertise::Port(port) => Some(port),
    }
}
