//! `server_socket` of a route or a TCP listener, and `socket` of a server.

use super::quote;
use crate::time::format_ms;
use uniproxy_config::model::{Secret, ServerSocket, Source, TcpKeepAlive, Transparent};

/// `None`: nothing to say.
pub(super) fn server_socket(s: &ServerSocket) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(Source { addr, ports }) = &s.source {
        let text = match ports {
            Some((first, last)) => format!("{}-{last}", std::net::SocketAddr::new(addr.ip(), *first)),
            None if addr.port() == 0 => addr.ip().to_string(),
            None => addr.to_string(),
        };
        parts.push(format!("source: {}", quote(&text)));
    }
    match &s.transparent {
        None => {}
        Some(Transparent::Client) => parts.push("transparent: client".into()),
        Some(Transparent::ClientIp) => parts.push("transparent: clientip".into()),
        Some(Transparent::Address(a)) if a.port() == 0 => parts.push(format!("transparent: {}", quote(&a.ip().to_string()))),
        Some(Transparent::Address(a)) => parts.push(format!("transparent: {}", quote(&a.to_string()))),
        Some(Transparent::Format(text)) => parts.push(format!("transparent: {}", quote(text))),
    }
    if let Some(name) = &s.interface {
        parts.push(format!("interface: {}", quote(name)));
    }
    if let Some(name) = &s.namespace {
        parts.push(format!("namespace: {}", quote(name)));
    }
    if let Some(k) = &s.keepalive {
        parts.push(format!("keepalive: {}", keepalive(k)));
    }
    if s.nolinger {
        parts.push("nolinger: true".into());
    }
    if let Some(t) = s.tcp_user_timeout {
        parts.push(format!("tcp_user_timeout: {}", quote(&format_ms(t.as_millis() as u64))));
    }
    if s.tfo {
        parts.push("tfo: true".into());
    }
    parts.extend(signed_and_paced(&s.congestion_control, &s.tcp_md5));
    if let Some(proxy) = &s.socks4 {
        parts.push(format!("socks4: {}", quote(&proxy.to_string())));
    }
    (!parts.is_empty()).then(|| format!("{{{}}}", parts.join(", ")))
}

/// What a listener and the connections to a server have in common.
pub(super) fn signed_and_paced(congestion: &Option<String>, md5: &Option<Secret>) -> impl Iterator<Item = String> {
    let congestion = congestion.as_ref().map(|name| format!("congestion_control: {}", quote(name)));
    let md5 = md5.as_ref().map(|password| format!("tcp_md5: {}", quote(&password.0)));
    congestion.into_iter().chain(md5)
}

pub(super) fn keepalive(k: &TcpKeepAlive) -> String {
    let times = [("idle", k.idle), ("interval", k.interval)];
    let mut parts: Vec<_> = times.iter().filter_map(|(key, t)| Some(format!("{key}: {}", quote(&format_ms((*t)?.as_millis() as u64))))).collect();
    parts.extend(k.count.map(|n| format!("count: {n}")));
    if parts.is_empty() { "true".into() } else { format!("{{{}}}", parts.join(", ")) }
}
