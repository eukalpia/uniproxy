//! Backends of a route and their TLS, as written in YAML.

use super::health::server_check;
use super::server_socket::server_socket;
use super::{addr, quote};
use crate::time::format_ms;
use std::fmt::Write;
use uniproxy_config::model::{Backend, Distinct, ProxyProtocol, ProxyV2, Replicas, ServerCookie, ServerResolve, Sni, TlsVersion};

/// Backends of a route. The short form is used only for an address with default settings.
pub(super) fn backends(list: &[Backend]) -> String {
    let items: Vec<String> = list
        .iter()
        .map(|b| {
            if *b == Backend::new(b.addr.clone()) {
                quote(&addr(&b.addr))
            } else {
                let mut s = format!("{{addr: {}, weight: {}, backup: {}", quote(&addr(&b.addr)), b.weight, b.backup);
                if let Some(m) = b.max_connections {
                    let _ = write!(s, ", max_connections: {m}");
                }
                match b.own_tls.as_deref().and_then(backend_tls) {
                    Some(own) => {
                        let _ = write!(s, ", tls: {own}");
                    }
                    None if b.tls => s.push_str(", tls: true"),
                    None => {}
                }
                if let Some(own) = b.own_socket.as_deref().and_then(server_socket) {
                    let _ = write!(s, ", socket: {own}");
                }
                if b.http2 {
                    s.push_str(", http2: true");
                }
                if b.websocket_h1 {
                    s.push_str(", websocket: h1");
                }
                if let Some(d) = b.slowstart {
                    let _ = write!(s, ", slowstart: {}", quote(&format_ms(d.as_millis() as u64)));
                }
                if let Some(n) = &b.name {
                    let _ = write!(s, ", name: {}", quote(n));
                }
                if b.id_at.is_some() {
                    let _ = write!(s, ", id: {}", b.id);
                }
                if let Some(g) = &b.guid {
                    let _ = write!(s, ", guid: {}", quote(&g.value));
                }
                if let Some(m) = b.minconn {
                    let _ = write!(s, ", minconn: {m}");
                }
                match &b.cookie {
                    ServerCookie::Derived => {}
                    ServerCookie::Off => s.push_str(", cookie: off"),
                    ServerCookie::Named(c) => {
                        let _ = write!(s, ", cookie: {}", quote(c));
                    }
                }
                if b.replicas != Replicas::One {
                    let _ = write!(s, ", replicas: {}", b.replicas.count());
                }
                if let Some(r) = b.resolve.as_deref() {
                    let _ = write!(s, ", resolve: {{{}}}", resolve(r));
                }
                if b.disabled {
                    s.push_str(", disabled: true");
                }
                if b.maxqueue > 0 {
                    let _ = write!(s, ", maxqueue: {}", b.maxqueue);
                }
                if let Some(c) = &b.check {
                    let _ = write!(s, ", check: {}", server_check(c));
                }
                if b.shutdown_when_down {
                    s.push_str(", on_marked_down: shutdown-sessions");
                }
                if b.shutdown_backups_when_up {
                    s.push_str(", on_marked_up: shutdown-backup-sessions");
                }
                if b.non_stick {
                    s.push_str(", non_stick: true");
                }
                if let Some(t) = &b.track {
                    let of = t.route.as_ref().map(|r| format!("{r}/")).unwrap_or_default();
                    let _ = write!(s, ", track: {}", quote(&format!("{of}{}", t.server)));
                }
                if let Some(place) = &b.redirect {
                    let _ = write!(s, ", redirect: {}", quote(place));
                }
                if let Some(m) = b.max_reuse {
                    let _ = write!(s, ", max_reuse: {m}");
                }
                if let Some(most) = b.pool_max_conn {
                    let _ = write!(s, ", pool_max_conn: {}", most.map_or(-1, i64::from));
                }
                if let Some(d) = b.pool_purge_delay {
                    let _ = write!(s, ", pool_purge_delay: {}", quote(&format_ms(d.as_millis() as u64)));
                }
                if b.strict_max_connections {
                    s.push_str(", strict_max_connections: true");
                }
                if let Some(d) = b.idle_ping {
                    let _ = write!(s, ", idle_ping: {}", quote(&format_ms(d.as_millis() as u64)));
                }
                if let Some(name) = &b.pool_name {
                    let _ = write!(s, ", pool_name: {}", quote(name));
                }
                match (b.send_proxy, &b.proxy_v2) {
                    (ProxyProtocol::Off, _) => {}
                    (ProxyProtocol::V1, _) => s.push_str(", send_proxy: v1"),
                    (ProxyProtocol::V2, None) => s.push_str(", send_proxy: v2"),
                    (ProxyProtocol::V2, Some(more)) => {
                        let _ = write!(s, ", proxy_v2: {}", proxy_v2(more));
                    }
                }
                s.push('}');
                s
            }
        })
        .collect();
    format!("[{}]", items.join(", "))
}

/// What the PROXY header says besides the addresses.
fn proxy_v2(p: &ProxyV2) -> String {
    let send = [
        (p.tls, "tls"),
        (p.tls_cn, "tls_cn"),
        (p.tls_cipher, "tls_cipher"),
        (p.cert_sig_alg, "cert_sig_alg"),
        (p.cert_key_alg, "cert_key_alg"),
        (p.authority, "authority"),
        (p.checksum, "checksum"),
        (p.unique_id, "unique_id"),
    ];
    let send: Vec<_> = send.iter().filter(|(on, _)| *on).map(|(_, name)| *name).collect();
    let fields: Vec<_> = p.fields.iter().map(|(kind, format)| format!("{kind:#04x}: {}", quote(&format.text))).collect();
    let mut parts = Vec::new();
    if !send.is_empty() {
        parts.push(format!("send: [{}]", send.join(", ")));
    }
    if !fields.is_empty() {
        parts.push(format!("fields: {{{}}}", fields.join(", ")));
    }
    format!("{{{}}}", parts.join(", "))
}

/// `backend_tls`, only when it differs from the default.
pub(super) fn backend_tls(t: &uniproxy_config::model::BackendTls) -> Option<String> {
    if *t == uniproxy_config::model::BackendTls::default() {
        return None;
    }
    let mut parts = vec![format!("verify: {}", t.verify)];
    if let Some(ca) = &t.ca {
        parts.push(format!("ca: {}", quote(&ca.display().to_string())));
    }
    if let Some(Sni::Name(sni) | Sni::Format(sni)) = &t.sni {
        parts.push(format!("sni: {}", quote(sni)));
    }
    if let Some(name) = &t.verify_host {
        parts.push(format!("verify_host: {}", quote(name)));
    }
    if !t.session_reuse {
        parts.push("session_reuse: false".to_string());
    }
    if t.early_data {
        parts.push("early_data: true".to_string());
    }
    if t.min_version != TlsVersion::Tls12 || t.max_version != TlsVersion::Tls13 {
        parts.push(format!("min_version: {}", quote(version_text(t.min_version))));
        parts.push(format!("max_version: {}", quote(version_text(t.max_version))));
    }
    for (key, file) in [("crl", &t.crl), ("cert", &t.cert), ("key", &t.key)] {
        if let Some(file) = file {
            parts.push(format!("{key}: {}", quote(&file.display().to_string())));
        }
    }
    if !t.cipher_suites.is_empty() {
        let items: Vec<String> = t.cipher_suites.iter().map(|s| quote(s)).collect();
        parts.push(format!("cipher_suites: [{}]", items.join(", ")));
    }
    if !t.curves.is_empty() {
        let items: Vec<String> = t.curves.iter().map(|s| quote(s)).collect();
        parts.push(format!("curves: [{}]", items.join(", ")));
    }
    if !t.sigalgs.is_empty() {
        let items: Vec<String> = t.sigalgs.iter().map(|s| quote(s)).collect();
        parts.push(format!("sigalgs: [{}]", items.join(", ")));
    }
    if !t.client_sigalgs.is_empty() {
        let items: Vec<String> = t.client_sigalgs.iter().map(|s| quote(s)).collect();
        parts.push(format!("client_sigalgs: [{}]", items.join(", ")));
    }
    Some(format!("{{{}}}", parts.join(", ")))
}

fn version_text(v: TlsVersion) -> &'static str {
    match v {
        TlsVersion::Tls12 => "1.2",
        TlsVersion::Tls13 => "1.3",
    }
}

fn resolve(r: &ServerResolve) -> String {
    let mut said = Vec::new();
    if let Some(family) = r.prefer {
        said.push(format!("prefer: {}", super::dns::family(family)));
    }
    if let Some(nets) = &r.networks {
        said.push(format!("networks: {}", super::dns::networks(nets)));
    }
    if r.ignore_weight {
        said.push("ignore_weight: true".into());
    }
    match r.distinct {
        Distinct::No => {}
        Distinct::Prefer => said.push("distinct: prefer".into()),
        Distinct::Always => said.push("distinct: true".into()),
    }
    said.join(", ")
}
