//! Backends of a route and their TLS, as written in YAML.

use super::{addr, quote};
use crate::time::format_ms;
use std::fmt::Write;
use uniproxy_config::model::{Backend, ProxyProtocol, Replicas};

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
                if b.tls {
                    s.push_str(", tls: true");
                }
                if b.http2 {
                    s.push_str(", http2: true");
                }
                if let Some(d) = b.slowstart {
                    let _ = write!(s, ", slowstart: {}", quote(&format_ms(d.as_millis() as u64)));
                }
                if let Some(n) = &b.name {
                    let _ = write!(s, ", name: {}", quote(n));
                }
                if let Some(m) = b.minconn {
                    let _ = write!(s, ", minconn: {m}");
                }
                if let Some(c) = &b.cookie {
                    let _ = write!(s, ", cookie: {}", quote(c));
                }
                if b.replicas != Replicas::One {
                    let _ = write!(s, ", replicas: {}", b.replicas.count());
                }
                if b.disabled {
                    s.push_str(", disabled: true");
                }
                if b.maxqueue > 0 {
                    let _ = write!(s, ", maxqueue: {}", b.maxqueue);
                }
                if let Some(c) = &b.check {
                    let mut parts = Vec::new();
                    if let Some(p) = c.port {
                        parts.push(format!("port: {p}"));
                    }
                    if let Some(a) = c.addr {
                        parts.push(format!("addr: {}", quote(&a.to_string())));
                    }
                    let _ = write!(s, ", check: {{{}}}", parts.join(", "));
                }
                if b.shutdown_when_down {
                    s.push_str(", on_marked_down: shutdown-sessions");
                }
                if b.shutdown_backups_when_up {
                    s.push_str(", on_marked_up: shutdown-backup-sessions");
                }
                match b.send_proxy {
                    ProxyProtocol::Off => {}
                    ProxyProtocol::V1 => s.push_str(", send_proxy: v1"),
                    ProxyProtocol::V2 => s.push_str(", send_proxy: v2"),
                }
                s.push('}');
                s
            }
        })
        .collect();
    format!("[{}]", items.join(", "))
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
    if let Some(sni) = &t.sni {
        parts.push(format!("sni: {}", quote(sni)));
    }
    Some(format!("{{{}}}", parts.join(", ")))
}

