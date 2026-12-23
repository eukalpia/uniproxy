//! Backends of a route and their TLS, as written in YAML.

use super::{addr, quote};
use crate::time::format_ms;
use std::fmt::Write;
use uniproxy_config::model::{Backend, Replicas};

/// Backends of a route. The short form is used only for an address with default settings.
pub(super) fn backends(list: &[Backend]) -> String {
    let items: Vec<String> = list
        .iter()
        .map(|b| {
            let plain = b.weight == 1
                && b.replicas == Replicas::One
                && !b.backup
                && b.max_connections.is_none()
                && !b.tls
                && !b.http2
                && b.slowstart.is_none()
                && b.name.is_none()
                && b.minconn.is_none()
                && b.cookie.is_none();
            if plain {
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

