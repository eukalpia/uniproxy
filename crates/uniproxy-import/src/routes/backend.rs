//! Бэкенд: список серверов и TLS к серверам.

use crate::interp::{Ctx, Server};
use std::time::Duration;
use uniproxy_config::model::{Backend, ProxyProtocol};

/// `verify`, `ca-file` and `sni` of the TLS servers: UniProxy has one setting per route.
pub(super) fn backend_tls_of(
    servers: &[&Server],
    cx: &mut Ctx<'_>,
) -> Option<uniproxy_config::model::BackendTls> {
    let tls: Vec<&&Server> = servers
        .iter()
        .filter(|s| s.params.ssl == Some(true))
        .collect();
    let mut out = uniproxy_config::model::BackendTls::default();
    let Some(first) = tls.first() else {
        return Some(out);
    };
    for s in &tls[1..] {
        if s.params.verify != first.params.verify
            || s.params.ca_file != first.params.ca_file
            || s.params.sni != first.params.sni
        {
            cx.diags.error(
                s.line,
                "verify/ca-file/sni различаются у серверов бэкенда: UniProxy задаёт их на маршрут",
            );
            return None;
        }
    }
    // HAProxy's default is verify required only with ssl-server-verify required (the global
    // default), which is what we do too.
    out.verify = first.params.verify.unwrap_or(true);
    out.ca = first.params.ca_file.as_ref().map(std::path::PathBuf::from);
    out.sni = first.params.sni.clone();
    if !out.verify {
        cx.diags.warn(
            first.line,
            "verify none: сертификаты бэкендов не проверяются — только для тестовых стендов",
        );
        out.ca = None;
    }
    Some(out)
}

pub(super) fn backend_list(servers: &[&Server], cx: &mut Ctx<'_>) -> Option<Vec<Backend>> {
    let mut out: Vec<Backend> = Vec::new();
    for s in servers {
        let addr = s.addr.clone()?;
        let weight = s.params.weight.unwrap_or(1);
        if weight > 256 {
            cx.diags.error(s.line, format!("weight сервера \"{}\" = {weight} больше 256", s.name));
            return None;
        }
        if out.iter().any(|b| b.addr == addr) {
            cx.diags.error(s.line, format!("адрес сервера \"{}\" повторяет другой сервер бэкенда: UniProxy требует разные адреса", s.name));
            return None;
        }
        out.push(Backend {
            weight: weight as u16,
            replicas: s.replicas,
            backup: s.params.backup.unwrap_or(false),
            max_connections: s.params.maxconn,
            tls: s.params.ssl.unwrap_or(false),
            http2: s.params.http2.unwrap_or(false),
            slowstart: s.params.slowstart.map(Duration::from_millis),
            send_proxy: s.params.send_proxy.unwrap_or(ProxyProtocol::Off),
            disabled: s.params.disabled == Some(true),
            maxqueue: s.params.maxqueue.unwrap_or(0),
            shutdown_when_down: s.params.more.shutdown_when_down,
            shutdown_backups_when_up: s.params.more.shutdown_backups_when_up,
            check: server_check(s, cx),
            ..Backend::new(addr)
        });
    }
    Some(out)
}

/// `hash-type` and `hash-balance-factor` of the backend. Without them the route keeps our default
/// (rendezvous); HAProxy's own default is map-based, so the keys of such a route map differently.
pub(super) fn hash_of(back: &crate::interp::Proxy) -> uniproxy_config::model::HashConfig {
    let mut h = back.hash_type.as_ref().map(|(h, _)| *h).unwrap_or_default();
    if let Some((factor, _)) = back.hash_factor {
        h.balance_factor = factor;
    }
    h
}

/// `port` and `addr` of a server: its own check address, which needs the server's `check`.
fn server_check(s: &Server, cx: &mut Ctx<'_>) -> Option<uniproxy_config::model::ServerCheck> {
    let (port, addr) = (s.params.more.check_port, s.params.more.check_addr);
    if port.is_none() && addr.is_none() {
        return None;
    }
    if s.params.check != Some(true) {
        cx.diags.error(s.line, format!("сервер \"{}\": port и addr проверки без check: проверки не будет", s.name));
        return None;
    }
    Some(uniproxy_config::model::ServerCheck { port, addr })
}
