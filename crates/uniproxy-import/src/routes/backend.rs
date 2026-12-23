//! Бэкенд: список серверов и TLS к серверам.

use crate::interp::{Ctx, Server, Versions};
use std::time::Duration;
use uniproxy_config::model::{Backend, TlsVersion};

/// The TLS settings of the servers of a route. UniProxy has one setting per route, so the TLS
/// servers must agree on them; a server without `ssl` is not affected by them.
pub(super) fn backend_tls_of(
    servers: &[&Server],
    cx: &mut Ctx<'_>,
) -> Option<uniproxy_config::model::BackendTls> {
    let tls: Vec<&&Server> = servers
        .iter()
        .filter(|s| s.params.ssl == Some(true))
        .collect();
    for s in servers.iter().filter(|s| s.params.ssl != Some(true)) {
        if s.params.tls != Default::default() {
            cx.diags.warn(s.line, format!("TLS-параметры сервера \"{}\" без ssl не действуют", s.name));
        }
    }
    let mut out = uniproxy_config::model::BackendTls::default();
    let Some(first) = tls.first() else {
        return Some(out);
    };
    for s in &tls[1..] {
        if s.params.verify != first.params.verify
            || s.params.ca_file != first.params.ca_file
            || s.params.sni != first.params.sni
            || s.params.tls.verify_host != first.params.tls.verify_host
            || s.params.tls.session_reuse != first.params.tls.session_reuse
            || s.params.tls.versions != first.params.tls.versions
        {
            cx.diags.error(
                s.line,
                "verify/ca-file/sni/verifyhost/ssl-reuse/версии TLS различаются у серверов бэкенда: UniProxy задаёт их на маршрут",
            );
            return None;
        }
    }
    // HAProxy's default is verify required only with ssl-server-verify required (the global
    // default), which is what we do too.
    out.verify = first.params.verify.unwrap_or(true);
    out.ca = first.params.ca_file.as_ref().map(std::path::PathBuf::from);
    out.sni = first.params.sni.clone();
    out.verify_host = first.params.tls.verify_host.clone().flatten();
    out.session_reuse = first.params.tls.session_reuse.unwrap_or(true);
    let (min, max) = version_range(first.params.tls.versions.unwrap_or(Versions::BOTH));
    let Some((min, max)) = min.zip(max) else {
        cx.diags.error(first.line, "force-tlsv12/force-tlsv13/no-tlsv12/no-tlsv13 не оставляют ни одной версии TLS");
        return None;
    };
    out.min_version = min;
    out.max_version = max;
    if !out.verify {
        if out.verify_host.is_some() {
            cx.diags.error(first.line, "verifyhost не имеет смысла при verify none");
            return None;
        }
        cx.diags.warn(
            first.line,
            "verify none: сертификаты бэкендов не проверяются — только для тестовых стендов",
        );
        out.ca = None;
    }
    Some(out)
}

/// The lowest and the highest version of a set of TLS 1.2 and 1.3. Empty: `(None, None)`.
fn version_range(v: Versions) -> (Option<TlsVersion>, Option<TlsVersion>) {
    match (v.tls12, v.tls13) {
        (true, true) => (Some(TlsVersion::Tls12), Some(TlsVersion::Tls13)),
        (true, false) => (Some(TlsVersion::Tls12), Some(TlsVersion::Tls12)),
        (false, true) => (Some(TlsVersion::Tls13), Some(TlsVersion::Tls13)),
        (false, false) => (None, None),
    }
}

pub(super) fn backend_list(servers: &[&Server], cx: &mut Ctx<'_>) -> Option<Vec<Backend>> {
    let mut out: Vec<Backend> = Vec::new();
    for s in servers {
        let addr = s.addr.clone()?;
        if s.params.max_reuse.is_some() && s.params.http2 == Some(true) {
            cx.diags.error(s.line, format!("max-reuse сервера \"{}\" с proto h2 не поддерживается: общее соединение не закрывается по счётчику", s.name));
            return None;
        }
        let weight = s.params.weight.unwrap_or(1);
        if weight > 256 {
            cx.diags.error(s.line, format!("weight сервера \"{}\" = {weight} больше 256", s.name));
            return None;
        }
        if out.iter().any(|b| b.addr == addr) {
            cx.diags.error(s.line, format!("адрес сервера \"{}\" повторяет другой сервер бэкенда: UniProxy требует разные адреса", s.name));
            return None;
        }
        let (send_proxy, proxy_v2) = s.params.introduction.of_server(&s.name, s.line, cx);
        out.push(Backend {
            weight: weight as u16,
            replicas: s.replicas,
            backup: s.params.backup.unwrap_or(false),
            max_connections: s.params.maxconn,
            tls: s.params.ssl.unwrap_or(false),
            http2: s.params.http2.unwrap_or(false),
            slowstart: s.params.slowstart.map(Duration::from_millis),
            send_proxy,
            proxy_v2,
            max_reuse: s.params.max_reuse.unwrap_or(None),
            disabled: s.params.disabled == Some(true),
            maxqueue: s.params.maxqueue.unwrap_or(0),
            shutdown_when_down: s.params.more.shutdown_when_down,
            shutdown_backups_when_up: s.params.more.shutdown_backups_when_up,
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
