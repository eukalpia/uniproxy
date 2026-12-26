//! Бэкенд: список серверов и TLS к серверам.

use crate::extras::valid_ident;
use crate::interp::{Ctx, Proxy, Server};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;
use uniproxy_config::model::{Address, Affinity, Backend, BackendTls, Balance, Guid, HealthCheck, Replicas, ServerSocket, Sni, TlsVersion};

/// Whether `s`'s health checks open a TLS connection even when its data traffic is plain TCP.
fn uses_check_tls(s: &Server, health: &HealthCheck) -> bool {
    if !super::health_server::is_checked(s) {
        return false;
    }
    if s.params.more.check_ssl == Some(true) {
        return true;
    }
    if s.params.more.check_ssl == Some(false) {
        return false;
    }
    let hc = s
        .params
        .named_check
        .as_ref()
        .and_then(|n| n.resolved.as_ref().map(|(_, c)| c))
        .unwrap_or(health);
    hc.tls == Some(true) || hc.then.iter().any(|l| l.connect.tls == Some(true))
}

/// The TLS settings of the servers of a route. What they agree on is for the route; where they do
/// not, each has its own. Servers that use TLS only for `check-ssl` / `connect ssl` also keep
/// their TLS settings so a sibling `verify none` server can never downgrade their checks.
pub(super) fn share_tls(servers: &[&Server], out: &mut [Backend], http: bool, health: &HealthCheck, cx: &mut Ctx<'_>) -> Option<BackendTls> {
    let mut each = Vec::new();
    let mut data_tls = Vec::new();
    for (i, s) in servers.iter().enumerate() {
        let has_ssl = s.params.ssl == Some(true);
        let check_tls = !has_ssl && uses_check_tls(s, health);
        if has_ssl || check_tls {
            let tls = tls_of(s, http && has_ssl, cx)?;
            if has_ssl {
                data_tls.push((i, *s, tls.clone()));
            }
            each.push((i, *s, tls));
        } else if s.params.tls != Default::default()
            || s.params.verify.is_some()
            || s.params.ca_file.is_some()
            || s.params.sni.is_some()
        {
            cx.diags.warn(s.line, format!("TLS-параметры сервера \"{}\" без ssl не действуют", s.name));
        }
    }
    if let Some((_, s, _)) = each.iter().find(|(.., tls)| !tls.verify) {
        cx.diags.warn(s.line, "verify none: сертификаты бэкендов не проверяются — только для тестовых стендов");
    }
    names_of_requests(&data_tls, health, cx);
    let Some((_, _, first)) = each.first().cloned() else { return Some(BackendTls::default()) };
    if each.iter().all(|(.., tls)| *tls == first) {
        return Some(first);
    }
    for (i, _, tls) in each {
        out[i].own_tls = (tls != BackendTls::default()).then(|| Box::new(tls));
    }
    Some(BackendTls::default())
}

fn tls_of(s: &Server, http: bool, cx: &mut Ctx<'_>) -> Option<BackendTls> {
    let own = s.params.tls.or(&cx.tls_defaults.server);
    let (min_version, max_version) = own.versions.range(s.line, cx)?;
    let cert = own.cert.as_ref().map(PathBuf::from);
    let mut out = BackendTls {
        // HAProxy's default is `verify required` with `ssl-server-verify required`, the default of
        // the global section.
        verify: s.params.verify.unwrap_or(true),
        ca: s.params.ca_file.as_ref().map(PathBuf::from),
        sni: name_of(s, http),
        verify_host: own.verify_host.clone().flatten(),
        crl: own.crl.as_ref().map(PathBuf::from),
        key: own.key.as_ref().map(PathBuf::from).or_else(|| cert.clone()),
        cert,
        min_version,
        max_version,
        cipher_suites: own.lists.suites(),
        curves: own.lists.curves(),
        sigalgs: own.lists.sigalgs(),
        client_sigalgs: own.lists.client_sigalgs(),
        session_reuse: own.resumes(),
        // (Without a session of TLS 1.3 there is no early data, here as there.)
        early_data: own.early_data == Some(true) && own.resumes() && max_version == TlsVersion::Tls13,
    };
    if !out.verify {
        if out.verify_host.is_some() {
            cx.diags.error(s.line, "verifyhost не имеет смысла при verify none");
            return None;
        }
        (out.ca, out.crl) = (None, None);
    }
    Some(out)
}

/// The name that TLS to this server is for. In HTTP mode HAProxy takes the `Host` of each request
/// if nothing is said (`sni-auto`).
fn name_of(s: &Server, http: bool) -> Option<Sni> {
    let of_host = || Sni::Format("%[req.hdr(host),host_only]".into());
    s.params.sni.clone().or_else(|| (http && s.params.sni_auto != Some(false)).then(of_host))
}

/// What to know when the certificates are checked for names that come with the requests.
fn names_of_requests(servers: &[(usize, &Server, BackendTls)], health: &HealthCheck, cx: &mut Ctx<'_>) {
    let of_requests = |tls: &BackendTls| matches!(tls.sni, Some(Sni::Format(_))) && tls.verify && tls.verify_host.is_none();
    let named: Vec<&Server> = servers.iter().filter(|(.., tls)| of_requests(tls)).map(|(_, s, _)| *s).collect();
    if let Some(s) = named.iter().find(|s| s.params.sni.is_none() && s.params.sni_auto.is_none()) {
        cx.diags.warn(
            s.line,
            "сертификат сервера проверяется на имя из Host запроса (sni-auto, умолчание HAProxy 3.3); если в нём имя самого сервера, добавьте no-sni-auto или sni str(<имя>)",
        );
    }
    // An address there is that of the server (`no-check-sni-auto`).
    let by_check = health.sni.as_ref().is_some_and(|name| name.parse::<IpAddr>().is_err());
    for s in named.iter().filter(|s| super::health_server::is_checked(s) && matches!(s.addr, Some(Address::Ip(_)))) {
        let more = &s.params.more;
        let named = s.params.named_check.is_some() || more.check_sni.is_some() || by_check || (health.host.as_deref().is_some_and(|h| !h.is_empty()) && !more.no_check_sni_auto);
        if more.check_ssl != Some(false) && !named {
            cx.diags.error(s.line, format!("проверка сервера \"{}\": на какое имя проверять сертификат, не сказано; добавьте check-sni <имя>", s.name));
        }
    }
}

/// How the servers of a route are connected to. What they agree on is for the route; where they do
/// not, each has its own.
pub(super) fn share_sockets(back: &Proxy, out: &mut [Backend]) -> ServerSocket {
    let of_route = back.sockets.to_servers();
    let each: Vec<_> = back.servers.iter().map(|s| s.params.socket.clone().or(&of_route)).collect();
    if let [first, rest @ ..] = &*each
        && rest.iter().all(|s| s == first)
    {
        return first.clone();
    }
    for (b, own) in out.iter_mut().zip(each) {
        b.own_socket = (own != ServerSocket::default()).then(|| Box::new(own));
    }
    ServerSocket::default()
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
        if let Some(n) = s.params.id
            && out.iter().any(|b| b.id_at.is_some() && b.id == n)
        {
            cx.diags.error(s.line, format!("id {n} сервера \"{}\" уже занят другим сервером бэкенда", s.name));
            return None;
        }
        if s.params.socket.socks4.is_some() && matches!(&addr, Address::Ip(a) if a.ip().to_canonical().is_ipv6()) {
            cx.diags.error(s.line, format!("сервер \"{}\": через SOCKS4 нельзя подключиться к адресу IPv6", s.name));
            return None;
        }
        if out.iter().any(|b| b.addr == addr) {
            cx.diags.error(s.line, format!("адрес сервера \"{}\" повторяет другой сервер бэкенда: UniProxy требует разные адреса", s.name));
            return None;
        }
        let (more, http2) = (&s.params.more, s.params.http2.unwrap_or(false));
        if more.strict_maxconn && s.params.maxconn.is_none() {
            cx.diags.warn(s.line, format!("strict-maxconn сервера \"{}\" опущен: без maxconn ограничивать нечего", s.name));
        }
        if more.idle_ping.is_some() && !http2 {
            cx.diags.warn(s.line, format!("idle-ping сервера \"{}\" опущен: он действует только по HTTP/2, как и в HAProxy", s.name));
        }
        let (send_proxy, proxy_v2) = s.params.introduction.of_server(&s.name, s.line, cx);
        out.push(Backend {
            weight: weight as u16,
            replicas: s.replicas,
            backup: s.params.backup.unwrap_or(false),
            max_connections: s.params.maxconn,
            tls: s.params.ssl.unwrap_or(false),
            http2,
            strict_max_connections: more.strict_maxconn && s.params.maxconn.is_some(),
            idle_ping: more.idle_ping.filter(|_| http2).map(Duration::from_millis),
            pool_name: more.pool_name.clone(),
            websocket_h1: s.params.websocket_h1.unwrap_or(false),
            slowstart: s.params.slowstart.map(Duration::from_millis),
            send_proxy,
            proxy_v2,
            max_reuse: s.params.max_reuse.unwrap_or(None),
            non_stick: s.params.non_stick == Some(true),
            redirect: s.params.redir.clone(),
            disabled: s.params.disabled == Some(true),
            maxqueue: s.params.maxqueue.unwrap_or(0),
            shutdown_when_down: s.params.more.shutdown_when_down,
            shutdown_backups_when_up: s.params.more.shutdown_backups_when_up,
            id: s.params.id.unwrap_or(0),
            id_at: s.params.id.map(|_| (s.line, 0)),
            name: (more.keeps_name && s.replicas == Replicas::One && valid_ident(&s.name)).then(|| s.name.clone()),
            guid: s.params.guid.as_ref().map(|g| Guid { value: g.clone(), line: s.line, col: 0 }),
            ..Backend::new(addr)
        });
    }
    Some(out)
}

/// `hash-type` and `hash-balance-factor` of the backend. Without them the route keeps our default
/// (rendezvous); HAProxy's own default is map-based, so the keys of such a route map differently.
pub(super) fn hash_of(back: &crate::interp::Proxy, cx: &mut Ctx<'_>) -> uniproxy_config::model::HashConfig {
    let mut h = back.hash_type.as_ref().map(|(h, _)| *h).unwrap_or_default();
    if let Some((factor, _)) = back.hash_factor {
        h.balance_factor = factor;
    }
    // HAProxy says `hash-key` of each server; here it is one setting of the ring.
    if h.method == uniproxy_config::model::HashMethod::Consistent {
        let mut said = back.servers.iter().map(|s| (s.params.hash_key, s.line));
        if let Some((first, _)) = said.next() {
            if let Some((_, line)) = said.find(|(key, _)| *key != first) {
                cx.diags.error(line, "hash-key различается у серверов backend: UniProxy задаёт его один раз (hash.key)");
            }
            h.key = first.unwrap_or_default();
        }
    }
    // HAProxy's default is to wait for the server of the key. Where no server can be full, or nothing is
    // hashed, there is nothing to say.
    let hashes = matches!(&back.balance, Some((Balance::Source | Balance::Uri(_) | Balance::Header(_) | Balance::HeaderDomain(_) | Balance::UrlParam(_) | Balance::Hash(_) | Balance::RdpCookie(_), _)));
    if hashes && back.servers.iter().any(|s| s.params.maxconn.is_some()) {
        h.affinity = back.hash_affinity.unwrap_or(Affinity::Always);
    }
    h
}
