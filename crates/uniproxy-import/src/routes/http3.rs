//! The HTTP/3 listener of the output: the QUIC binds of all frontends, joined into one address
//! and one set of limits, and the checks of the frontends that have them.

use std::net::{Ipv6Addr, SocketAddr};

use crate::interp::quic::{self, Http3Limits, QuicBind, QuicTune};
use crate::interp::{Ctx, CertSource, Proxy};
use uniproxy_config::model::{Address, ListenOptions, TlsPolicy};

/// A frontend of `mode http` with QUIC binds: they serve the sites of the frontend over HTTP/3,
/// with its certificates, so it needs a TLS bind. Their binds go to `out`.
pub(super) fn frontend(p: &Proxy, out: &mut Vec<QuicBind>, cx: &mut Ctx<'_>) {
    let Some(first) = p.quic.first() else { return };
    let Some(tls) = p.binds.iter().find(|b| b.ssl) else {
        cx.diags.error(first.line, "HTTP/3 работает рядом с HTTPS: у этого фронтенда нет bind с ssl; добавьте, например, bind :443 ssl crt ... в тот же фронтенд");
        return;
    };
    let tls_strict = super::bind_tls::is_strict(tls);
    for q in &p.quic {
        if let Some(strict) = q.strict_sni
            && strict != tls_strict
        {
            cx.diags.error(
                q.line,
                format!("bind quic: strict-sni отличается от HTTPS-привязки (строка {}): UniProxy задаёт strict-sni один раз на слушатель", tls.line),
            );
            continue;
        }
        if q.certs != tls.certs {
            cx.diags.warn(
                q.line,
                format!(
                    "сертификаты HTTP/3 ({}) не такие, как у HTTPS ({}): UniProxy отдаёт HTTP/3 теми же сертификатами, что HTTPS, crt привязки HTTP/3 опущены",
                    names(&q.certs),
                    names(&tls.certs)
                ),
            );
        }
        out.push(q.clone());
    }
}

/// A frontend of `mode tcp`: QUIC is HTTP, and HTTP is only in `mode http`.
pub(super) fn tcp_frontend(p: &Proxy, cx: &mut Ctx<'_>) {
    for q in &p.quic {
        cx.diags.error(q.line, "bind quic: HTTP/3 есть только в mode http; в mode tcp QUIC не работает");
    }
}

/// The address of the listener and the limits, from all QUIC binds. `None` when there is no
/// listener: no QUIC bind, or `tune.quic.listen off`.
pub(super) fn finish(binds: &[QuicBind], tune: &QuicTune, policy: &TlsPolicy, cx: &mut Ctx<'_>) -> (Option<(Address, ListenOptions)>, Http3Limits) {
    let Some(first) = binds.first() else { return (None, Http3Limits::default()) };
    if tune.listen == Some(false) {
        cx.diags.warn(first.line, "tune.quic.listen off: HTTP/3 не слушается, клиенты остаются на HTTPS");
        return (None, Http3Limits::default());
    }
    let mut addrs: Vec<(Address, usize)> = Vec::new();
    for b in binds {
        if b.net != first.net {
            cx.diags.error(b.line, "HTTP/3: у привязок разные параметры сети (interface, v4v6, v6only, transparent): UniProxy слушает один набор");
            return (None, Http3Limits::default());
        }
        if b.keys != first.keys {
            cx.diags.error(b.line, "HTTP/3: у привязок разные quic-cc-algo или quic-force-retry: UniProxy держит один набор limits.http3");
            return (None, Http3Limits::default());
        }
        if !addrs.iter().any(|(a, _)| *a == b.addr) {
            addrs.push((b.addr.clone(), b.line));
        }
    }
    let joined = match addrs.as_slice() {
        [(a, _), (b, _)] => dual_stack(a, b),
        _ => None,
    };
    let listen = if let Some(port) = joined {
        // The IPv4 and the IPv6 wildcard of one port are one dual-stack listener.
        let all = Address::Ip(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port));
        (all, ListenOptions { v4v6: true, ..first.net.clone() })
    } else if let [(a, _)] = addrs.as_slice() {
        (a.clone(), first.net.clone())
    } else {
        let (addr, line) = &addrs[1];
        cx.diags.error(*line, format!("несколько адресов HTTP/3 не переносятся: UniProxy слушает один адрес HTTP/3 (уже {}, строка {}, здесь {addr})", addrs[0].0, addrs[0].1));
        return (None, Http3Limits::default());
    };
    let (addr, mut opts) = listen;
    let early = binds.iter().filter(|b| b.early_data).count();
    if early == binds.len() {
        opts.early_data = super::listen::takes_early_data(policy, first.line, cx);
    } else if early > 0 {
        cx.diags.warn(first.line, "allow-0rtt есть не у всех привязок HTTP/3, а слушатель у них один: ранние данные не принимаются");
    }
    (Some((addr, opts)), quic::limits(tune, &first.keys))
}

/// The IPv4 and the IPv6 wildcard of the same port: `0.0.0.0:443` and `[::]:443`.
fn dual_stack(a: &Address, b: &Address) -> Option<u16> {
    match (a, b) {
        (Address::Ip(x), Address::Ip(y)) if x.port() == y.port() && x.ip().is_unspecified() && y.ip().is_unspecified() && x.is_ipv4() != y.is_ipv4() => Some(x.port()),
        _ => None,
    }
}

fn names(certs: &[CertSource]) -> String {
    certs
        .iter()
        .map(|c| match c {
            CertSource::File(p) | CertSource::Dir(p) | CertSource::CrtList(p) | CertSource::Default(p) => p.clone(),
            CertSource::Pair { cert, .. } => cert.clone(),
            CertSource::Acme(section) => format!("ACME {section}"),
        })
        .collect::<Vec<_>>()
        .join(", ")
}
