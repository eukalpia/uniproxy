//! Listeners: socket options of HTTP and HTTPS, the TLS settings and client certificates.
//! UniProxy has one listener for the addresses of a frontend, so all its binds of one kind must agree.
use crate::interp::{Bind, Ctx, Proxy};
use uniproxy_config::model::{ClientAuth, ListenOptions, TlsPolicy, TlsVersion};

use super::bind_tls;

pub(super) type Slot<T> = Option<(T, usize)>;

/// The options of a bind, with the limits of its frontend.
fn sock_of(p: &Proxy, b: &Bind, cx: &mut Ctx<'_>) -> ListenOptions {
    let mut sock = b.extra.sock.clone();
    p.sockets.accepted(&b.addr, &mut sock);
    sock.proxy_protocol = b.accept_proxy.into();
    sock.backlog = sock.backlog.or(p.backlog.map(|(n, _)| n));
    // The bind's own limit, and never more than the frontend's.
    sock.max_connections = [sock.max_connections, limit(p.maxconn, "maxconn", cx)].into_iter().flatten().min();
    sock.max_connections_per_second = limit(p.session_rate, "rate-limit sessions", cx);
    sock.alpn = alpn_of_sites(b, cx);
    sock.early_data = early_data_of(b, cx);
    sock
}

/// `allow-0rtt` of a bind with this policy, where there can be early data: only with a session of TLS 1.3 that the
/// process keeps.
pub(super) fn takes_early_data(policy: &TlsPolicy, line: usize, cx: &mut Ctx<'_>) -> bool {
    let why = if policy.max_version < TlsVersion::Tls13 {
        "в TLS 1.2 ранних данных нет"
    } else if policy.ticket_keys.is_some() {
        "с tls-ticket-keys билет можно предъявить каждому процессу, и запрос выполнился бы несколько раз"
    } else if policy.session_cache == 0 {
        "без tune.ssl.cachesize сессию негде хранить"
    } else {
        return true;
    };
    cx.diags.warn(line, format!("bind: allow-0rtt опущен: {why}"));
    false
}

fn early_data_of(b: &Bind, cx: &mut Ctx<'_>) -> bool {
    let Some(line) = b.extra.early_data.filter(|_| b.ssl) else { return false };
    b.extra.tls_policy(b.line, cx).is_some_and(|policy| takes_early_data(&policy, line, cx))
}

/// What an HTTPS bind agrees on. `None`: what it does by itself, or what `proto` says.
fn alpn_of_sites(b: &Bind, cx: &mut Ctx<'_>) -> Option<Vec<String>> {
    if !b.ssl || b.extra.sock.proto.is_some() {
        return None;
    }
    if b.extra.no_alpn {
        return Some(Vec::new());
    }
    let (ours, others): (Vec<String>, Vec<String>) = b.extra.alpn.iter().cloned().partition(|n| matches!(n.as_str(), "h2" | "http/1.1" | "http/1.0"));
    if !others.is_empty() {
        cx.diags.warn(b.line, format!("bind: alpn {} опущен: сайты говорят на h2 и http/1.1", others.join(",")));
        if ours.is_empty() {
            return Some(Vec::new());
        }
    }
    // (HTTP/1.0 goes with HTTP/1.1 by itself.)
    let is_default = |names: &[String]| names == ["h2", "http/1.1"] || names == ["h2", "http/1.1", "http/1.0"];
    Some(ours).filter(|ours| !ours.is_empty() && !is_default(ours))
}

/// Zero is "no limit of its own", as in HAProxy.
pub(super) fn limit(n: Option<(u64, usize)>, what: &str, cx: &mut Ctx<'_>) -> Option<u32> {
    let (n, line) = n.filter(|&(n, _)| n > 0)?;
    if n > 10_000_000 {
        cx.diags.warn(line, format!("{what} {n}: UniProxy принимает до 10000000, взято 10000000"));
    }
    Some(n.min(10_000_000) as u32)
}

/// Adds the options of a bind to those of its listener. `both_families`: its address stands for those of
/// IPv4 and of IPv6, so `v4v6` and `v6only` of the one or the other say nothing any more. `several`: the
/// listener has more than one address, and in HAProxy each of them has a name.
pub(super) fn merge_sock(slot: &mut Slot<ListenOptions>, p: &Proxy, b: &Bind, both_families: bool, several: bool, cx: &mut Ctx<'_>) {
    let label = if b.ssl { "HTTPS" } else { "HTTP" };
    let mut sock = sock_of(p, b, cx);
    if both_families {
        (sock.v4v6, sock.v6only) = (false, false);
    }
    if let Some((first, first_line)) = slot
        && several
        && first.names != sock.names
        && (ListenOptions { names: first.names.clone(), ..sock.clone() }) == *first
    {
        cx.diags.warn(b.line, format!("name, id и guid-prefix этого bind опущены: у слушателя с несколькими адресами они одни, как в строке {first_line}"));
        sock.names = first.names.clone();
    }
    if let Some((first, first_line)) = slot
        && first.early_data != sock.early_data
    {
        cx.diags.warn(b.line, format!("allow-0rtt этого bind не такой, как в строке {first_line}, а слушатель у них один: ранние данные не принимаются"));
        (first.early_data, sock.early_data) = (false, false);
    }
    if let Some((first, first_line)) = slot
        && first.alpn != sock.alpn
    {
        cx.diags.warn(b.line, format!("alpn этого bind не такой, как в строке {first_line}, а слушатель у них один: действует alpn той строки"));
        sock.alpn = first.alpn.clone();
    }
    if let Some((first, first_line)) = slot
        && (&first.keepalive, first.nolinger) != (&sock.keepalive, sock.nolinger)
    {
        cx.diags.warn(
            b.line,
            format!("tcpka или nolinger {label} не такие, как у bind в строке {first_line}, а слушатель на порт один: keep-alive включён, если его просит хотя бы один фронтенд, nolinger — если все"),
        );
        first.keepalive = first.keepalive.take().or(sock.keepalive);
        first.nolinger &= sock.nolinger;
        (sock.keepalive, sock.nolinger) = (first.keepalive.clone(), first.nolinger);
    }
    match slot {
        None => *slot = Some((sock, b.line)),
        Some((first, first_line)) if *first != sock => {
            let msg = format!(
                "параметры сокета и лимиты {label} у разных bind не совпадают (как в строке {first_line}): UniProxy держит один слушатель на порт"
            );
            cx.diags.error(b.line, msg);
        }
        Some(_) => {}
    }
}

/// The TLS settings of the HTTPS binds: all of them agree, as the listener has one set. A bind
/// without TLS settings has the defaults, so it does not agree with one that narrows them.
pub(super) fn merge_tls(slot: &mut Slot<TlsPolicy>, b: &Bind, cx: &mut Ctx<'_>) {
    let Some(tls) = b.extra.tls_policy(b.line, cx) else { return };
    match slot {
        None => *slot = Some((tls, b.line)),
        Some((first, first_line)) if *first != tls => {
            cx.diags.error(
                b.line,
                format!("версии TLS, шифры, кривые или tls-tickets отличаются от bind на строке {first_line}: UniProxy задаёт TLS-настройки слушателя один раз"),
            );
        }
        Some(_) => {}
    }
}

/// The certificate policy of the HTTPS listener: `strict-sni` and the default certificate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SniPolicy {
    pub strict: bool,
    /// The file for clients with no matching name (`tls.default_cert`).
    pub default_cert: Option<uniproxy_config::model::CertRef>,
}

/// Whether strangers are refused is one setting of the listener: frontends that disagree about it are an error.
/// Their default certificates may differ, as in HAProxy: the first one is kept, and clients with
/// no matching name get it; a warning marks the frontend whose default is then not used.
pub(super) fn merge_sni(slot: &mut Slot<SniPolicy>, policy: SniPolicy, line: usize, cx: &mut Ctx<'_>) {
    match slot {
        None => *slot = Some((policy, line)),
        Some((first, first_line)) if first.strict != policy.strict => cx.diags.error(
            line,
            format!("strict-sni различается (строка {first_line}): UniProxy задаёт его один раз на слушатель"),
        ),
        Some((first, first_line)) if first.default_cert != policy.default_cert => cx.diags.warn(
            line,
            format!(
                "сертификат по умолчанию этого фронтенда не используется: UniProxy берёт его у первого (строка {first_line}); его файлы обслуживаются под своими именами"
            ),
        ),
        Some(_) => {}
    }
}

pub(super) fn client_auth_of(p: &Proxy, cx: &mut Ctx<'_>) -> Result<Option<ClientAuth>, ()> {
    let mut found: Option<(ClientAuth, usize)> = None;
    for b in &p.binds {
        let Some(auth) = bind_tls::client_auth(b, cx)? else { continue };
        match &found {
            None => found = Some((auth, b.line)),
            Some((first, first_line)) if *first != auth => {
                cx.diags.error(
                    b.line,
                    format!("verify/ca-file у фронтенда различаются (строка {first_line}): UniProxy проверяет клиентов одним набором"),
                );
                return Err(());
            }
            Some(_) => {}
        }
    }
    Ok(found.map(|(a, _)| a))
}
