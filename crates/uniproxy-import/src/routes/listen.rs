//! Listeners: socket options of HTTP and HTTPS, the TLS settings and client certificates.
//! UniProxy has one listener per port, so all binds of one kind must agree.
use crate::interp::{Bind, Ctx, ListenTls, Proxy, listen_tls};
use std::path::PathBuf;
use uniproxy_config::model::{ClientAuth, ListenOptions};

pub(super) type Slot<T> = Option<(T, usize)>;

pub(super) fn sock_of(b: &Bind) -> ListenOptions {
    let mut sock = b.extra.sock.clone();
    sock.proxy_protocol = b.accept_proxy;
    sock
}

pub(super) fn merge_sock(slot: &mut Slot<ListenOptions>, b: &Bind, label: &str, cx: &mut Ctx<'_>) {
    let sock = sock_of(b);
    match slot {
        None => *slot = Some((sock, b.line)),
        Some((first, first_line)) if *first != sock => {
            let msg = format!(
                "параметры сокета {label} у разных bind не совпадают (как в строке {first_line}): UniProxy держит один слушатель на порт"
            );
            cx.diags.error(b.line, msg);
        }
        Some(_) => {}
    }
}

/// The TLS settings of the HTTPS binds: all of them agree, as the listener has one set. A bind
/// without TLS settings has the defaults, so it does not agree with one that narrows them.
pub(super) fn merge_tls(slot: &mut Slot<ListenTls>, b: &Bind, cx: &mut Ctx<'_>) {
    let res = listen_tls(&b.extra).unwrap_or(Ok(ListenTls::DEFAULT));
    let tls = match res {
        Ok(tls) => tls,
        Err(msg) => {
            cx.diags.error(b.line, msg);
            return;
        }
    };
    match slot {
        None => *slot = Some((tls, b.line)),
        Some((first, first_line)) if *first != tls => {
            cx.diags.error(
                b.line,
                format!("ssl-min-ver/ssl-max-ver/no-tlsv12/no-tlsv13/tls-tickets различаются (строка {first_line}): UniProxy задаёт TLS-настройки слушателя один раз"),
            );
        }
        Some(_) => {}
    }
}

pub(super) fn client_auth_of(p: &Proxy, cx: &mut Ctx<'_>) -> Result<Option<ClientAuth>, ()> {
    let mut found: Option<(ClientAuth, usize)> = None;
    for b in p.binds.iter().filter(|b| b.extra.verify.is_some()) {
        if !b.ssl {
            cx.diags.error(b.line, "verify в bind без ssl: клиентские сертификаты проверяются только на TLS");
            return Err(());
        }
        let (Some((required, _)), Some((ca, _))) = (b.extra.verify, b.extra.ca_file.as_ref()) else {
            continue;
        };
        let auth = ClientAuth { ca: PathBuf::from(ca), required, crl: None };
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
