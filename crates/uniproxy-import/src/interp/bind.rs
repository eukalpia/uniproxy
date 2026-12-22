//! Директива `bind`: адреса фронтенда, TLS-сертификат и параметры слушателя.

use super::bind_opts::{self, BindExtra};
use super::{Ctx, Proxy};
use crate::lexer::Word;
use uniproxy_config::model::Address;
use uniproxy_config::value::parse_address;

#[derive(Debug, Clone)]
pub struct Bind {
    pub addr: Address,
    pub ssl: bool,
    pub crt: Option<String>,
    pub accept_proxy: bool,
    pub line: usize,
    /// Socket options, client certificates and the minimum TLS version (see bind_opts).
    pub extra: BindExtra,
}

/// `bind ADDR[,ADDR...] [параметры]`.
pub(super) fn bind(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let Some(first) = args.first() else {
        cx.diags.error(line, "bind: нужен адрес");
        return;
    };
    let Some(addrs) = bind_addrs(first, line, cx) else {
        return;
    };
    let Some(opts) = bind_options(args, line, cx) else {
        return;
    };
    let BindOpts { ssl, crt, accept_proxy, extra } = opts;
    for addr in addrs {
        p.binds.push(Bind {
            addr,
            ssl,
            crt: crt.clone(),
            accept_proxy,
            line,
            extra: extra.clone(),
        });
    }
}

fn bind_addrs(first: &Word, line: usize, cx: &mut Ctx<'_>) -> Option<Vec<Address>> {
    let mut addrs = Vec::new();
    for part in first.text.split(',') {
        let text = match part.strip_prefix("*:") {
            Some(rest) => format!(":{rest}"),
            None => part.to_string(),
        };
        match parse_address(&text) {
            Ok(addr) => addrs.push(addr),
            Err(e) => {
                cx.diags.error(
                    line,
                    format!("bind: адрес \"{part}\" не поддерживается: {}", e.message),
                );
                return None;
            }
        }
    }
    Some(addrs)
}

struct BindOpts {
    ssl: bool,
    crt: Option<String>,
    accept_proxy: bool,
    extra: BindExtra,
}

fn bind_options(args: &[Word], line: usize, cx: &mut Ctx<'_>) -> Option<BindOpts> {
    let mut ssl = false;
    let mut crt: Option<String> = None;
    let mut accept_proxy = false;
    let mut extra = BindExtra::default();
    let mut i = 1;
    while i < args.len() {
        let opt = args[i].text.as_str();
        i += 1;
        if bind_opts::option(&mut extra, opt, args, &mut i, line, cx) {
            continue;
        }
        match opt {
            "ssl" => ssl = true,
            "crt" => {
                let Some(path) = args.get(i) else {
                    cx.diags.error(line, "bind: crt требует путь к файлу");
                    return None;
                };
                i += 1;
                if crt.is_some() {
                    cx.diags.error(line, "bind: несколько crt не переносятся: UniProxy берёт один сертификат на фронтенд");
                    return None;
                }
                if path.text.ends_with('/') {
                    cx.diags
                        .error(line, "bind: каталог сертификатов (crt DIR) не переносится");
                    return None;
                }
                crt = Some(path.text.clone());
                ssl = true;
            }
            "accept-proxy" => accept_proxy = true,
            "crl-file" | "crt-list" | "client-sigalgs" => {
                cx.diags.error(
                    line,
                    format!("bind: параметр \"{opt}\" задаёт проверку клиентских сертификатов, это не переносится"),
                );
                return None;
            }
            "name" | "user" | "group" | "mode" | "process" | "thread" | "namespace" | "nice" | "proto" | "id"
            | "npn" | "ecdhe" => {
                i += 1;
                cx.diags.warn(
                    line,
                    format!(
                        "bind: параметр \"{opt}\" не переносится: на поведение маршрутов не влияет"
                    ),
                );
            }
            "alpn" | "ciphers" | "ciphersuites" | "ssl-max-ver" => {
                i += 1;
                cx.diags.warn(line, format!("bind: параметр \"{opt}\" не переносится: TLS-настройки UniProxy заданы его умолчаниями"));
            }
            "mptcp"
            | "allow-0rtt"
            | "strict-sni"
            | "prefer-client-ciphers"
            | "no-tls-tickets"
            | "no-sslv3"
            | "no-tlsv10"
            | "no-tlsv11"
            | "no-tlsv12"
            | "no-tlsv13" => {
                cx.diags
                    .warn(line, format!("bind: параметр \"{opt}\" не переносится"));
            }
            other => {
                cx.diags
                    .error(line, format!("bind: неизвестный параметр \"{other}\""));
                return None;
            }
        }
    }

    if ssl && crt.is_none() {
        cx.diags
            .error(line, "bind: ssl без crt: сертификат не указан");
        return None;
    }
    if !bind_opts::finish(&extra, line, cx) {
        return None;
    }
    Some(BindOpts { ssl, crt, accept_proxy, extra })
}
