//! Директива `bind`: адреса фронтенда, TLS-сертификат и параметры слушателя.

use super::bind_opts::{self, BindExtra};
use super::{Ctx, Proxy};
use crate::lexer::Word;
use uniproxy_config::model::Address;
use uniproxy_config::value::parse_address;

/// One certificate source of a `bind` line, in the order it has in the source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertSource {
    /// `crt FILE`: a PEM with the chain and the key (or `FILE.key`).
    File(String),
    /// `crt DIR/`: every certificate in the directory.
    Dir(String),
    /// A line of a `crt-list` file: a file with no SNI filter and no options.
    ListLine(String),
}

#[derive(Debug, Clone)]
pub struct Bind {
    pub addr: Address,
    pub ssl: bool,
    pub certs: Vec<CertSource>,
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
    let BindOpts { ssl, certs, accept_proxy, extra } = opts;
    for addr in addrs {
        p.binds.push(Bind {
            addr,
            ssl,
            certs: certs.clone(),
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
    certs: Vec<CertSource>,
    accept_proxy: bool,
    extra: BindExtra,
}

fn bind_options(args: &[Word], line: usize, cx: &mut Ctx<'_>) -> Option<BindOpts> {
    let mut ssl = false;
    let mut certs: Vec<CertSource> = Vec::new();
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
                let is_dir = path.text.ends_with('/') || cx.base_dir.is_some_and(|base| base.join(&path.text).is_dir());
                certs.push(if is_dir { CertSource::Dir(path.text.clone()) } else { CertSource::File(path.text.clone()) });
                ssl = true;
            }
            "crt-list" => {
                let Some(file) = args.get(i) else {
                    cx.diags.error(line, "bind: crt-list требует путь к файлу");
                    return None;
                };
                i += 1;
                certs.extend(crt_list(&file.text, line, cx)?);
                ssl = true;
            }
            "accept-proxy" => accept_proxy = true,
            "crl-file" | "client-sigalgs" => {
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

    if ssl && certs.is_empty() {
        cx.diags
            .error(line, "bind: ssl без crt: сертификат не указан");
        return None;
    }
    if !bind_opts::finish(&extra, line, cx) {
        return None;
    }
    Some(BindOpts { ssl, certs, accept_proxy, extra })
}

/// The files of a `crt-list`, read from the config's directory. A line is a file, and nothing
/// else: an SNI filter, a `*` default or bracket options change which certificate a name gets,
/// which UniProxy does not do, so such a line is an error with its own line number.
fn crt_list(file: &str, line: usize, cx: &mut Ctx<'_>) -> Option<Vec<CertSource>> {
    let Some(base) = cx.base_dir else {
        cx.diags.error(line, format!("crt-list \"{file}\": каталог конфига не задан, файл не прочитан"));
        return None;
    };
    let text = match std::fs::read_to_string(base.join(file)) {
        Ok(t) => t,
        Err(e) => {
            cx.diags.error(line, format!("crt-list \"{file}\" не читается: {e}"));
            return None;
        }
    };
    let mut out = Vec::new();
    let mut ok = true;
    for (n, raw) in text.lines().enumerate() {
        let body = raw.trim();
        if body.is_empty() || body.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = body.split_whitespace().collect();
        if words.len() > 1 {
            cx.diags.error(
                line,
                format!(
                    "crt-list \"{file}\", строка {}: SNI-фильтры, '*' и параметры в скобках не переносятся: UniProxy выбирает сертификат по своим SAN",
                    n + 1
                ),
            );
            ok = false;
            continue;
        }
        out.push(CertSource::ListLine(words[0].to_string()));
    }
    ok.then_some(out)
}
