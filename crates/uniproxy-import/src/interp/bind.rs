//! Директива `bind`: адреса фронтенда, TLS-сертификат и параметры слушателя.

use super::bind_opts::{self, BindExtra};
use super::quic::{self, QuicKeys};
use super::{Ctx, Proxy, place};
use crate::lexer::Word;
use uniproxy_config::model::Address;

/// One certificate source of a `bind` line, in the order it has in the source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertSource {
    /// `crt FILE`: a PEM with the chain and the key (or `FILE.key`).
    File(String),
    /// `crt DIR/`: every certificate in the directory.
    Dir(String),
    /// A line of a `crt-list` file: a file with no SNI filter and no options.
    ListLine(String),
    /// `default-crt FILE`: a file that is also the certificate of clients with no matching name.
    Default(String),
    /// A crt-store entry whose key is another file (`load crt FILE key KEY`). `default`: a
    /// `default-crt` names it.
    Pair { cert: String, key: String, default: bool },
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
    if quic::is_quic(&first.text) {
        return quic::bind(p, args, line, cx);
    }
    let Some(addrs) = bind_addrs(first, line, cx) else {
        return;
    };
    let Some(opts) = bind_options(args, line, cx, false) else {
        return;
    };
    let BindOpts { ssl, certs, accept_proxy, extra, .. } = opts;
    for addr in addrs {
        p.binds.push(Bind {
            ssl,
            certs: certs.clone(),
            accept_proxy,
            line,
            extra: extra.for_socket(&addr, line, cx),
            addr,
        });
    }
}

fn bind_addrs(first: &Word, line: usize, cx: &mut Ctx<'_>) -> Option<Vec<Address>> {
    let mut addrs = Vec::new();
    for part in first.text.split(',') {
        match place::of_bind(part, &cx.unix_bind) {
            Ok(addr) => addrs.push(addr),
            Err(why) => {
                cx.diags.error(line, format!("bind: адрес \"{part}\" не поддерживается: {why}"));
                return None;
            }
        }
    }
    Some(addrs)
}

/// What a `bind` line says apart from its address. `quic`: the keywords of QUIC are in it.
pub(super) struct BindOpts {
    pub(super) ssl: bool,
    pub(super) certs: Vec<CertSource>,
    pub(super) accept_proxy: bool,
    pub(super) extra: BindExtra,
    pub(super) quic: QuicKeys,
}

/// The options of a `bind` line. `quic`: the line is a QUIC bind, which takes `quic-cc-algo` and
/// its kin; on a TCP bind they are unknown.
pub(super) fn bind_options(args: &[Word], line: usize, cx: &mut Ctx<'_>, quic: bool) -> Option<BindOpts> {
    let mut ssl = false;
    let mut certs: Vec<CertSource> = Vec::new();
    let mut accept_proxy = false;
    let mut extra = BindExtra::default();
    let mut keys = QuicKeys::default();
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
            "default-crt" => {
                let Some(path) = args.get(i) else {
                    cx.diags.error(line, "bind: default-crt требует путь к файлу");
                    return None;
                };
                i += 1;
                certs.push(CertSource::Default(path.text.clone()));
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
            "name" | "process" | "thread" | "namespace" | "nice" | "proto" | "id" => {
                i += 1;
                cx.diags.warn(
                    line,
                    format!(
                        "bind: параметр \"{opt}\" не переносится: на поведение маршрутов не влияет"
                    ),
                );
            }
            "mptcp" | "allow-0rtt" => {
                cx.diags
                    .warn(line, format!("bind: параметр \"{opt}\" не переносится"));
            }
            "quic-cc-algo" | "quic-force-retry" | "quic-socket" if quic => {
                if !quic::option(&mut keys, opt, args, &mut i, line, cx) {
                    return None;
                }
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
    if ssl {
        extra.take_defaults(&cx.tls_defaults.bind);
    }
    if !bind_opts::finish(&extra, line, cx) {
        return None;
    }
    if !ssl && extra.strict_sni.is_some() {
        cx.diags.error(line, "bind: strict-sni без ssl не действует");
        return None;
    }
    if !ssl && extra.has_tls_settings() {
        cx.diags.error(line, "bind: параметры TLS (версии, шифры, кривые, tickets) без ssl не действуют");
        return None;
    }
    Some(BindOpts { ssl, certs, accept_proxy, extra, quic: keys })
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
