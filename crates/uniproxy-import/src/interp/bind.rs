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
    /// `crt-list FILE`: the lines of the file are read by UniProxy (`tls.crt_lists`), with their
    /// options and SNI filters.
    CrtList(String),
    /// `default-crt FILE`: a file that is also the certificate of clients with no matching name.
    Default(String),
    /// A crt-store entry whose key is another file (`load crt FILE key KEY`). `default`: a
    /// `default-crt` names it.
    Pair { cert: String, key: String, default: bool },
    /// `crt "@NAME/REF"` of a `load ... acme SECTION` entry: the frontend's certificate is issued by
    /// that ACME section, so its sites take `tls: {acme: SECTION}`.
    Acme(String),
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

/// `bind`'s `id`, `name`, `label` and `guid-prefix` (HAProxy listener names; see ListenerNames).
fn bind_name(n: &mut uniproxy_config::model::ListenerNames, kw: &str, v: &str, line: usize, cx: &mut Ctx<'_>) {
    match kw {
        "id" => match v.parse::<u64>() {
            Ok(x @ 1..=4_294_967_295) if n.id_at.is_none() => {
                n.id = x as u32;
                n.id_at = Some((line, 0));
            }
            _ => cx.diags.error(line, "bind: id должен быть числом от 1 до 4294967295, один на линию"),
        },
        "name" | "label" if v.is_empty() => cx.diags.error(line, format!("bind: {kw} не может быть пустым")),
        "name" => n.name = Some(v.to_string()),
        "label" => n.label = Some(v.to_string()),
        _ => {
            // The guid of the listener is the prefix and `-0`, which must follow the same rule.
            if !super::server::guid_is_valid(&format!("{v}-0")) {
                cx.diags.error(line, "bind: guid-prefix: от 1 до 125 символов из букв, цифр, '.', ':', '_' и '-'");
            } else {
                n.guid_prefix = Some(uniproxy_config::model::Guid { value: v.to_string(), line, col: 0 });
            }
        }
    }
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
                crate::crt_list_file::report_bad_lines(&file.text, line, cx.base_dir, cx);
                certs.push(CertSource::CrtList(file.text.clone()));
                ssl = true;
            }
            "accept-proxy" => accept_proxy = true,
            "namespace" => {
                let Some(v) = args.get(i) else {
                    cx.diags.error(line, "bind: namespace требует имя");
                    return None;
                };
                i += 1;
                if quic {
                    cx.diags.error(line, "bind namespace у HTTP/3 не переносится: слушатель открылся бы в основном пространстве имён, а не в указанном");
                    return None;
                }
                extra.sock.namespace = Some(v.text.clone());
            }
            "id" | "name" | "label" | "guid-prefix" => {
                let Some(v) = args.get(i) else {
                    cx.diags.error(line, format!("bind: {opt} требует значение"));
                    return None;
                };
                i += 1;
                bind_name(&mut extra.sock.names, opt, &v.text, line, cx);
            }
            "proto" => {
                let Some(v) = args.get(i) else {
                    cx.diags.error(line, "bind: proto требует h1 или h2");
                    return None;
                };
                i += 1;
                match v.text.as_str() {
                    "h1" => extra.sock.proto = Some(uniproxy_config::model::HttpProto::H1),
                    "h2" => extra.sock.proto = Some(uniproxy_config::model::HttpProto::H2),
                    other => {
                        cx.diags.error(line, format!("bind: proto \"{other}\" не переносится: есть h1 и h2"));
                        return None;
                    }
                }
            }
            "process" | "thread" | "nice" => {
                i += 1;
                let why = match opt {
                    "nice" => "потоки не делят соединения на важные и неважные, каждое обслуживается по очереди",
                    _ => "каждый адрес слушают все потоки процесса, по одному на ядро; их число задаёт --threads",
                };
                cx.diags.warn(line, format!("bind: параметр \"{opt}\" опущен: {why}"));
            }
            "allow-0rtt" => extra.early_data = Some(line),
            "mptcp" => {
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
    if !quic && !ssl && extra.strict_sni.is_some() {
        cx.diags.error(line, "bind: strict-sni без ssl не действует");
        return None;
    }
    if !quic && !ssl && extra.has_tls_settings() {
        cx.diags.error(line, "bind: параметры TLS (версии, шифры, кривые, tickets) без ssl не действуют");
        return None;
    }
    Some(BindOpts { ssl, certs, accept_proxy, extra, quic: keys })
}

