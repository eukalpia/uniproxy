//! Блоки TLS: глобальный `tls`, `client_auth` и ручной сертификат.

use std::path::PathBuf;

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value;

use super::acme::{decode_acme_keys, decode_crt_store};
use super::acme_dns::{decode_on_demand, decode_provider};
use super::util::{block, bool_value, fields, get, null_error, path_text, required, string_list, text, typed};

const TLS_GLOBAL_KEYS: &[&str] = &[
    "acme_email",
    "acme_ca",
    "storage",
    "certs",
    "min_version",
    "max_version",
    "cipher_suites",
    "cipher_order",
    "curves",
    "sigalgs",
    "client_sigalgs",
    "tickets",
    "ticket_keys",
    "default_cert",
    "crt_lists",
    "strict_sni",
    "key_del_ext",
    "issuers",
    "session_lifetime",
    "session_cache",
    "certificate_compression",
    "max_record",
    "ocsp",
    "cert_options",
    "acme_eab",
    "acme_profile",
    "acme_key_curve",
    "acme_account_key",
    "acme_challenge",
    "acme_dns_delay",
    "acme_dns_cli",
    "acme_dns_timeout",
    "acme_dns_check",
    "acme_provider_name",
    "acme_vars",
    "acme_dns_provider",
    "acme_reuse_key",
    "acme_scheduler",
    "on_demand",
    "crt_store",
    "keylog",
    "jwt_certs",
];

const OCSP_KEYS: &[&str] = &["update", "min_delay", "max_delay", "timeout", "proxy"];

const TCP_TLS_KEYS: &[&str] = &[
    "cert",
    "key",
    "certs",
    "min_version",
    "max_version",
    "cipher_suites",
    "cipher_order",
    "curves",
    "sigalgs",
    "client_sigalgs",
    "tickets",
    "ticket_keys",
    "alpn",
    "client_auth",
    "crt_lists",
    "strict_sni",
];

const CLIENT_AUTH_KEYS: &[&str] = &["ca", "verify", "crl", "ca_names", "ca_verify", "ignore_errors", "ignore_ca_errors"];

const MANUAL_TLS_KEYS: &[&str] = &["cert", "key"];

const ACME_TLS_KEYS: &[&str] = &["acme", "on_demand", "dns_provider"];

pub(super) fn decode_global_tls(d: &mut Diags, node: &Node) -> Option<GlobalTls> {
    let entries = fields(d, node, TLS_GLOBAL_KEYS)?;
    let storage = match get(entries, "storage") {
        Some(e) => Some(typed(d, &e.value, value::parse_dir)?),
        None => None,
    };
    let mut policy = decode_policy(d, entries, node.pos, &TlsPolicy::default())?;
    if let Some(e) = get(entries, "session_lifetime") {
        policy.session_lifetime = typed(d, &e.value, value::parse_duration)?;
    }
    if let Some(e) = get(entries, "session_cache") {
        policy.session_cache = typed(d, &e.value, |s| value::parse_count_in(s, "session_cache", 0, 10_000_000))?;
    }
    if let Some(e) = get(entries, "certificate_compression") {
        policy.certificate_compression = bool_value(d, &e.value)?;
    }
    if let Some(e) = get(entries, "max_record") {
        policy.max_record = Some(typed(d, &e.value, |s| value::parse_count_in(s, "max_record", 256, 16_384))? as u16);
    }
    let certs = match get(entries, "certs") {
        Some(e) => decode_cert_paths(d, &e.value)?,
        None => Vec::new(),
    };
    let default_cert = match get(entries, "default_cert") {
        Some(e) => Some(decode_cert_ref(d, &e.value)?),
        None => None,
    };
    let crt_lists = match get(entries, "crt_lists") {
        Some(e) => decode_path_list(d, &e.value, "crt_lists")?,
        None => Vec::new(),
    };
    let strict_sni = match get(entries, "strict_sni") {
        Some(e) => bool_value(d, &e.value)?,
        None => false,
    };
    let key_del_ext = match get(entries, "key_del_ext") {
        Some(e) => bool_value(d, &e.value)?,
        None => false,
    };
    let jwt_certs = match get(entries, "jwt_certs") {
        Some(e) => decode_jwt_certs(d, &e.value)?,
        None => Vec::new(),
    };
    let keylog = match get(entries, "keylog") {
        Some(e) => bool_value(d, &e.value)?,
        None => false,
    };
    let issuers = match get(entries, "issuers") {
        Some(e) => Some(PathBuf::from(text(d, &e.value)?)),
        None => None,
    };
    let ocsp = match get(entries, "ocsp") {
        Some(e) => decode_ocsp(d, &e.value)?,
        None => OcspUpdate::default(),
    };
    let cert_options = match get(entries, "cert_options") {
        Some(e) => decode_cert_options(d, &e.value)?,
        None => Vec::new(),
    };
    let acme = decode_acme_keys(d, entries, "acme_", node.pos)?;
    let acme_scheduler = match get(entries, "acme_scheduler") {
        Some(e) => match text(d, &e.value)? {
            "auto" => AcmeScheduler::Auto,
            "off" => AcmeScheduler::Off,
            other => {
                d.err(e.value.pos, format!("acme_scheduler \"{other}\": нужен auto или off"), None);
                return None;
            }
        },
        None => AcmeScheduler::default(),
    };
    let on_demand = match get(entries, "on_demand") {
        Some(e) => Some(decode_on_demand(d, &e.value)?),
        None => None,
    };
    let crt_store = match get(entries, "crt_store") {
        Some(e) => decode_crt_store(d, &e.value)?,
        None => Vec::new(),
    };
    Some(GlobalTls {
        key_del_ext,
        jwt_certs,
        keylog,
        issuers,
        acme_email: acme.email,
        acme_ca: acme.ca,
        storage,
        policy,
        certs,
        default_cert,
        crt_lists,
        strict_sni,
        ocsp,
        cert_options,
        acme_eab: acme.eab,
        acme_profile: acme.profile,
        acme_key_curve: acme.key_curve,
        acme_account_key: acme.account_key,
        acme_challenge: acme.challenge,
        acme_dns_delay: acme.dns_delay,
        acme_dns_cli: acme.dns_cli,
        acme_dns_timeout: acme.dns_timeout,
        acme_dns_check: acme.dns_check,
        acme_provider_name: acme.provider_name,
        acme_vars: acme.vars,
        acme_dns_provider: acme.dns_provider,
        acme_reuse_key: acme.reuse_key,
        on_demand,
        acme_scheduler,
        crt_store,
    })
}

/// `ocsp: {update, min_delay, max_delay, timeout, proxy}`. A delay that is shorter than the minimum
/// or longer than the maximum is an error, as HAProxy refuses it.
fn decode_ocsp(d: &mut Diags, node: &Node) -> Option<OcspUpdate> {
    let entries = fields(d, node, OCSP_KEYS)?;
    let mut o = OcspUpdate::default();
    if let Some(e) = get(entries, "update") {
        o.update = bool_value(d, &e.value)?;
    }
    if let Some(e) = get(entries, "min_delay") {
        o.min_delay = typed(d, &e.value, value::parse_duration)?;
    }
    if let Some(e) = get(entries, "max_delay") {
        o.max_delay = typed(d, &e.value, value::parse_duration)?;
    }
    if let Some(e) = get(entries, "timeout") {
        o.timeout = typed(d, &e.value, value::parse_duration)?;
    }
    if let Some(e) = get(entries, "proxy") {
        let text = text(d, &e.value)?;
        let rest = text.strip_prefix("http://").unwrap_or("");
        if !text.starts_with("http://")
            || rest.is_empty()
            || text.contains(char::is_whitespace)
            || text.chars().any(char::is_control)
        {
            d.err(e.value.pos, format!("недопустимый адрес прокси \"{text}\""), Some("прокси: http://<узел>[:<порт>]".into()));
            return None;
        }
        o.proxy = Some(text.to_string());
    }
    if o.min_delay > o.max_delay {
        d.err(node.pos, "ocsp.min_delay больше ocsp.max_delay".to_string(), Some("minimum не больше maximum".into()));
        return None;
    }
    if o.timeout.is_zero() {
        d.err(node.pos, "ocsp.timeout должен быть больше нуля".to_string(), None);
        return None;
    }
    Some(o)
}

/// The versions, suites, curves and tickets that the block `entries` allows; what it does not say
/// is as in `base`.
fn decode_policy(d: &mut Diags, entries: &[Entry], pos: Pos, base: &TlsPolicy) -> Option<TlsPolicy> {
    let mut p = base.clone();
    if let Some(e) = get(entries, "min_version") {
        p.min_version = typed(d, &e.value, value::parse_tls_version)?;
    }
    if let Some(e) = get(entries, "max_version") {
        p.max_version = typed(d, &e.value, value::parse_tls_version)?;
    }
    if let Some(e) = get(entries, "cipher_suites") {
        p.cipher_suites = decode_suites(d, &e.value)?;
    }
    if let Some(e) = get(entries, "cipher_order") {
        p.cipher_order = typed(d, &e.value, value::parse_cipher_order)?;
    }
    if let Some(e) = get(entries, "curves") {
        p.curves = decode_curves(d, &e.value)?;
    }
    if let Some(e) = get(entries, "sigalgs") {
        p.sigalgs = decode_sigalgs(d, &e.value, "sigalgs")?;
    }
    if let Some(e) = get(entries, "client_sigalgs") {
        p.client_sigalgs = decode_sigalgs(d, &e.value, "client_sigalgs")?;
    }
    if let Some(e) = get(entries, "tickets") {
        p.tickets = bool_value(d, &e.value)?;
        if !p.tickets {
            p.ticket_keys = None; // of `base`
        }
    }
    if let Some(e) = get(entries, "ticket_keys") {
        p.ticket_keys = Some(path_text(d, &e.value)?);
    }
    if p.ticket_keys.is_some() && !p.tickets {
        d.err(pos, "ticket_keys вместе с tickets: false: ключи билетов не используются", Some("уберите tickets: false или ticket_keys".into()));
        return None;
    }
    check_versions(d, pos, p.min_version, p.max_version, &p.cipher_suites)?;
    Some(p)
}

/// `tcp[].tls`. `base`: the policy of the top-level `tls`.
pub(super) fn decode_tcp_tls(d: &mut Diags, node: &Node, base: &TlsPolicy) -> Option<TcpTls> {
    let entries = fields(d, node, TCP_TLS_KEYS)?;
    let mut path = |key: &str| match get(entries, key) {
        Some(e) => path_text(d, &e.value).map(Some),
        None => Some(None),
    };
    let (cert, key) = (path("cert")?, path("key")?);
    let certs = match get(entries, "certs") {
        Some(e) => decode_cert_paths(d, &e.value)?,
        None => Vec::new(),
    };
    let crt_lists = match get(entries, "crt_lists") {
        Some(e) => decode_path_list(d, &e.value, "crt_lists")?,
        None => Vec::new(),
    };
    if cert.is_none() && (key.is_some() || (certs.is_empty() && crt_lists.is_empty())) {
        d.err(
            node.pos,
            "tls без сертификата",
            Some("cert: <файл PEM с цепочкой и ключом>, cert и key, certs: [<файлы и каталоги>] или crt_lists: [<файлы crt-list>]".into()),
        );
        return None;
    }
    let policy = decode_policy(d, entries, node.pos, base)?;
    let mut alpn = Vec::new();
    if let Some(e) = get(entries, "alpn") {
        for (name, pos) in string_list(d, &e.value, "протоколов ALPN")? {
            if name.is_empty() || name.len() > 255 {
                d.err(pos, "имя протокола ALPN: от 1 до 255 байт", Some("например: alpn: [imap]".into()));
                return None;
            }
            alpn.push(name);
        }
    }
    let client_auth = match get(entries, "client_auth") {
        Some(e) => Some(decode_client_auth(d, &e.value)?),
        None => None,
    };
    let strict_sni = match get(entries, "strict_sni") {
        Some(e) => bool_value(d, &e.value)?,
        None => false,
    };
    Some(TcpTls { cert, key, certs, policy, alpn, client_auth, crt_lists, strict_sni })
}

/// `crt_lists: [<file>, ...]`: crt-list files, relative to the configuration.
fn decode_path_list(d: &mut Diags, node: &Node, what: &str) -> Option<Vec<PathBuf>> {
    let Kind::Seq(items) = &node.kind else {
        d.err(node.pos, format!("{what}: ожидался список путей"), Some(format!("например: {what}: [/etc/haproxy/web.list]")));
        return None;
    };
    items.iter().map(|item| path_text(d, item)).collect()
}

/// `certs: [<file or directory>, {cert: <file>, key: <file>}, ...]`.
fn decode_cert_paths(d: &mut Diags, node: &Node) -> Option<Vec<CertRef>> {
    let Kind::Seq(items) = &node.kind else {
        d.err(node.pos, "certs: ожидался список путей", Some("например: certs: [/etc/haproxy/certs/, {cert: a.pem, key: a.key}]".into()));
        return None;
    };
    items.iter().map(|item| decode_cert_ref(d, item)).collect()
}

/// One entry of `certs`: a path, or a map with `cert` and `key`.
fn decode_cert_ref(d: &mut Diags, node: &Node) -> Option<CertRef> {
    if !matches!(node.kind, Kind::Map(_)) {
        return path_text(d, node).map(CertRef::Path);
    }
    let entries = fields(d, node, &["cert", "key"])?;
    let cert = required(d, entries, node.pos, "cert").and_then(|n| path_text(d, n));
    let key = required(d, entries, node.pos, "key").and_then(|n| path_text(d, n));
    Some(CertRef::Pair { cert: cert?, key: key? })
}

/// `jwt_certs: {name: file}`.
fn decode_jwt_certs(d: &mut Diags, node: &Node) -> Option<Vec<(String, PathBuf)>> {
    let mut out = Vec::new();
    for e in block(d, node)? {
        out.push((e.key.clone(), path_text(d, &e.value)?));
    }
    Some(out)
}

/// `cert_options: [{cert, ocsp, issuer, ocsp_update}]`.
fn decode_cert_options(d: &mut Diags, node: &Node) -> Option<Vec<CertOptions>> {
    let Kind::Seq(items) = &node.kind else {
        d.err(node.pos, "cert_options: ожидался список", Some("например: cert_options: [{cert: a.pem, ocsp_update: true}]".into()));
        return None;
    };
    let mut out: Vec<CertOptions> = Vec::new();
    for item in items {
        let entries = fields(d, item, &["cert", "ocsp", "issuer", "ocsp_update"])?;
        let cert = required(d, entries, item.pos, "cert").and_then(|n| path_text(d, n))?;
        let mut options = CertOptions { cert, ..CertOptions::default() };
        if let Some(e) = get(entries, "ocsp") {
            options.ocsp = Some(path_text(d, &e.value)?);
        }
        if let Some(e) = get(entries, "issuer") {
            options.issuer = Some(path_text(d, &e.value)?);
        }
        if let Some(e) = get(entries, "ocsp_update") {
            options.ocsp_update = bool_value(d, &e.value)?;
        }
        if out.iter().any(|o| o.cert == options.cert) {
            d.err(item.pos, format!("cert_options: {} назван дважды", options.cert.display()), None);
            return None;
        }
        out.push(options);
    }
    Some(out)
}

/// `client_auth: { ca: <PEM>, verify: required | optional, crl: <PEM> }`.
pub(super) fn decode_client_auth(d: &mut Diags, node: &Node) -> Option<ClientAuth> {
    let entries = fields(d, node, CLIENT_AUTH_KEYS)?;
    let ca = required(d, entries, node.pos, "ca").and_then(|n| path_text(d, n));
    let required_ = match get(entries, "verify") {
        Some(e) => match text(d, &e.value) {
            Some("required") => Some(true),
            Some("optional") => Some(false),
            Some(v) => {
                d.err(e.value.pos, format!("недопустимое значение \"{v}\""), Some("допустимо: required, optional".into()));
                None
            }
            None => None,
        },
        None => Some(true),
    };
    let crl = match get(entries, "crl") {
        Some(e) => Some(path_text(d, &e.value)?),
        None => None,
    };
    let ca_names = match get(entries, "ca_names") {
        Some(e) => bool_value(d, &e.value)?,
        None => true,
    };
    let ca_verify = match get(entries, "ca_verify") {
        Some(e) => Some(path_text(d, &e.value)?),
        None => None,
    };
    let mut errors = |key: &str| get(entries, key).map_or(Some(CertErrors::NONE), |e| decode_cert_errors(d, &e.value, key));
    let ignored = Ignored { leaf: errors("ignore_errors")?, ca: errors("ignore_ca_errors")? };
    Some(ClientAuth { ca: ca?, required: required_?, crl, ca_names, ca_verify, ignored })
}

/// `ignore_errors: [CERT_HAS_EXPIRED]`: the errors by their names in OpenSSL or by their numbers, or `all`.
fn decode_cert_errors(d: &mut Diags, node: &Node, key: &str) -> Option<CertErrors> {
    if let Kind::Scalar { text, .. } = &node.kind
        && text == "all"
    {
        return Some(CertErrors::ALL);
    }
    let known = || CertErrors::known().map(str::to_owned).collect();
    let names = decode_names(d, node, key, "неизвестная ошибка сертификата", |word| CertErrors::read(word).is_some(), known)?;
    Some(names.iter().filter_map(|word| CertErrors::read(word)).fold(CertErrors::NONE, |all, one| all | one))
}

/// `listen.admin: {tls: {cert, key}, client_auth: {...}}`. Outer `None`: an error, already
/// reported. The other keys of the object are checked by `decode_listener`.
pub(super) fn decode_admin_tls(d: &mut Diags, node: &Node) -> Option<Option<AdminTls>> {
    let Kind::Map(entries) = &node.kind else {
        return Some(None);
    };
    let Some(tls) = get(entries, "tls") else {
        if let Some(e) = get(entries, "client_auth") {
            d.err(e.key_pos, "client_auth нужен tls: задайте tls: {cert, key}", None);
            return None;
        }
        return Some(None);
    };
    let (cert, key) = match decode_tls(d, &tls.value)? {
        TlsMode::Manual { cert, key } => (cert, key),
        _ => {
            d.err(
                tls.value.pos,
                "у listen.admin.tls нужны поля cert и key",
                Some("например: tls: {cert: /etc/uniproxy/admin.pem, key: /etc/uniproxy/admin.key}".into()),
            );
            return None;
        }
    };
    let client_auth = match get(entries, "client_auth") {
        Some(e) => {
            let client = decode_client_auth(d, &e.value)?;
            if !client.ignored.is_none() {
                // Nobody looks at the errors there: whoever comes in may do everything.
                d.err(e.key_pos, "listen.admin: ignore_errors и ignore_ca_errors пустили бы к управлению клиента с непроверенным сертификатом", Some("уберите эти ключи".into()));
                return None;
            }
            Some(client)
        }
        None => None,
    };
    Some(Some(AdminTls { cert, key, client_auth }))
}

/// `tls` of a site: as [`decode_tls`], and with `dns_provider`.
pub(super) fn decode_site_tls(d: &mut Diags, node: &Node) -> Option<(TlsMode, Option<DnsProvider>)> {
    if let Kind::Map(entries) = &node.kind
        && let Some(provider) = get(entries, "dns_provider")
    {
        let provider = decode_provider(d, &provider.value, "dns_provider");
        let entries = fields(d, node, ACME_TLS_KEYS)?;
        return Some((decode_acme_tls(d, entries)?, Some(provider?)));
    }
    decode_tls(d, node).map(|tls| (tls, None))
}

/// `tls: {acme: NAME, on_demand: true}`: the certificate comes from the section NAME of the `acme` block.
fn decode_acme_tls(d: &mut Diags, entries: &[Entry]) -> Option<TlsMode> {
    let section = match get(entries, "acme") {
        Some(e) => {
            let name = text(d, &e.value)?;
            if !super::acme::valid_name(name) && name != super::acme::DEFAULT {
                d.err(e.value.pos, format!("tls: acme \"{name}\": неверное имя секции"), None);
                return None;
            }
            name.to_owned()
        }
        None => super::acme::DEFAULT.to_owned(),
    };
    let on_demand = match get(entries, "on_demand") {
        Some(e) => bool_value(d, &e.value)?,
        None => false,
    };
    Some(if on_demand { TlsMode::OnDemand { section } } else { TlsMode::Auto { section } })
}

pub(super) fn decode_tls(d: &mut Diags, node: &Node) -> Option<TlsMode> {
    const DEFAULT_SECTION: &str = super::acme::DEFAULT;
    match &node.kind {
        Kind::Scalar { text, .. } => match text.as_str() {
            "auto" => Some(TlsMode::Auto { section: DEFAULT_SECTION.into() }),
            "off" => Some(TlsMode::Off),
            "internal" => Some(TlsMode::Internal),
            "on_demand" => Some(TlsMode::OnDemand { section: DEFAULT_SECTION.into() }),
            other => {
                d.err(
                    node.pos,
                    format!("недопустимое значение \"{other}\""),
                    Some("допустимо: auto, internal, on_demand, off или блок с полями cert и key".into()),
                );
                None
            }
        },
        Kind::Map(entries) if ["acme", "on_demand"].iter().any(|k| get(entries, k).is_some()) => {
            let entries = fields(d, node, ACME_TLS_KEYS)?;
            decode_acme_tls(d, entries)
        }
        Kind::Map(_) => {
            let entries = fields(d, node, MANUAL_TLS_KEYS)?;
            let cert_node = required(d, entries, node.pos, "cert");
            let key_node = required(d, entries, node.pos, "key");
            let cert = cert_node.and_then(|n| path_text(d, n));
            let key = key_node.and_then(|n| path_text(d, n));
            Some(TlsMode::Manual {
                cert: cert?,
                key: key?,
            })
        }
        Kind::Null => {
            null_error(d, node);
            None
        }
        Kind::Invalid => None,
        Kind::Seq(_) => {
            d.err(
                node.pos,
                "недопустимое значение",
                Some("допустимо: auto, internal, on_demand, off или блок с полями cert и key".into()),
            );
            None
        }
    }
}

/// `cipher_suites: [ ... ]`: names in IANA or OpenSSL spelling. Each one must be known.
pub(super) fn decode_suites(d: &mut Diags, node: &Node) -> Option<Vec<String>> {
    decode_names(d, node, "cipher_suites", "неизвестный набор шифров", uniproxy_tls::is_cipher_suite, uniproxy_tls::supported_suite_names)
}

/// `sigalgs: [ ... ]`: OpenSSL names of signature algorithms that rustls can use.
pub(super) fn decode_sigalgs(d: &mut Diags, node: &Node, key: &str) -> Option<Vec<String>> {
    decode_names(d, node, key, "неизвестный алгоритм подписи", uniproxy_tls::is_sigalg, uniproxy_tls::sigalg_names)
}

/// `curves: [ ... ]`: `X25519`, `P-256` or `P-384` with their aliases.
pub(super) fn decode_curves(d: &mut Diags, node: &Node) -> Option<Vec<String>> {
    decode_names(d, node, "curves", "неизвестная кривая", uniproxy_tls::is_curve, uniproxy_tls::supported_curve_names)
}

fn decode_names(
    d: &mut Diags,
    node: &Node,
    key: &str,
    unknown: &str,
    known: fn(&str) -> bool,
    supported: fn() -> Vec<String>,
) -> Option<Vec<String>> {
    let items = match &node.kind {
        Kind::Seq(items) => items,
        _ => {
            d.err(node.pos, format!("{key}: ожидался список"), Some("например: [TLS_AES_128_GCM_SHA256]".into()));
            return None;
        }
    };
    if items.is_empty() {
        d.err(node.pos, format!("{key}: список пуст"), Some("уберите ключ, чтобы взять все значения по умолчанию".into()));
        return None;
    }
    let mut out = Vec::with_capacity(items.len());
    let mut ok = true;
    for item in items {
        let Some(name) = text(d, item) else {
            ok = false;
            continue;
        };
        if known(name) {
            out.push(name.to_string());
        } else {
            d.err(item.pos, format!("{unknown} \"{name}\""), Some(format!("поддерживаются: {}", supported().join("; "))));
            ok = false;
        }
    }
    ok.then_some(out)
}

/// Impossible combinations of versions: `min_version` above `max_version`, and a version that
/// is allowed but has no cipher suite left in `cipher_suites`.
pub(super) fn check_versions(d: &mut Diags, pos: Pos, min: TlsVersion, max: TlsVersion, suites: &[String]) -> Option<()> {
    if min > max {
        d.err(pos, "min_version выше max_version", Some("например: min_version: \"1.2\", max_version: \"1.3\"".into()));
        return None;
    }
    if suites.is_empty() {
        return Some(());
    }
    let mut ok = true;
    for (version, label) in [(TlsVersion::Tls12, "1.2"), (TlsVersion::Tls13, "1.3")] {
        let allowed = (min..=max).contains(&version);
        let has = suites.iter().any(|s| uniproxy_tls::suite_version(s) == Some(version));
        if allowed && !has {
            d.err(
                pos,
                format!("в cipher_suites нет ни одного набора для TLS {label}, а эта версия разрешена"),
                Some("добавьте набор этой версии или сузьте min_version/max_version".into()),
            );
            ok = false;
        }
    }
    ok.then_some(())
}
