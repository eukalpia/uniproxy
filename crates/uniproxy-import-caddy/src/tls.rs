//! `tls` of a site: where its certificate comes from, and what is asked of clients. Versions, ciphers and curves
//! are those of the whole proxy here.

use uniproxy_import_base::text::quote;

use crate::acme::{self, Acme};
use crate::flow::Cx;
use crate::options::curve;
use crate::tree::{Spot, Stmt};
use crate::values::has_placeholder;

/// The certificate of a site.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Cert {
    /// What its address asks for.
    #[default]
    Unsaid,
    Internal,
    Files(String, String),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tls {
    pub cert: Cert,
    pub acme: Acme,
    /// Where it is said that a certificate is ordered when a client asks for the name.
    pub on_demand: Option<Spot>,
    /// The value of `client_auth`.
    pub clients: Option<String>,
}

/// What the sites say of the whole proxy: the key, the value and where it was said.
#[derive(Debug, Default)]
pub struct Shared {
    pub keys: Vec<(&'static str, String, Spot)>,
    pub certs: Vec<String>,
}

impl Shared {
    fn set(&mut self, cx: &mut Cx<'_>, key: &'static str, value: String, spot: &Spot) {
        match self.keys.iter().find(|(k, _, _)| *k == key) {
            Some((_, known, _)) if *known == value => {}
            Some((_, known, first)) => {
                let first = first.line;
                spot.error(cx.diags, format!("{key} в UniProxy один на все сайты, а здесь {value} и {known} (строка {first})"));
            }
            None => self.keys.push((key, value, spot.clone())),
        }
    }
}

const TLS13: [&str; 3] = ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"];

pub fn read(cx: &mut Cx<'_>, stmt: &Stmt, tls: &mut Tls, shared: &mut Shared) {
    let (args, spot) = (stmt.args(), &stmt.spot);
    // Whoever says something of an authority here wants it, and not the common `local_certs`.
    let (common, mut internal) = (tls.acme.clone(), false);
    let mut wants_acme = false;
    match args.as_slice() {
        [] => {}
        ["internal"] => internal = true,
        ["force_automate"] => {}
        [email] if email.contains('@') => tls.acme.email = Some((*email).to_owned()),
        [cert, key] => {
            if has_placeholder(cert) || has_placeholder(key) {
                return spot.error(cx.diags, "tls: подстановки в пути к сертификату не переносятся");
            }
            match tls.cert {
                Cert::Files(..) => shared.certs.push(format!("{{cert: {}, key: {}}}", quote(cert), quote(key))),
                _ => tls.cert = Cert::Files((*cert).to_owned(), (*key).to_owned()),
            }
        }
        _ => return spot.error(cx.diags, format!("tls {}: нужно internal, почта или сертификат и ключ", args.join(" "))),
    }
    let issuers: Vec<&Stmt> = stmt.body().iter().filter(|s| s.name() == "issuer").collect();
    if let Some(issuer) = one_of(cx, &issuers) {
        if issuer.args().first() == Some(&"internal") {
            internal = true;
        } else {
            wants_acme = true;
            issuer_acme(cx, issuer, &mut tls.acme);
        }
    }
    for sub in stmt.body().iter().filter(|s| s.name() != "issuer") {
        let (args, spot) = (sub.args(), &sub.spot);
        match (sub.name(), args.as_slice()) {
            ("protocols", versions @ ([_] | [_, _])) => {
                for (key, version) in ["min_version", "max_version"].into_iter().zip(versions) {
                    match *version {
                        "tls1.2" => shared.set(cx, key, quote("1.2"), spot),
                        "tls1.3" => shared.set(cx, key, quote("1.3"), spot),
                        other => spot.error(cx.diags, format!("protocols: {other}: UniProxy говорит на TLS 1.2 и 1.3")),
                    }
                }
            }
            ("ciphers", names) => {
                let known = |n: &&str| n.starts_with("TLS_ECDHE_") && (n.contains("_GCM_") || n.contains("CHACHA20")) || TLS13.contains(n);
                let (taken, left): (Vec<&str>, Vec<&str>) = names.iter().partition(|n| known(n));
                if !left.is_empty() {
                    spot.warn(cx.diags, format!("ciphers: наборов {} в UniProxy нет, они пропущены", left.join(", ")));
                }
                if !taken.iter().any(|n| !TLS13.contains(n)) {
                    spot.error(cx.diags, "ciphers: ни одного набора TLS 1.2, который есть в UniProxy. Чтобы оставить только TLS 1.3: protocols tls1.3");
                    continue;
                }
                // (Caddy always has those of TLS 1.3.)
                let names = taken.iter().map(|n| n.trim_end_matches("_OLD")).chain(TLS13.into_iter().filter(|n| !taken.contains(n)));
                let all: Vec<String> = names.map(quote).collect();
                shared.set(cx, "cipher_suites", format!("[{}]", all.join(", ")), spot);
            }
            ("curves", names) => {
                let mut taken = Vec::new();
                for name in names {
                    match *name {
                        "x25519" => taken.push("X25519"),
                        "secp256r1" => taken.push("P-256"),
                        "secp384r1" => taken.push("P-384"),
                        other => spot.warn(cx.diags, format!("curves: {other} в UniProxy нет, пропущена")),
                    }
                }
                match taken.is_empty() {
                    true => spot.error(cx.diags, "curves: ни одной кривой, которая есть в UniProxy (x25519, secp256r1, secp384r1)"),
                    false => shared.set(cx, "curves", format!("[{}]", taken.join(", ")), spot),
                }
            }
            ("alpn", _) => spot.warn(cx.diags, "alpn не переносится: протоколы одни на все сайты, их задаёт servers protocols"),
            ("load", dirs) => shared.certs.extend(dirs.iter().map(|d| quote(d))),
            ("ca", [ca]) => tls.acme.ca = Some((*ca).to_owned()),
            ("key_type", [kind]) => tls.acme.curve = curve(cx, kind, sub),
            ("reuse_private_keys", []) => tls.acme.reuse_key = true,
            ("on_demand", []) => tls.on_demand = Some(spot.clone()),
            ("get_certificate", _) => spot.error(cx.diags, "get_certificate: сертификатов у других программ UniProxy не берёт. Сертификаты на имена по первому обращению — tls { on_demand }"),
            ("client_auth", _) => tls.clients = clients(cx, sub),
            ("insecure_secrets_log", _) => spot.error(cx.diags, "insecure_secrets_log: ключи соединений UniProxy не выдаёт"),
            ("force_automate" | "renewal_window_ratio", _) => spot.warn(cx.diags, format!("tls {} не переносится", sub.name())),
            _ if acme::setting(cx, &mut tls.acme, sub) => {}
            (name, _) => spot.error(cx.diags, format!("tls: \"{name}\" не переносится")),
        }
    }
    if tls.acme.dns.is_none() && (tls.acme.delay.is_some() || tls.acme.timeout.is_some()) {
        spot.warn(cx.diags, "tls: propagation_delay и propagation_timeout без dns ничего не значат");
        (tls.acme.delay, tls.acme.timeout) = (None, None);
    }
    if internal {
        tls.cert = Cert::Internal;
    } else if tls.cert == Cert::Internal && (wants_acme || tls.acme != common) {
        tls.cert = Cert::Unsaid;
    }
}

/// The authority that is taken of several: the first. Of the others Caddy asks one when those before it have refused.
pub fn one_of<'a>(cx: &mut Cx<'_>, all: &[&'a Stmt]) -> Option<&'a Stmt> {
    let is = |s: &Stmt, kinds: &[&str]| s.args().first().is_some_and(|kind| kinds.contains(kind));
    let first = *all.first()?;
    // An authority that UniProxy cannot ask is no reason to do without the next one, but our own is no such.
    let taken = if is(first, &["acme", "internal"]) { Some(first) } else { all.iter().copied().find(|s| is(s, &["acme"])) };
    let Some(taken) = taken else {
        first.spot.error(cx.diags, "центр сертификации: переносятся acme и internal. У ZeroSSL есть и ACME: issuer acme https://acme.zerossl.com/v2/DV90 с eab");
        return None;
    };
    for other in all.iter().filter(|s| !std::ptr::eq(**s, taken)) {
        other.spot.warn(cx.diags, format!("центр сертификации у имени в UniProxy один, взят тот, что в строке {}", taken.spot.line));
    }
    Some(taken)
}

/// `issuer acme [<address>] {...}`.
pub fn issuer_acme(cx: &mut Cx<'_>, stmt: &Stmt, acme: &mut Acme) {
    match stmt.args().as_slice() {
        [_] => {}
        [_, ca] => acme.ca = Some((*ca).to_owned()),
        _ => stmt.spot.error(cx.diags, "issuer acme: лишние слова после адреса"),
    }
    for line in stmt.body() {
        match (line.name(), line.args().as_slice()) {
            ("dir", [ca]) => acme.ca = Some((*ca).to_owned()),
            ("email", [email]) => acme.email = Some((*email).to_owned()),
            ("profile", [profile]) => acme.profile = Some((*profile).to_owned()),
            ("disable_http_challenge", _) => acme.alpn = true,
            ("disable_tlsalpn_challenge" | "test_dir" | "timeout" | "preferred_chains" | "alt_http_port" | "alt_tlsalpn_port", _) => line.spot.warn(cx.diags, format!("issuer acme: {} не переносится", line.name())),
            _ if acme::setting(cx, acme, line) => {}
            _ => line.spot.error(cx.diags, "issuer acme: такая настройка не переносится"),
        }
    }
}

fn clients(cx: &mut Cx<'_>, stmt: &Stmt) -> Option<String> {
    let mut mode = None;
    let mut files: Vec<String> = Vec::new();
    for sub in stmt.body() {
        let (args, spot) = (sub.args(), &sub.spot);
        match (sub.name(), args.as_slice()) {
            ("mode", ["require_and_verify"]) => mode = Some("required"),
            ("mode", ["verify_if_given"]) => mode = Some("optional"),
            ("mode", [other]) => {
                spot.error(cx.diags, format!("client_auth mode {other}: сертификат, который никто не проверяет, UniProxy не спрашивает"));
                return None;
            }
            ("trusted_ca_cert_file", [file]) => files.push((*file).to_owned()),
            ("trust_pool", ["file", more @ ..]) => {
                files.extend(more.iter().map(|f| (*f).to_owned()));
                files.extend(sub.body().iter().filter(|s| s.name() == "pem_file" || s.name() == "pem_files").flat_map(|s| s.words.iter().skip(1)).map(|w| w.text.clone()));
            }
            (name, _) => {
                spot.error(cx.diags, format!("client_auth: \"{name}\" не переносится, нужен файл с сертификатами CA: trust_pool file <файл>"));
                return None;
            }
        }
    }
    match files.as_slice() {
        [file] => Some(format!("{{ca: {}, verify: {}}}", quote(file), mode.unwrap_or("required"))),
        [] => {
            stmt.spot.error(cx.diags, "client_auth без trust_pool: сертификат, который никто не проверяет, UniProxy не спрашивает");
            None
        }
        _ => {
            stmt.spot.error(cx.diags, "client_auth: переносится один файл CA, сложите сертификаты в него");
            None
        }
    }
}
