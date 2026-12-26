//! The `acme NAME` sections (configuration.txt 12.8) as ACME sections of UniProxy: `acme: {NAME: ...}`,
//! or, for one section that no `crt-store` entry names, the keys of `tls`.
//!
//! UniProxy issues ECDSA keys. Each keyword that would change that is an error (or a warning where
//! the default differs only in strength), never a silent no-op.

use std::collections::HashMap;

use uniproxy_config::model::TlsMode;

use crate::certstore::valid_section;
use crate::diag::Diags;
use crate::routes::Built;
use crate::sections::{Directive, Kind, Section};
use crate::time::in_seconds;

/// One `acme NAME` section, with the line it starts at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    pub name: String,
    pub out: AcmeOut,
    pub line: usize,
}

/// What a section gives to the ACME settings (`tls.acme_*` or `acme.NAME`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AcmeOut {
    /// `directory`: `tls.acme_ca`.
    pub directory: Option<String>,
    /// `contact`: `tls.acme_email`.
    pub contact: Option<String>,
    /// `eab-key-id`: the file of the key id, `tls.acme_eab.key_id_file`.
    pub eab_key_id_file: Option<String>,
    /// `eab-mac-key`: the file of the MAC key, `tls.acme_eab.mac_key_file`.
    pub eab_mac_key_file: Option<String>,
    /// `eab-mac-alg`: `tls.acme_eab.mac_alg`, HS256 when not given.
    pub eab_mac_alg: Option<String>,
    /// `profile`: `tls.acme_profile`.
    pub profile: Option<String>,
    /// `keytype ECDSA` with `curves`: `tls.acme_key_curve`, P-384 when not given (as in HAProxy).
    pub key_curve: Option<&'static str>,
    /// `account-key`: `tls.acme_account_key`.
    pub account_key: Option<String>,
    /// `challenge dns-01`: `tls.acme_challenge`.
    pub dns01: bool,
    /// `challenge tls-alpn-01`: `tls.acme_challenge`.
    pub alpn01: bool,
    /// `challenge-ready delay` with `dns-delay`: `tls.acme_dns_delay`, 30s by default.
    pub dns_delay: Option<String>,
    /// `challenge-ready delay` was given.
    pub ready_delay: bool,
    /// `challenge-ready cli` was given: `tls.acme_dns_cli`.
    pub ready_cli: bool,
    /// `challenge-ready dns` was given: `dns_check` of the section.
    pub ready_dns: bool,
    /// `dns-timeout`, as written, and the value carried: `tls.acme_dns_timeout`.
    pub dns_timeout_text: Option<String>,
    pub dns_timeout: Option<String>,
    /// `dns-delay`, as written.
    pub dns_delay_text: Option<String>,
    /// `provider-name`: `provider_name` of the section (`tls.acme_provider_name`).
    pub provider_name: Option<String>,
    /// `acme-vars`: `vars` of the section (`tls.acme_vars`).
    pub vars: Option<String>,
    /// `reuse-key on`: `reuse_key` of the section (`tls.acme_reuse_key`).
    pub reuse_key: bool,
}

/// The `acme NAME` sections of the file. A section needs a name (HAProxy requires one), and a
/// name is given once.
pub fn build(sections: &[Section], diags: &mut Diags) -> Vec<Named> {
    let mut named: Vec<Named> = Vec::new();
    for section in sections.iter().filter(|s| s.kind == Kind::Acme) {
        let Some(name) = section.name.clone() else {
            diags.error(section.line, "секция acme без имени: нужно acme NAME");
            continue;
        };
        if named.iter().any(|n| n.name == name) {
            diags.error(section.line, format!("секция acme {name} задана дважды"));
            continue;
        }
        if let Some(out) = section_out(section, diags) {
            named.push(Named { name, out, line: section.line });
        }
    }
    named
}

/// One section stays in the keys of `tls` when no crt-store entry names it and it is the only one.
pub fn is_in_tls(built: &Built) -> bool {
    built.acme.len() == 1 && !built.crt_store.iter().any(|e| e.section == built.acme[0].name)
}

/// What UniProxy has of the sections: names that are plain words, and one section for one host.
pub fn check(built: &Built, diags: &mut Diags) {
    // (A section that keeps its name is a directory of UniProxy, and `default` is that of `tls`.)
    for n in built.acme.iter().filter(|_| !is_in_tls(built)).filter(|n| n.name == "default" || !valid_section(&n.name)) {
        diags.error(n.line, format!("секция acme {}: в UniProxy имя секции — до 32 букв, цифр, - и _, и не default: переименуйте её", n.name));
    }
    let mut taken: HashMap<&str, &str> = HashMap::new();
    for s in &built.sites {
        if let TlsMode::Auto { section } = &s.tls
            && let Some(other) = taken.insert(&s.host, section).filter(|other| other != section)
        {
            let line = built.crt_store.iter().find(|e| e.section == *section || e.section == other).map_or(0, |e| e.line);
            diags.error(line, format!("хост {} есть у двух фронтендов с разными сертификатами ({other} и {section}): UniProxy получает сертификат хоста один раз", s.host));
        }
    }
    let mut stored: HashMap<&str, usize> = HashMap::new();
    for e in &built.crt_store {
        for name in &e.domains {
            if let Some(first) = stored.insert(name, e.line) {
                diags.error(e.line, format!("имя {name} уже есть в domains: строка {first}"));
            } else if taken.get(name.as_str()).is_some_and(|section| *section != e.section) {
                diags.error(e.line, format!("имя {name}: у сайта с этим именем другой сертификат, а UniProxy получает его один раз"));
            }
        }
    }
}

fn section_out(section: &Section, diags: &mut Diags) -> Option<AcmeOut> {
    let mut out = AcmeOut { key_curve: Some("P-384"), ..AcmeOut::default() };
    let mut seen_directory = false;
    for d in &section.body {
        keyword(&mut out, d, &mut seen_directory, diags);
    }
    if out.directory.is_none() {
        diags.error(section.line, "acme: нужен directory (у HAProxy адреса по умолчанию нет)");
    }
    if out.eab_key_id_file.is_some() != out.eab_mac_key_file.is_some() {
        diags.error(section.line, "acme: eab-key-id и eab-mac-key нужны вместе");
    }
    if out.dns01 {
        if !out.ready_delay && !out.ready_cli && !out.ready_dns {
            diags.error(
                section.line,
                "acme: challenge dns-01 нужен challenge-ready cli или delay: без них UniProxy не знает, когда проверять запись",
            );
        }
        if out.ready_delay {
            let text = out.dns_delay_text.clone().unwrap_or_else(|| "30s".to_string());
            match uniproxy_config::value::parse_duration(&text) {
                Ok(_) => out.dns_delay = Some(text),
                Err(_) => diags.error(section.line, format!("acme: dns-delay \"{text}\": нужна длительность, например 30s")),
            }
        }
        if let Some(text) = out.dns_timeout_text.clone() {
            match uniproxy_config::value::parse_duration(&text) {
                Ok(_) => out.dns_timeout = Some(text),
                Err(_) => diags.error(section.line, format!("acme: dns-timeout \"{text}\": нужна длительность, например 10m")),
            }
        }
    } else if out.ready_delay || out.ready_cli || out.ready_dns || out.dns_delay_text.is_some() || out.dns_timeout_text.is_some() {
        diags.error(section.line, "acme: challenge-ready, dns-delay и dns-timeout нужны только с challenge dns-01");
    }
    Some(out)
}

fn keyword(out: &mut AcmeOut, d: &Directive, seen_directory: &mut bool, diags: &mut Diags) {
    let words: Vec<&str> = d.words.iter().map(|w| w.text.as_str()).collect();
    let (key, args) = match words.split_first() {
        Some((k, a)) => (*k, a),
        None => return,
    };
    match (key, args) {
        ("directory", [url]) => {
            if *seen_directory {
                diags.error(d.line, "directory задан дважды");
            } else if !url.starts_with("https://") || url.len() <= "https://".len() || url.contains(char::is_whitespace) {
                diags.error(d.line, format!("directory \"{url}\": нужен https://-адрес каталога"));
            } else {
                *seen_directory = true;
                out.directory = Some(url.to_string());
            }
        }
        ("contact", [addr]) => {
            if out.contact.is_some() {
                diags.error(d.line, "UniProxy держит одну почту аккаунта: второй contact не переносится");
                return;
            }
            let mail = addr.strip_prefix("mailto:").unwrap_or(addr);
            if mail.contains('@') && !mail.contains(char::is_whitespace) && !mail.starts_with('@') && !mail.ends_with('@') {
                out.contact = Some(mail.to_string());
            } else {
                diags.error(d.line, format!("contact \"{addr}\": нужна почта, например mailto:ops@example.com"));
            }
        }
        ("challenge", ["http-01"]) => (out.dns01, out.alpn01) = (false, false),
        ("challenge", ["dns-01"]) => (out.dns01, out.alpn01) = (true, false),
        ("challenge", ["tls-alpn-01"]) => (out.dns01, out.alpn01) = (false, true),
        ("challenge-ready", [list]) => {
            for item in list.split(',') {
                match item {
                    "delay" => out.ready_delay = true,
                    "cli" => out.ready_cli = true,
                    "dns" => out.ready_dns = true,
                    other => diags.error(d.line, format!("challenge-ready {other} не переносится")),
                }
            }
        }
        ("dns-delay", [time]) => out.dns_delay_text = Some(in_seconds(time).into_owned()),
        ("dns-timeout", [time]) => out.dns_timeout_text = Some(in_seconds(time).into_owned()),
        ("challenge", [other]) => diags.error(
            d.line,
            format!("challenge {other} не переносится: UniProxy умеет http-01, dns-01 и tls-alpn-01"),
        ),
        ("keytype", [kind]) => {
            if !kind.eq_ignore_ascii_case("ECDSA") {
                diags.error(d.line, format!("keytype {kind} не переносится: UniProxy создаёт только ключи ECDSA (его библиотека ring не умеет создавать RSA). Свой ключ RSA он возьмёт с reuse-key on: положите его как key.pem сертификата"));
            }
        }
        ("curves", [curve]) => {
            out.key_curve = match *curve {
                "P-256" | "prime256v1" | "secp256r1" => Some("P-256"),
                "P-384" | "secp384r1" => Some("P-384"),
                other => {
                    diags.error(d.line, format!("curves {other} не переносится: UniProxy выпускает ECDSA P-256 или P-384"));
                    None
                }
            };
        }
        ("reuse-key", [value @ ("on" | "off")]) => out.reuse_key = *value == "on",
        ("bits", _) => diags.error(d.line, "bits не переносится: ключи RSA UniProxy не создаёт (его библиотека ring этого не умеет)"),
        ("account-key", [path]) => {
            if out.account_key.is_some() {
                diags.error(d.line, "account-key задан дважды");
            } else {
                out.account_key = Some(path.to_string());
            }
        }
        ("profile", [name]) => {
            if out.profile.is_some() {
                diags.error(d.line, "profile задан дважды");
            } else {
                out.profile = Some(name.to_string());
            }
        }
        ("map", _) => diags.warn(d.line, "map не переносится и не нужен: UniProxy отвечает на HTTP-01 сам"),
        ("eab-key-id", [path]) => {
            if out.eab_key_id_file.is_some() {
                diags.error(d.line, "eab-key-id задан дважды");
            } else {
                out.eab_key_id_file = Some(path.to_string());
            }
        }
        ("eab-mac-key", [path]) => {
            if out.eab_mac_key_file.is_some() {
                diags.error(d.line, "eab-mac-key задан дважды");
            } else {
                out.eab_mac_key_file = Some(path.to_string());
            }
        }
        ("eab-mac-alg", [alg @ ("HS256" | "HS384" | "HS512")]) => out.eab_mac_alg = Some(alg.to_string()),
        ("eab-mac-alg", [other]) => diags.error(d.line, format!("eab-mac-alg {other}: нужен HS256, HS384 или HS512")),
        ("provider-name", [_]) | ("acme-vars", [_, ..]) => {
            let text = args.join(" ");
            let slot = if key == "provider-name" { &mut out.provider_name } else { &mut out.vars };
            if slot.is_some() {
                diags.error(d.line, format!("{key} задан дважды"));
            } else if text.len() > 256 || text.chars().any(|c| c.is_control() || c == '"') {
                diags.error(d.line, format!("{key}: нужен текст до 256 знаков без кавычек и управляющих знаков"));
            } else {
                *slot = Some(text);
            }
        }
        _ => diags.error(d.line, format!("acme: директива \"{key}\" не поддерживается или задана неверно")),
    }
}
