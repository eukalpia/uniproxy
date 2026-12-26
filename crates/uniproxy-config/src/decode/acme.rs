//! ACME settings. The keys `tls.acme_*` name the section `default`; the top-level `acme` block
//! names more sections, with the same keys without the prefix.

use std::path::PathBuf;

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value;

use super::acme_dns::decode_provider;
use super::util::{bool_value, block, fields, get, path_text, required, string_list, text, typed, validate_email};

/// The keys of one section, without the `acme_` prefix (the section `acme.<name>`).
pub(super) const SECTION_KEYS: &[&str] = &[
    "ca",
    "email",
    "eab",
    "profile",
    "key_curve",
    "account_key",
    "challenge",
    "dns_delay",
    "dns_cli",
    "dns_timeout",
    "dns_check",
    "provider_name",
    "vars",
    "dns_provider",
    "reuse_key",
];

const EAB_KEYS: &[&str] = &["key_id_file", "mac_key_file", "mac_alg"];

/// The name of the section that `tls.acme_*` make. A block `acme.default` is refused.
pub(super) const DEFAULT: &str = "default";

/// The ACME keys of `entries`: `prefix` is `acme_` for `tls`, and empty for a section of `acme`.
/// Every missing key has its default; a combination that cannot work is an error at `pos`.
pub(super) fn decode_acme_keys(d: &mut Diags, entries: &[Entry], prefix: &str, pos: Pos) -> Option<AcmeSection> {
    let key = |k: &str| format!("{prefix}{k}");
    let email = match get(entries, &key("email")) {
        Some(e) => Some(typed(d, &e.value, validate_email)?),
        None => None,
    };
    let ca = match get(entries, &key("ca")) {
        Some(e) => Some(typed(d, &e.value, value::parse_acme_ca)?),
        None => None,
    };
    let eab = match get(entries, &key("eab")) {
        Some(e) => Some(decode_eab(d, &e.value, &key("eab"))?),
        None => None,
    };
    let profile = match get(entries, &key("profile")) {
        Some(e) => Some(decode_profile(d, &e.value, &key("profile"))?),
        None => None,
    };
    let key_curve = match get(entries, &key("key_curve")) {
        Some(e) => match text(d, &e.value)? {
            "P-256" => AcmeKeyCurve::P256,
            "P-384" => AcmeKeyCurve::P384,
            other => {
                d.err(e.value.pos, format!("{} \"{other}\": нужен P-256 или P-384", key("key_curve")), None);
                return None;
            }
        },
        None => AcmeKeyCurve::default(),
    };
    let account_key = match get(entries, &key("account_key")) {
        Some(e) => Some(path_text(d, &e.value)?),
        None => None,
    };
    let challenge = match get(entries, &key("challenge")) {
        Some(e) => match text(d, &e.value)? {
            "http-01" => AcmeChallengeType::Http01,
            "dns-01" => AcmeChallengeType::Dns01,
            "tls-alpn-01" => AcmeChallengeType::TlsAlpn01,
            other => {
                d.err(e.value.pos, format!("{} \"{other}\": нужен http-01, dns-01 или tls-alpn-01", key("challenge")), None);
                return None;
            }
        },
        None => AcmeChallengeType::default(),
    };
    let dns_delay = match get(entries, &key("dns_delay")) {
        Some(e) => Some(typed(d, &e.value, value::parse_duration)?),
        None => None,
    };
    let dns_cli = match get(entries, &key("dns_cli")) {
        Some(e) => bool_value(d, &e.value)?,
        None => false,
    };
    let dns_timeout = match get(entries, &key("dns_timeout")) {
        Some(e) => Some(typed(d, &e.value, value::parse_duration)?),
        None => None,
    };
    let dns_check = match get(entries, &key("dns_check")) {
        Some(e) => bool_value(d, &e.value)?,
        None => false,
    };
    let dns_provider = match get(entries, &key("dns_provider")) {
        Some(e) => {
            let provider = decode_provider(d, &e.value, &key("dns_provider"))?;
            if challenge != AcmeChallengeType::Dns01 {
                d.err(e.key_pos, format!("{} задан без {}: dns-01", key("dns_provider"), key("challenge")), None);
                return None;
            }
            if dns_cli {
                d.err(e.key_pos, format!("{} вместе с {}: запись создаёт либо UniProxy, либо оператор", key("dns_provider"), key("dns_cli")), None);
                return None;
            }
            Some(provider)
        }
        None => None,
    };
    let reuse_key = match get(entries, &key("reuse_key")) {
        Some(e) => bool_value(d, &e.value)?,
        None => false,
    };
    match (challenge, dns_delay.is_some() || dns_cli || dns_check) {
        (AcmeChallengeType::Dns01, false) if dns_provider.is_none() => {
            d.err(
                pos,
                format!("{}: dns-01 нужен {} (UniProxy пишет запись сам), {}: true или {}: пауза до проверки записи", key("challenge"), key("dns_provider"), key("dns_cli"), key("dns_delay")),
                None,
            );
            return None;
        }
        (AcmeChallengeType::Http01 | AcmeChallengeType::TlsAlpn01, true) => {
            d.err(pos, format!("{} задан без {}: dns-01", key("dns_delay"), key("challenge")), None);
            return None;
        }
        _ => {}
    }
    let provider_name = free_text(d, entries, &key("provider_name"))?;
    let vars = free_text(d, entries, &key("vars"))?;
    Some(AcmeSection { email, ca, eab, profile, key_curve, account_key, challenge, dns_delay, dns_cli, dns_timeout, dns_check, provider_name, vars, dns_provider, reuse_key })
}

/// A text for the external DNS tool: printed in quotes, so no control characters and no double quote.
fn free_text(d: &mut Diags, entries: &[Entry], key: &str) -> Option<Option<String>> {
    let Some(e) = get(entries, key) else { return Some(None) };
    let t = text(d, &e.value)?;
    if t.len() > 256 || t.chars().any(|c| c.is_control() || c == '"') {
        d.err(e.value.pos, format!("{key}: нужен текст до 256 знаков без управляющих знаков и кавычек"), None);
        return None;
    }
    Some(Some(t.to_string()))
}

/// The top-level `acme` block: one section per name. The name is what a site's `tls: {acme: NAME}`
/// gives, and the directory of its state is named after it, so it is a plain word.
pub(super) fn decode_sections(d: &mut Diags, node: &Node) -> Vec<NamedAcme> {
    let mut sections = Vec::new();
    // The YAML reader has refused a repeated key already.
    for e in block(d, node).unwrap_or_default() {
        if e.key == DEFAULT {
            d.err(e.key_pos, "acme: default — имя для ключей tls.acme_*; задайте их там".to_string(), None);
            continue;
        }
        if !valid_name(&e.key) {
            d.err(e.key_pos, format!("acme: неверное имя секции \"{}\"", e.key), Some("допустимы буквы, цифры, - и _ (до 32 знаков)".into()));
            continue;
        }
        let Some(entries) = fields(d, &e.value, SECTION_KEYS) else { continue };
        if let Some(section) = decode_acme_keys(d, entries, "", e.value.pos) {
            sections.push(NamedAcme { name: e.key.clone(), section });
        }
    }
    sections
}

const CRT_STORE_KEYS: &[&str] = &["alias", "acme", "domains", "ips", "keytype", "bits", "curves", "generate_dummy"];

/// `tls.crt_store`: a list of entries, each with `acme` and the names it covers.
pub(super) fn decode_crt_store(d: &mut Diags, node: &Node) -> Option<Vec<CrtStoreAcme>> {
    let Kind::Seq(items) = &node.kind else {
        d.err(node.pos, "crt_store: нужен список записей".to_string(), None);
        return None;
    };
    let mut out = Vec::new();
    let mut ok = true;
    for item in items {
        match decode_crt_store_entry(d, item) {
            Some(entry) => out.push(entry),
            None => ok = false,
        }
    }
    ok.then_some(out)
}

fn decode_crt_store_entry(d: &mut Diags, node: &Node) -> Option<CrtStoreAcme> {
    let entries = fields(d, node, CRT_STORE_KEYS)?;
    let alias = match get(entries, "alias") {
        Some(e) => {
            let name = text(d, &e.value)?;
            if !valid_name(name) {
                d.err(e.value.pos, format!("crt_store: alias \"{name}\": неверное имя"), Some("допустимы буквы, цифры, - и _ (до 32 знаков)".into()));
                return None;
            }
            Some(name.to_string())
        }
        None => None,
    };
    let section = match get(entries, "acme") {
        Some(e) => text(d, &e.value)?.to_string(),
        None => {
            d.err(node.pos, "crt_store: запись без acme: укажите секцию".to_string(), None);
            return None;
        }
    };
    let mut domains = Vec::new();
    if let Some(e) = get(entries, "domains") {
        for (name, pos) in string_list(d, &e.value, "domains")? {
            let lower = name.to_ascii_lowercase();
            // The first one is also the name of the directory where the certificate is kept.
            if !value::is_host_name(lower.strip_prefix("*.").unwrap_or(&lower)) {
                d.err(pos, format!("crt_store: неверное имя \"{name}\""), Some("допустимы буквы, цифры, дефис и точки; шаблон: \"*.example.com\"".into()));
                return None;
            }
            domains.push(lower);
        }
    }
    let mut ips = Vec::new();
    if let Some(e) = get(entries, "ips") {
        for (text, pos) in string_list(d, &e.value, "ips")? {
            match text.parse::<std::net::IpAddr>() {
                Ok(ip) => ips.push(ip),
                Err(_) => {
                    d.err(pos, format!("crt_store: \"{text}\" не IP-адрес"), None);
                    return None;
                }
            }
        }
    }
    if domains.is_empty() && ips.is_empty() {
        d.err(node.pos, "crt_store: запись без domains и ips: некому выдавать сертификат".to_string(), None);
        return None;
    }
    let generate_dummy = match get(entries, "generate_dummy") {
        Some(e) => bool_value(d, &e.value)?,
        None => false,
    };
    if let Some(e) = get(entries, "keytype") {
        match text(d, &e.value)? {
            "ECDSA" => {}
            "RSA" => {
                d.err(e.value.pos, "crt_store: keytype RSA: ключи RSA здесь не создаются (библиотека ring их не делает)".to_string(), Some("ECDSA, или свой ключ RSA и reuse_key: true в секции acme".into()));
                return None;
            }
            other => {
                d.err(e.value.pos, format!("crt_store: keytype \"{other}\": нужен ECDSA"), None);
                return None;
            }
        }
    }
    if let Some(e) = get(entries, "bits") {
        d.err(e.key_pos, "crt_store: bits задаёт размер ключа RSA, которого нет".to_string(), None);
        return None;
    }
    let key_curve = match get(entries, "curves") {
        Some(e) => match text(d, &e.value)? {
            "P-256" => AcmeKeyCurve::P256,
            "P-384" => AcmeKeyCurve::P384,
            other => {
                d.err(e.value.pos, format!("crt_store: curves \"{other}\": нужен P-256 или P-384"), None);
                return None;
            }
        },
        None => AcmeKeyCurve::default(),
    };
    if !generate_dummy && (get(entries, "keytype").is_some() || get(entries, "curves").is_some()) {
        d.err(node.pos, "crt_store: keytype и curves нужны с generate_dummy: true".to_string(), None);
        return None;
    }
    Some(CrtStoreAcme { alias, section, domains, ips, key_curve, generate_dummy })
}

pub(super) fn valid_name(name: &str) -> bool {
    name.len() <= 32 && name.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The profile name the CA knows: letters, digits, `-` and `_`, at most 64 bytes.
fn decode_profile(d: &mut Diags, node: &Node, key: &str) -> Option<String> {
    let name = text(d, node)?;
    let ok = !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !ok {
        d.err(node.pos, format!("{key} \"{name}\": нужно имя из букв, цифр, - и _ (до 64 знаков)"), None);
        return None;
    }
    Some(name.to_string())
}

/// `eab: {key_id_file, mac_key_file, mac_alg}`.
fn decode_eab(d: &mut Diags, node: &Node, key: &str) -> Option<AcmeEab> {
    let entries = fields(d, node, EAB_KEYS)?;
    let key_id_node = required(d, entries, node.pos, "key_id_file")?;
    let key_id_file: PathBuf = path_text(d, key_id_node)?;
    let mac_key_node = required(d, entries, node.pos, "mac_key_file")?;
    let mac_key_file = path_text(d, mac_key_node)?;
    let mac_alg = match get(entries, "mac_alg") {
        Some(e) => match text(d, &e.value)? {
            "HS256" => AcmeMacAlg::Hs256,
            "HS384" => AcmeMacAlg::Hs384,
            "HS512" => AcmeMacAlg::Hs512,
            other => {
                d.err(e.value.pos, format!("{key}.mac_alg \"{other}\": нужен HS256, HS384 или HS512"), None);
                return None;
            }
        },
        None => AcmeMacAlg::default(),
    };
    Some(AcmeEab { key_id_file, mac_key_file, mac_alg })
}

/// What an entry of `crt_store` with `ips` needs of its section: addresses are not proved by dns-01 (RFC 8738, 7), and
/// Let's Encrypt gives certificates for them only with the profile `shortlived`.
pub(super) fn check_ips(d: &mut Diags, tls_node: &Node, tls: &GlobalTls, acme: &[NamedAcme]) {
    let Kind::Map(entries) = &tls_node.kind else { return };
    let Some(Kind::Seq(items)) = get(entries, "crt_store").map(|e| &e.value.kind) else { return };
    let default = tls.default_acme();
    for (item, entry) in items.iter().zip(&tls.crt_store).filter(|(_, e)| !e.ips.is_empty()) {
        let section = match acme.iter().find(|a| a.name == entry.section) {
            Some(a) => &a.section,
            None if entry.section == DEFAULT => &default,
            None => continue, // said elsewhere
        };
        if section.challenge == AcmeChallengeType::Dns01 {
            d.err(item.pos, format!("crt_store: ips: секция {} проверяет имена через DNS, а адреса так не проверить", entry.section), Some("нужна секция с challenge: http-01 или tls-alpn-01".into()));
        }
        let is_lets_encrypt = section.ca.as_deref().is_none_or(|ca| ca.contains(".letsencrypt.org/"));
        if is_lets_encrypt && section.profile.as_deref() != Some("shortlived") {
            d.err(item.pos, format!("crt_store: ips: Let's Encrypt выдаёт сертификаты на адреса только с профилем shortlived, а у секции {} его нет", entry.section), Some("profile: shortlived (acme_profile в tls)".into()));
        }
    }
}
