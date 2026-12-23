//! The `acme NAME` section (configuration.txt 12.8) as the ACME settings of the global `tls`.
//!
//! UniProxy has one ACME account and one CA, issues HTTP-01 certificates for `tls: auto` sites,
//! and generates ECDSA P-256 keys. Each keyword that would change one of these is an error (or a
//! warning where the default differs only in strength), never a silent no-op.

use crate::diag::Diags;
use crate::sections::{Directive, Kind, Section};

/// What the section gives to the global `tls` block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AcmeOut {
    /// `directory`: `tls.acme_ca`.
    pub directory: Option<String>,
    /// `contact`: `tls.acme_email`.
    pub contact: Option<String>,
}

/// The one ACME section of the file. A second one is an error: the config has one CA.
pub fn build(sections: &[Section], diags: &mut Diags) -> Option<AcmeOut> {
    let mut acme = sections.iter().filter(|s| s.kind == Kind::Acme);
    let section = acme.next()?;
    if let Some(second) = acme.next() {
        diags.error(second.line, "секция acme задана дважды: UniProxy держит один ACME-каталог");
    }
    let mut out = AcmeOut::default();
    let mut seen_directory = false;
    let mut seen_keytype = false;
    for d in &section.body {
        keyword(&mut out, d, &mut seen_directory, &mut seen_keytype, diags);
    }
    if out.directory.is_none() {
        diags.error(section.line, "acme: нужен directory (у HAProxy адреса по умолчанию нет)");
    } else if !seen_keytype {
        diags.warn(
            section.line,
            "acme: HAProxy выпускает ключи ECDSA P-384 по умолчанию, UniProxy — ECDSA P-256",
        );
    }
    Some(out)
}

fn keyword(out: &mut AcmeOut, d: &Directive, seen_directory: &mut bool, seen_keytype: &mut bool, diags: &mut Diags) {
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
        ("challenge", ["http-01"]) => {}
        ("challenge", [other]) => diags.error(
            d.line,
            format!("challenge {other} не переносится: UniProxy проверяет домены только по HTTP-01"),
        ),
        ("keytype", [kind]) => {
            *seen_keytype = true;
            if !kind.eq_ignore_ascii_case("ECDSA") {
                diags.error(d.line, format!("keytype {kind} не переносится: UniProxy выпускает ECDSA P-256"));
            }
        }
        ("curves", [curve]) => {
            *seen_keytype = true;
            if !matches!(*curve, "P-256" | "prime256v1" | "secp256r1") {
                diags.error(d.line, format!("curves {curve} не переносится: UniProxy выпускает ECDSA P-256"));
            }
        }
        ("reuse-key", ["off"]) => {}
        ("reuse-key", [_]) => diags.error(d.line, "reuse-key on не переносится: UniProxy берёт новый ключ при каждом выпуске"),
        ("bits", _) => diags.error(d.line, "bits не переносится: UniProxy выпускает ECDSA P-256, а не RSA"),
        ("account-key", _) => diags.error(
            d.line,
            "account-key не переносится: ключ аккаунта UniProxy лежит в каталоге хранилища tls.storage",
        ),
        (
            "map" | "profile" | "provider-name" | "dns-delay" | "dns-timeout" | "challenge-ready" | "acme-vars" | "eab-key-id"
            | "eab-mac-key" | "eab-mac-alg",
            _,
        ) => diags.error(d.line, format!("{key} не переносится: UniProxy не делает этой части ACME")),
        _ => diags.error(d.line, format!("acme: директива \"{key}\" не поддерживается или задана неверно")),
    }
}
