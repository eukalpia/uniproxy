//! An account with a certificate authority, and how names are proved there.

use uniproxy_import_base::text::{format_ms, quote};

use crate::dns;
use crate::duration::millis;
use crate::flow::Cx;
use crate::secret;
use crate::tree::{Spot, Stmt, Word};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Acme {
    pub email: Option<String>,
    pub ca: Option<String>,
    pub profile: Option<String>,
    pub curve: Option<&'static str>,
    /// The value of `dns_provider`: names are proved by a record then, whatever else is said.
    pub dns: Option<String>,
    /// In milliseconds.
    pub delay: Option<u64>,
    pub timeout: Option<u64>,
    /// The value of `eab`.
    pub eab: Option<String>,
    pub reuse_key: bool,
    /// Nobody is to ask over HTTP.
    pub alpn: bool,
}

impl Acme {
    /// The keys of a section; in the block `tls` they have `acme_` in front. `has_http`: there is a port 80 for the
    /// authority to ask at.
    pub fn keys(&self, has_http: bool) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        out.extend(self.ca.iter().map(|ca| ("ca", quote(ca))));
        out.extend(self.email.iter().map(|email| ("email", quote(email))));
        out.extend(self.profile.iter().map(|profile| ("profile", quote(profile))));
        out.extend(self.curve.map(|curve| ("key_curve", curve.to_owned())));
        out.extend(self.eab.iter().map(|eab| ("eab", eab.clone())));
        out.extend(self.reuse_key.then(|| ("reuse_key", "true".to_owned())));
        if let Some(provider) = &self.dns {
            out.push(("challenge", "dns-01".into()));
            out.push(("dns_provider", provider.clone()));
            out.extend(self.delay.map(|ms| ("dns_delay", quote(&format_ms(ms)))));
            out.extend(self.timeout.map(|ms| ("dns_timeout", quote(&format_ms(ms)))));
        } else if self.alpn || !has_http {
            out.push(("challenge", "tls-alpn-01".into()));
        }
        out
    }

    /// The same account for an address, which no record of the DNS proves.
    pub fn of_address(&self) -> Acme {
        let is_lets_encrypt = self.ca.as_ref().is_none_or(|ca| ca.contains("letsencrypt.org"));
        let profile = self.profile.clone().or_else(|| is_lets_encrypt.then(|| "shortlived".to_owned()));
        Acme { profile, dns: None, delay: None, timeout: None, ..self.clone() }
    }
}

/// A setting that `tls` and `issuer acme` both have. `false`: it is none of them.
pub fn setting(cx: &mut Cx<'_>, acme: &mut Acme, stmt: &Stmt) -> bool {
    let (args, spot) = (stmt.args(), &stmt.spot);
    match (stmt.name(), args.as_slice()) {
        ("dns", _) => {
            if let Some(provider) = dns::provider(cx, stmt) {
                acme.dns = Some(provider);
            }
        }
        ("propagation_delay", [t]) => match millis(t) {
            Some(ms) => acme.delay = Some(ms).filter(|ms| *ms > 0),
            None => spot.error(cx.diags, format!("propagation_delay: длительность \"{t}\"")),
        },
        ("propagation_timeout", ["-1"]) => spot.warn(cx.diags, "propagation_timeout -1 не переносится: UniProxy просит проверку, только когда запись видна на серверах зоны"),
        ("propagation_timeout", [t]) => match millis(t).filter(|ms| *ms > 0) {
            Some(ms) => acme.timeout = Some(ms),
            None => spot.error(cx.diags, format!("propagation_timeout: длительность \"{t}\"")),
        },
        ("resolvers", _) => spot.warn(cx.diags, "resolvers не переносится: запись проверяется у серверов самой зоны, а если до них не достучаться — у dns.servers"),
        ("dns_ttl", _) => spot.warn(cx.diags, "dns_ttl не переносится: срок записи UniProxy выбирает сам"),
        // The authority follows the alias in the DNS, and so does UniProxy.
        ("dns_challenge_override_domain", [_]) => {}
        ("eab", _) => match stmt.words.as_slice() {
            [_, id, key] => acme.eab = eab(cx, (id, spot), (key, spot)).or(acme.eab.take()),
            _ => spot.error(cx.diags, "eab: нужны номер ключа и сам ключ"),
        },
        ("ca_root" | "trusted_roots", _) => own_root(cx, spot),
        _ => return false,
    }
    true
}

/// The global `acme_eab {key_id, mac_key}`.
pub fn common_eab(cx: &mut Cx<'_>, stmt: &Stmt) -> Option<String> {
    let of = |key: &str| {
        stmt.body().iter().find(|sub| sub.name() == key).and_then(|sub| match sub.words.as_slice() {
            [_, value] => Some((value, &sub.spot)),
            _ => None,
        })
    };
    match (of("key_id"), of("mac_key")) {
        (Some(id), Some(key)) => eab(cx, id, key),
        _ => {
            stmt.spot.error(cx.diags, format!("{}: нужны key_id и mac_key", stmt.name()));
            None
        }
    }
}

fn eab(cx: &mut Cx<'_>, id: (&Word, &Spot), key: (&Word, &Spot)) -> Option<String> {
    let id = secret::file(cx, id.0, "eab: номер ключа", ("eab", "key_id"), id.1)?;
    let key = secret::file(cx, key.0, "eab: ключ", ("eab", "mac_key"), key.1)?;
    Some(format!("{{key_id_file: {id}, mac_key_file: {key}}}"))
}

/// The root of an authority of one's own.
pub fn own_root(cx: &mut Cx<'_>, spot: &Spot) {
    spot.warn(cx.diags, "корень своего центра сертификации в YAML не задаётся: запускайте UniProxy с переменной UNIPROXY_ACME_CA_ROOT=<файл PEM>, один на все центры. Без неё сертификаты не выпустятся");
}
