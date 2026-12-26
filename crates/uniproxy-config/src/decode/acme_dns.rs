//! `dns_provider` of the ACME sections and of the sites, and `tls.on_demand`.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Entry, Node};
use crate::value;

use super::util::{fields, get, parse_count, path_text, required, text, typed};

const KINDS: &[&str] = &["cloudflare", "rfc2136", "acme_dns", "webhook"];
const ON_DEMAND_KEYS: &[&str] = &["ask", "at_once", "per_hour", "names", "wait", "refused", "unused"];

/// `{cloudflare: {...}}` and the like: exactly one of them.
pub(super) fn decode_provider(d: &mut Diags, node: &Node, key: &str) -> Option<DnsProvider> {
    let entries = fields(d, node, KINDS)?;
    let [one] = entries else {
        d.err(node.pos, format!("{key}: нужен ровно один провайдер"), Some("cloudflare, rfc2136, acme_dns или webhook; например: cloudflare: { token: env:CF_TOKEN }".into()));
        return None;
    };
    match one.key.as_str() {
        "cloudflare" => decode_cloudflare(d, &one.value),
        "rfc2136" => decode_rfc2136(d, &one.value),
        "acme_dns" => {
            let entries = fields(d, &one.value, &["url", "accounts", "ca"])?;
            let url = required(d, entries, one.value.pos, "url").and_then(|n| decode_url(d, n, "url", false));
            let accounts = secret(d, entries, one.value.pos, "accounts");
            Some(DnsProvider::AcmeDns { url: url?, accounts: accounts?, ca: decode_ca(d, entries)? })
        }
        _ => decode_webhook(d, &one.value),
    }
}

fn decode_cloudflare(d: &mut Diags, node: &Node) -> Option<DnsProvider> {
    let entries = fields(d, node, &["token", "zone_id"])?;
    let token = secret(d, entries, node.pos, "token");
    let zone_id = match get(entries, "zone_id") {
        Some(e) => {
            let id = text(d, &e.value)?;
            if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                d.err(e.value.pos, format!("cloudflare: zone_id \"{id}\": нужны 32 шестнадцатеричные цифры"), Some("Zone ID на странице Overview домена".into()));
                return None;
            }
            Some(id.to_owned())
        }
        None => None,
    };
    Some(DnsProvider::Cloudflare { token: token?, zone_id })
}

fn decode_rfc2136(d: &mut Diags, node: &Node) -> Option<DnsProvider> {
    let entries = fields(d, node, &["server", "key", "secret", "algorithm", "zone"])?;
    let server = required(d, entries, node.pos, "server").and_then(|n| {
        let t = text(d, n)?;
        let server = t.parse::<SocketAddr>().ok().or_else(|| t.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53))).filter(|a| a.port() != 0);
        if server.is_none() {
            d.err(n.pos, format!("rfc2136: server \"{t}\": нужен адрес IP или IP:порт"), Some("например: 10.0.0.53 или \"[2001:db8::53]:53\"".into()));
        }
        server
    });
    let key = required(d, entries, node.pos, "key").and_then(|n| dns_name(d, n, "key"));
    let secret = secret(d, entries, node.pos, "secret");
    let algorithm = match get(entries, "algorithm") {
        Some(e) => match text(d, &e.value)? {
            "hmac-sha256" => TsigAlgorithm::HmacSha256,
            "hmac-sha384" => TsigAlgorithm::HmacSha384,
            "hmac-sha512" => TsigAlgorithm::HmacSha512,
            other => {
                d.err(e.value.pos, format!("rfc2136: algorithm \"{other}\": нужен hmac-sha256, hmac-sha384 или hmac-sha512"), None);
                return None;
            }
        },
        None => TsigAlgorithm::default(),
    };
    let zone = match get(entries, "zone") {
        Some(e) => Some(dns_name(d, &e.value, "zone")?),
        None => None,
    };
    Some(DnsProvider::Rfc2136 { server: server?, key: key?, secret: secret?, algorithm, zone })
}

fn decode_webhook(d: &mut Diags, node: &Node) -> Option<DnsProvider> {
    let entries = fields(d, node, &["url", "token", "user", "password", "ca"])?;
    let url = required(d, entries, node.pos, "url").and_then(|n| decode_url(d, n, "url", false));
    let auth = match (get(entries, "token"), get(entries, "user"), get(entries, "password")) {
        (None, None, None) => Some(WebhookAuth::None),
        (Some(_), None, None) => secret(d, entries, node.pos, "token").map(WebhookAuth::Token),
        (None, Some(e), Some(_)) => {
            let user = text(d, &e.value)?;
            if user.is_empty() || user.contains(':') || user.chars().any(char::is_control) {
                d.err(e.value.pos, "webhook: user: имя без двоеточия и управляющих знаков", None);
                return None;
            }
            let user = user.to_owned();
            secret(d, entries, node.pos, "password").map(|password| WebhookAuth::Password { user, password })
        }
        _ => {
            d.err(node.pos, "webhook: нужен token, или user вместе с password, или ничего из них", None);
            None
        }
    };
    Some(DnsProvider::Webhook { url: url?, auth: auth?, ca: decode_ca(d, entries)? })
}

/// `None`: an error.
fn decode_ca(d: &mut Diags, entries: &[Entry]) -> Option<Option<PathBuf>> {
    match get(entries, "ca") {
        Some(e) => path_text(d, &e.value).map(Some),
        None => Some(None),
    }
}

fn dns_name(d: &mut Diags, node: &Node, key: &str) -> Option<String> {
    let name = text(d, node)?;
    let plain = name.strip_suffix('.').unwrap_or(name);
    let is_label = |l: &str| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if plain.len() > 253 || !plain.split('.').all(is_label) {
        d.err(node.pos, format!("rfc2136: {key} \"{name}\": нужно имя DNS"), None);
        return None;
    }
    Some(plain.to_ascii_lowercase())
}

/// The key `key`, which is required: `env:NAME` or `file:PATH`. A text of its own is refused, for a configuration is
/// shown to many; the message does not repeat it.
fn secret(d: &mut Diags, entries: &[Entry], parent: Pos, key: &str) -> Option<SecretRef> {
    let node = required(d, entries, parent, key)?;
    let raw = text(d, node)?;
    if let Some(path) = raw.strip_prefix("file:") {
        if path.is_empty() || path.chars().any(char::is_control) {
            d.err(node.pos, format!("{key}: после file: нужен путь к файлу"), None);
            return None;
        }
        return Some(SecretRef::File(path.into()));
    }
    let Some(name) = raw.strip_prefix("env:") else {
        d.err(node.pos, format!("{key}: секрет в самом конфиге не пишут"), Some("env:ИМЯ (переменная окружения) или file:ПУТЬ (файл с ним)".into()));
        return None;
    };
    match std::env::var(name) {
        Ok(value) if !value.is_empty() => Some(SecretRef::Env { name: name.to_owned(), value: Secret(value) }),
        _ => {
            d.err(node.pos, format!("{key}: переменная окружения {name} не задана"), None);
            None
        }
    }
}

/// An address over HTTP. `plain`: also without TLS, wherever it is; else only on this machine, for a secret goes there.
fn decode_url(d: &mut Diags, node: &Node, key: &str, plain: bool) -> Option<String> {
    let url = text(d, node)?;
    // (There may be a password in it, or a key behind the question mark.)
    let shown = if url.contains('@') { "..." } else { url.split('?').next().unwrap_or_default() };
    let (secure, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(rest), _) => (true, rest),
        (None, Some(rest)) => (false, rest),
        _ => (false, ""),
    };
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') || !url.bytes().all(|b| b.is_ascii_graphic() && b != b'#') {
        d.err(node.pos, format!("{key} \"{shown}\": нужен адрес https:// или http://, без имени и пароля"), None);
        return None;
    }
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => authority.split(':').next().unwrap_or_default(),
    };
    let is_local = host.eq_ignore_ascii_case("localhost") || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if !secure && !plain && !is_local {
        d.err(node.pos, format!("{key} \"{shown}\": туда уходит секрет, поэтому нужен https://"), Some("http:// годится только для этой машины: localhost, 127.0.0.1, [::1]".into()));
        return None;
    }
    Some(url.to_owned())
}

/// `tls.on_demand`.
pub(super) fn decode_on_demand(d: &mut Diags, node: &Node) -> Option<OnDemand> {
    let entries = fields(d, node, ON_DEMAND_KEYS)?;
    let Some(ask) = get(entries, "ask") else {
        d.err(
            node.pos,
            "on_demand: нужен ask: без него сертификат получал бы любой, кто направит сюда своё имя, и лимиты центра кончились бы",
            Some("ask: http://127.0.0.1:5555/check — ваш сервис отвечает 200 на GET ...?domain=<имя>, если имя ваше".into()),
        );
        return None;
    };
    let mut o = OnDemand::new(decode_url(d, &ask.value, "ask", true)?);
    let mut number = |key: &str, slot: &mut u32, most: u64| -> Option<()> {
        let Some(e) = get(entries, key) else { return Some(()) };
        let n = typed(d, &e.value, parse_count)?;
        match u32::try_from(n) {
            Ok(n) if (1..=most).contains(&u64::from(n)) => *slot = n,
            _ => {
                d.err(e.value.pos, format!("on_demand: {key}: от 1 до {most}"), None);
                return None;
            }
        }
        Some(())
    };
    number("at_once", &mut o.at_once, 100)?;
    number("per_hour", &mut o.per_hour, 1_000_000)?;
    number("names", &mut o.names, 1_000_000)?;
    for (key, slot, least, most) in [
        ("wait", &mut o.wait, 1, 600),
        ("refused", &mut o.refused, 1, 24 * 3600),
        ("unused", &mut o.unused, 24 * 3600, 10_000 * 3600),
    ] {
        let Some(e) = get(entries, key) else { continue };
        *slot = typed(d, &e.value, value::parse_duration)?;
        if !(least..=most).contains(&slot.as_secs()) {
            d.err(e.value.pos, format!("on_demand: {key}: от {} до {}", seconds(least), seconds(most)), None);
            return None;
        }
    }
    Some(o)
}

fn seconds(n: u64) -> String {
    if n.is_multiple_of(3600) { format!("{}h", n / 3600) } else { format!("{n}s") }
}
