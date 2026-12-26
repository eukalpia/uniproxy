//! TLS parameters of a server line: `ssl`, `verify`, `ca-file`, `sni`, `verifyhost`, the versions
//! it may speak, and session reuse. The values go to the TLS settings of the route, which all its
//! TLS servers must share (see routes/backend.rs).

use super::server::{next_value, ServerParams};
use super::Ctx;
use super::tls_lists::Lists;
use super::tls_versions::Versions;
use crate::lexer::Word;
use uniproxy_config::model::Sni;
use uniproxy_rules::LogFmt;

/// TLS settings of one server line, layered over `default-server` like the others.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerTls {
    /// `verifyhost NAME` (`Some(Some(name))`) or `no-verifyhost` (`Some(None)`).
    pub verify_host: Option<Option<String>>,
    /// `ssl-reuse` (true) or `no-ssl-reuse` (false); the default is reuse.
    pub session_reuse: Option<bool>,
    /// `allow-0rtt`.
    pub early_data: Option<bool>,
    /// `tls-tickets` (true) or `no-tls-tickets` (false).
    pub tickets: Option<bool>,
    pub versions: Versions,
    /// `ciphers`, `ciphersuites` and `curves`.
    pub lists: Lists,
    /// `crt`: the certificate for a server that asks for one.
    pub cert: Option<String>,
    /// The key of `cert`, where it is not in the same file.
    pub key: Option<String>,
    /// `crl-file`.
    pub crl: Option<String>,
}

impl ServerTls {
    /// These settings, and those of `ssl-default-server-*` where the line says nothing.
    pub(crate) fn or(&self, defaults: &ServerTls) -> ServerTls {
        ServerTls {
            tickets: self.tickets.or(defaults.tickets),
            versions: self.versions.or(defaults.versions),
            lists: self.lists.or(&defaults.lists),
            ..self.clone()
        }
    }

    /// Whether sessions are resumed. A client of rustls has them by tickets or not at all, so
    /// without tickets it does not.
    pub(crate) fn resumes(&self) -> bool {
        self.session_reuse.unwrap_or(true) && self.tickets.unwrap_or(true)
    }
}

/// Handles the options of a session, on a server line and in `ssl-default-server-options`.
pub(super) fn session_option(tls: &mut ServerTls, who: &str, opt: &str, line: usize, cx: &mut Ctx<'_>) -> bool {
    match opt {
        "tls-tickets" => tls.tickets = Some(true),
        "no-tls-tickets" => {
            cx.diags.warn(line, format!("{who}: no-tls-tickets: клиент rustls не отключает билеты отдельно, поэтому сессии к серверам не возобновляются совсем (как с no-ssl-reuse)"));
            tls.tickets = Some(false);
        }
        // Neither is in TLS 1.3, and rustls has them nowhere.
        "no-renegotiate" | "no-pha" => {}
        "renegotiate" => cx.diags.warn(line, format!("{who}: renegotiate не переносится: на просьбу сервера начать рукопожатие TLS 1.2 заново rustls отвечает отказом (no_renegotiation), соединение продолжается")),
        "pha" => cx.diags.warn(line, format!("{who}: pha не переносится: rustls не предъявляет сертификат после рукопожатия; серверу, который просит его только для части адресов, задайте запрос сертификата при рукопожатии")),
        _ => return false,
    }
    true
}

/// Handles a TLS parameter of a server line. Returns `false` for any other word.
pub(super) fn param(p: &mut ServerParams, opt: &str, args: &[Word], i: &mut usize, line: usize, cx: &mut Ctx<'_>) -> bool {
    if p.tls.versions.option("server", opt, args, i, line, cx)
        || p.tls.lists.option("server", opt, args, i, line, cx)
        || session_option(&mut p.tls, "server", opt, line, cx)
    {
        return true;
    }
    match opt {
        "ssl" => p.ssl = Some(true),
        "no-ssl" => p.ssl = Some(false),
        "verify" => match next_value(args, i).as_deref() {
            Some("none") => p.verify = Some(false),
            Some("required") => p.verify = Some(true),
            _ => cx.diags.error(line, "server: verify должен быть none или required"),
        },
        "ca-file" => match next_value(args, i) {
            Some(w) => p.ca_file = Some(w),
            None => cx.diags.error(line, "server: ca-file без пути"),
        },
        "sni" => {
            let v = next_value(args, i).unwrap_or_default();
            let literal = v.strip_prefix("str(").and_then(|r| r.strip_suffix(')')).filter(|name| valid_host(name));
            let format = format!("%[{v}]");
            match (literal, LogFmt::compile(&format, &cx.acls, false)) {
                (Some(name), _) => p.sni = Some(Sni::Name(name.to_ascii_lowercase())),
                (None, Ok(_)) => p.sni = Some(Sni::Format(format)),
                (None, Err(e)) => cx.diags.error(line, format!("server: sni {v}: {}", e.message)),
            }
        }
        "verifyhost" => match next_value(args, i) {
            Some(name) if valid_host(&name) => p.tls.verify_host = Some(Some(name.to_ascii_lowercase())),
            Some(name) => cx.diags.error(line, format!("server: verifyhost \"{name}\": ожидалось имя DNS или IP, как в сертификате")),
            None => cx.diags.error(line, "server: verifyhost без имени"),
        },
        "no-verifyhost" => p.tls.verify_host = Some(None),
        "ssl-reuse" => p.tls.session_reuse = Some(true),
        "no-ssl-reuse" => p.tls.session_reuse = Some(false),
        "allow-0rtt" => p.tls.early_data = Some(true),
        "sni-auto" => p.sni_auto = Some(true),
        "no-sni-auto" => p.sni_auto = Some(false),
        "crt" => match next_value(args, i) {
            Some(file) => p.tls.cert = Some(file),
            None => cx.diags.error(line, "server: crt без пути"),
        },
        "ktls" => {
            let word = next_value(args, i).unwrap_or_default();
            super::tls_defaults::ktls("server", &word, line, cx);
        }
        "quic-cc-algo" => {
            let _ = next_value(args, i);
            cx.diags.warn(line, "server: quic-cc-algo опущен: это для QUIC к серверам, а UniProxy к серверам по QUIC не ходит");
        }
        "crl-file" => match next_value(args, i) {
            Some(file) => p.tls.crl = Some(file),
            None => cx.diags.error(line, "server: crl-file без пути"),
        },
        _ => return false,
    }
    true
}

/// A host name as `verifyhost` takes it: letters, digits, dots and dashes.
fn valid_host(name: &str) -> bool {
    !name.is_empty() && name.len() <= 253 && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}
