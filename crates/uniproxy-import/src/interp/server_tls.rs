//! TLS parameters of a server line: `ssl`, `verify`, `ca-file`, `sni`, `verifyhost`, the versions
//! it may speak, and session reuse. The values go to the TLS settings of the route, which all its
//! TLS servers must share (see routes/backend.rs).

use super::server::{next_value, ServerParams};
use super::Ctx;
use crate::lexer::Word;

/// Which TLS versions UniProxy may speak to a server. TLS 1.0 and 1.1 and SSLv3 are not spoken at
/// all, so only the two flags matter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Versions {
    pub tls12: bool,
    pub tls13: bool,
}

impl Versions {
    /// The versions a server has without any `force-` or `no-` setting.
    pub const BOTH: Versions = Versions { tls12: true, tls13: true };
}

/// TLS settings of one server line, layered over `default-server` like the others.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerTls {
    /// `verifyhost NAME` (`Some(Some(name))`) or `no-verifyhost` (`Some(None)`).
    pub verify_host: Option<Option<String>>,
    /// `ssl-reuse` (true) or `no-ssl-reuse` (false); the default is reuse.
    pub session_reuse: Option<bool>,
    /// From `force-tlsv12`, `force-tlsv13`, `no-tlsv12` and `no-tlsv13`.
    pub versions: Option<Versions>,
}

/// Handles a TLS parameter of a server line. Returns `false` for any other word.
pub(super) fn param(p: &mut ServerParams, opt: &str, args: &[Word], i: &mut usize, line: usize, cx: &mut Ctx<'_>) -> bool {
    match opt {
        "ssl" => p.ssl = Some(true),
        "no-ssl" => p.ssl = Some(false),
        "verify" => match next_value(args, i).as_deref() {
            Some("none") => p.verify = Some(false),
            Some("required") => p.verify = Some(true),
            _ => cx.diags.error(line, "server: verify должен быть none или required"),
        },
        "ca-file" => match next_value(args, i) {
            Some(w) if w == "@system-ca" => {} // our default roots
            Some(w) => p.ca_file = Some(w),
            None => cx.diags.error(line, "server: ca-file без пути"),
        },
        "sni" => {
            let v = next_value(args, i).unwrap_or_default();
            match v.strip_prefix("str(").and_then(|r| r.strip_suffix(')')) {
                Some(name) => p.sni = Some(name.to_string()),
                None => cx.diags.error(line, format!("server: sni \"{v}\" не переносится: только sni str(<имя>); имя из адреса используется и так")),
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
        "force-tlsv12" => p.tls.versions = Some(Versions { tls12: true, tls13: false }),
        "force-tlsv13" => p.tls.versions = Some(Versions { tls12: false, tls13: true }),
        "no-tlsv12" => p.tls.versions = Some(Versions { tls12: false, ..p.tls.versions.unwrap_or(Versions::BOTH) }),
        "no-tlsv13" => p.tls.versions = Some(Versions { tls13: false, ..p.tls.versions.unwrap_or(Versions::BOTH) }),
        // UniProxy never speaks these, so turning them off changes nothing.
        "no-sslv3" | "no-tlsv10" | "no-tlsv11" => {}
        "force-sslv3" | "force-tlsv10" | "force-tlsv11" => cx.diags.error(
            line,
            format!("server: параметр \"{opt}\" не переносится: UniProxy не говорит по SSLv3, TLS 1.0 и TLS 1.1 (только TLS 1.2 и 1.3)"),
        ),
        "no-sni-auto" => {} // the SNI is the address's host name; it never comes from the Host header
        "sni-auto" => cx.diags.error(
            line,
            "server: параметр \"sni-auto\" не переносится: SNI берётся из адреса сервера, а не из заголовка Host; задайте sni str(<имя>)",
        ),
        "ciphers" | "crt" => {
            let _ = next_value(args, i);
            cx.diags.error(
                line,
                format!("server: параметр \"{opt}\" (TLS к бэкенду) не переносится: клиентские сертификаты и шифры бэкендов пока не настраиваются"),
            );
        }
        "tls-tickets" | "no-tls-tickets" => cx.diags.error(
            line,
            format!("server: параметр \"{opt}\" не переносится: клиент rustls не отключает билеты по одному серверу, только возобновление целиком (ssl-reuse)"),
        ),
        "send-proxy-v2-ssl" | "send-proxy-v2-ssl-cn" => cx.diags.error(
            line,
            format!("server: параметр \"{opt}\" не переносится: TLV SSL в заголовке PROXY v2 пока не отправляются"),
        ),
        _ => return false,
    }
    true
}

/// A host name as `verifyhost` takes it: letters, digits, dots and dashes.
fn valid_host(name: &str) -> bool {
    !name.is_empty() && name.len() <= 253 && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}
