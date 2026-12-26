//! The `ssl-default-bind-*` and `ssl-default-server-*` lines of the global section: the TLS
//! settings of every `bind ... ssl` and `server ... ssl` that says nothing of its own.

use super::Ctx;
use super::bind_opts::{self, BindExtra};
use super::server_tls::{self, ServerTls};
use super::tls_lists::Lists;
use crate::lexer::Word;
use uniproxy_config::model::TlsPolicy;

const BIND: &str = "ssl-default-bind-";
const SERVER: &str = "ssl-default-server-";

/// The words of `ssl-default-bind-options` that say nothing of versions.
const BIND_OPTIONS: &[&str] = &["no-tls-tickets", "tls-tickets", "strict-sni", "no-strict-sni", "prefer-client-ciphers"];

#[derive(Debug, Clone, Default)]
pub struct TlsDefaults {
    pub bind: BindExtra,
    pub server: ServerTls,
    /// What no `bind` line can change: `tune.ssl.lifetime`, `tune.ssl.cachesize` and their like.
    pub all: TlsPolicy,
    pub ocsp: super::ocsp::Ocsp,
    /// `tune.ssl.keylog on`.
    pub keylog: bool,
}

/// Handles a keyword of this module. `false`: not one of them.
pub(crate) fn global(kw: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) -> bool {
    if matches!(kw, "tune.ssl.lifetime" | "tune.ssl.cachesize" | "tune.ssl.keylog" | "tune.ssl.keyupdate-rate-limit" | "tune.ssl.ktls-unsafe" | "tune.ssl.certificate-compression" | "tune.ssl.hard-maxrecord" | "tune.ssl.maxrecord") {
        session_tune(kw, args, line, cx);
        return true;
    }
    let (is_bind, what) = match (kw.strip_prefix(BIND), kw.strip_prefix(SERVER)) {
        (Some(what), _) => (true, what),
        (_, Some(what)) => (false, what),
        _ => return false,
    };
    match what {
        "options" if args.is_empty() => cx.diags.error(line, format!("{kw} ожидает хотя бы одну опцию")),
        "options" => {
            let mut i = 0;
            while let Some(word) = args.get(i) {
                i += 1;
                let known = if is_bind { bind_option(kw, &word.text, args, &mut i, line, cx) } else { server_option(kw, &word.text, args, &mut i, line, cx) };
                if !known {
                    cx.diags.error(line, format!("{kw}: неизвестная опция \"{}\"", word.text));
                }
            }
        }
        "ciphers" | "ciphersuites" | "curves" | "sigalgs" | "client-sigalgs" => {
            let [text] = args else {
                cx.diags.error(line, format!("{kw} принимает одно значение, получено {}", args.len()));
                return true;
            };
            let mut lists = std::mem::take(lists(&mut cx.tls_defaults, is_bind));
            lists.set(kw, what, &text.text, line, cx);
            *self::lists(&mut cx.tls_defaults, is_bind) = lists;
        }
        _ => return false,
    }
    true
}

/// `tune.ssl.lifetime <timeout>`, `tune.ssl.cachesize <n>`, `tune.ssl.keylog { on | off }`.
fn session_tune(kw: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let [word] = args else {
        cx.diags.error(line, format!("{kw} принимает одно значение, получено {}", args.len()));
        return;
    };
    match kw {
        "tune.ssl.lifetime" => match crate::time::parse_seconds(&word.text) {
            Ok(ms) => cx.tls_defaults.all.session_lifetime = std::time::Duration::from_millis(ms),
            Err(e) => cx.diags.error(line, format!("{kw}: {e}")),
        },
        "tune.ssl.cachesize" => match word.text.parse::<u32>() {
            Ok(n) if n <= 10_000_000 => cx.tls_defaults.all.session_cache = n,
            _ => cx.diags.error(line, format!("{kw}: \"{}\" — ожидалось число от 0 до 10000000 (сеансов)", word.text)),
        },
        // (It is met by a rule that knows no numbers: see the status of the keyword.)
        "tune.ssl.keyupdate-rate-limit" => match word.text.parse::<u32>() {
            Ok(_) => cx.diags.warn(line, format!("{kw} опущен: соединение, которое прислало больше 32 KeyUpdate подряд без данных, UniProxy закрывает всегда")),
            Err(_) => cx.diags.error(line, format!("{kw}: \"{}\" — ожидалось число в секунду", word.text)),
        },
        "tune.ssl.ktls-unsafe" => ktls("tune.ssl.ktls-unsafe", &word.text, line, cx),
        "tune.ssl.certificate-compression" => match word.text.as_str() {
            "auto" => cx.tls_defaults.all.certificate_compression = true,
            "off" => cx.tls_defaults.all.certificate_compression = false,
            other => cx.diags.error(line, format!("{kw}: \"{other}\" — ожидалось auto или off")),
        },
        "tune.ssl.hard-maxrecord" => match word.text.parse::<u16>() {
            Ok(0) => cx.tls_defaults.all.max_record = None,
            Ok(n) if n > 16_384 => cx.tls_defaults.all.max_record = None,
            Ok(n) => {
                if n < 256 {
                    cx.diags.warn(line, format!("{kw} {n}: у UniProxy не меньше 256 байт, взято 256"));
                }
                cx.tls_defaults.all.max_record = Some(n.max(256));
            }
            Err(_) => cx.diags.error(line, format!("{kw}: \"{}\" — ожидалось число байт", word.text)),
        },
        "tune.ssl.maxrecord" => match word.text.parse::<u32>() {
            Ok(0) => {}
            Ok(_) => cx.diags.warn(line, format!("{kw} не переносится: мелкие записи только в начале передачи UniProxy не делает; tune.ssl.hard-maxrecord ограничивает все записи")),
            Err(_) => cx.diags.error(line, format!("{kw}: \"{}\" — ожидалось число байт", word.text)),
        },
        _ => match word.text.as_str() {
            "off" => cx.tls_defaults.keylog = false,
            "on" => {
                cx.diags.warn(line, "tune.ssl.keylog on: ключи TLS-сессий видны правилам и журналу; кто прочтёт журнал, расшифрует запись трафика");
                cx.tls_defaults.keylog = true;
            }
            other => cx.diags.error(line, format!("{kw}: \"{other}\" — ожидалось on или off")),
        },
    }
}

fn lists(defaults: &mut TlsDefaults, is_bind: bool) -> &mut Lists {
    if is_bind { &mut defaults.bind.lists } else { &mut defaults.server.lists }
}

fn bind_option(kw: &str, opt: &str, args: &[Word], i: &mut usize, line: usize, cx: &mut Ctx<'_>) -> bool {
    let mut bind = std::mem::take(&mut cx.tls_defaults.bind);
    let known = bind.versions.option(kw, opt, args, i, line, cx)
        || (BIND_OPTIONS.contains(&opt) && bind_opts::option(&mut bind, opt, args, i, line, cx));
    cx.tls_defaults.bind = bind;
    known
}

fn server_option(kw: &str, opt: &str, args: &[Word], i: &mut usize, line: usize, cx: &mut Ctx<'_>) -> bool {
    let mut server = std::mem::take(&mut cx.tls_defaults.server);
    let known = server.versions.option(kw, opt, args, i, line, cx) || server_tls::session_option(&mut server, kw, opt, line, cx);
    cx.tls_defaults.server = server;
    known
}

/// `ktls on|off` of a bind, a server, or the global section. HAProxy goes on without it as well where the kernel has none.
pub(super) fn ktls(who: &str, word: &str, line: usize, cx: &mut Ctx<'_>) {
    match word {
        "off" => {}
        "on" => cx.diags.warn(line, format!("{who}: ktls опущен: UniProxy шифрует записи TLS сам, а не в ядре; соединения работают так же")),
        other => cx.diags.error(line, format!("{who}: ktls: \"{other}\" — ожидалось on или off")),
    }
}
