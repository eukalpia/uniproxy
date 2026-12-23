//! The `ssl-default-bind-*` and `ssl-default-server-*` lines of the global section: the TLS
//! settings of every `bind ... ssl` and `server ... ssl` that says nothing of its own.

use super::Ctx;
use super::bind_opts::{self, BindExtra};
use super::server_tls::{self, ServerTls};
use super::tls_lists::Lists;
use crate::lexer::Word;

const BIND: &str = "ssl-default-bind-";
const SERVER: &str = "ssl-default-server-";

/// The words of `ssl-default-bind-options` that say nothing of versions.
const BIND_OPTIONS: &[&str] = &["no-tls-tickets", "tls-tickets", "strict-sni", "no-strict-sni", "prefer-client-ciphers"];

#[derive(Debug, Clone, Default)]
pub struct TlsDefaults {
    pub bind: BindExtra,
    pub server: ServerTls,
}

/// Handles a keyword of this module. `false`: not one of them.
pub(crate) fn global(kw: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) -> bool {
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
        "ciphers" | "ciphersuites" | "curves" => {
            let [text] = args else {
                cx.diags.error(line, format!("{kw} принимает одно значение, получено {}", args.len()));
                return true;
            };
            let mut lists = std::mem::take(lists(&mut cx.tls_defaults, is_bind));
            lists.set(kw, what, &text.text, line, cx);
            *self::lists(&mut cx.tls_defaults, is_bind) = lists;
        }
        "sigalgs" | "client-sigalgs" => cx.diags.error(
            line,
            format!("{kw}: rustls не даёт задать список алгоритмов подписи, UniProxy берёт те, что умеет ключ и клиент"),
        ),
        _ => return false,
    }
    true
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
