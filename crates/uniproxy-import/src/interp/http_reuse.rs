//! `http-reuse` (configuration.txt, `http-reuse`): how idle connections to the servers are shared.

use super::{Ctx, Proxy};
use crate::lexer::Word;

/// `http-reuse`: UniProxy has one mode, `safe`. `never` is written as `pool_max_conn: 0` on the routes
/// of the backend, which keeps no idle connection; the others share more, and UniProxy shares less.
pub(super) fn directive(p: &mut Proxy, args: &[Word], line: usize, inherited: bool, cx: &mut Ctx<'_>) {
    // HAProxy takes the mode from the backend that the server belongs to, never from a frontend.
    let on_frontend_only = p.is_frontend() && !p.is_backend();
    match args {
        [mode] if mode.is("safe") => {
            p.reuse_never = None;
        }
        [mode] if mode.is("never") => {
            if on_frontend_only {
                if !inherited {
                    cx.diags.warn(line, "http-reuse never во фронтенде не действует: соединения к серверам берут режим бэкенда");
                }
                return;
            }
            p.reuse_never = Some(line);
            cx.diags.warn(
                line,
                "http-reuse never: каждый запрос получает новое соединение к серверу, соединение на запрос стоит дороже",
            );
        }
        [mode] if mode.is("aggressive") || mode.is("always") => {
            p.reuse_never = None;
            cx.diags.warn(
                line,
                format!("http-reuse {}: UniProxy работает в режиме safe, соединений к серверам будет открываться больше", mode.text),
            );
        }
        _ => cx.diags.error(line, "http-reuse: нужен один режим: never, safe, aggressive или always"),
    }
}
