//! Директива `timeout`: таймауты в миллисекундах.

use super::{Ctx, Proxy};
use crate::lexer::Word;
use crate::time;

pub(super) fn timeout(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let [name, value] = args else {
        cx.diags.error(line, "timeout: нужны имя и значение");
        return;
    };
    let name = name.text.as_str();
    match name {
        "connect" | "client" | "server" | "http-keep-alive" | "check" | "queue" | "tarpit" | "tunnel" | "http-request" => match time::parse_ms(&value.text) {
            Ok(ms) => {
                p.timeouts.insert(name.to_string(), (ms, line));
            }
            Err(e) => cx.diags.error(line, format!("timeout {name}: {e}")),
        },
        "client-hs" | "client-fin" | "server-fin" => {
            cx.diags.warn(line, format!("timeout {name} не переносится: у UniProxy нет такого таймаута"));
        }
        other => cx.diags.error(line, format!("timeout {other}: неизвестный таймаут")),
    }
}
