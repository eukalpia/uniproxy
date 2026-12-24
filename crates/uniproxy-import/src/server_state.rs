//! `server-state-base`, `server-state-file`, `load-server-state-from-file` and
//! `server-state-file-name` (configuration.txt 3.x and 4.x): the file that keeps the state of the
//! servers. UniProxy keeps one file for the whole configuration (`server_state`), so a file per
//! backend cannot be written, and the warnings say so.

use crate::bases::join;
use crate::interp::{Ctx, GlobalOpts};
use crate::sections::Directive;

/// `server-state-base <dir>` and `server-state-file <file>` of the global section.
pub fn global(d: &Directive, cx: &mut Ctx<'_>, globals: &mut GlobalOpts) {
    let [_, arg] = d.words.as_slice() else {
        cx.diags.error(d.line, format!("{}: нужен один путь", d.words[0].text));
        return;
    };
    let (slot, name) = if d.words[0].text == "server-state-base" {
        (&mut globals.server_state_base, "server-state-base")
    } else {
        (&mut globals.server_state_file, "server-state-file")
    };
    if slot.is_some() {
        cx.diags.error(d.line, format!("{name} задан дважды"));
        return;
    }
    if !arg.text.starts_with('/') {
        cx.diags.warn(
            d.line,
            format!("{name} с относительным путём: UniProxy считает его от каталога конфига, HAProxy — от текущего каталога"),
        );
    }
    *slot = Some((arg.text.clone(), d.line));
}

/// The file of `server_state`: `server-state-file` with `server-state-base` in front of it, as
/// HAProxy joins them. `None` when the configuration names no file.
pub fn file_of(globals: &GlobalOpts) -> Option<String> {
    let (file, _) = globals.server_state_file.as_ref()?;
    let base = globals.server_state_base.as_ref().map(|(b, _)| b.as_str());
    Some(join(base, file))
}

/// `load-server-state-from-file` and `server-state-file-name` of a backend. Only what the one
/// file can say is taken: `global` is that file; `none` and `local` and a file of their own are
/// named as not carried over.
pub fn proxy(d: &Directive, cx: &mut Ctx<'_>) {
    let kw = d.words[0].text.as_str();
    if kw == "server-state-file-name" {
        cx.diags.warn(d.line, "server-state-file-name не переносится: файл состояния один на всю конфигурацию (server_state)");
        return;
    }
    match d.words.get(1).map(|w| w.text.as_str()) {
        Some("global") => {}
        Some("none") => cx.diags.warn(
            d.line,
            "load-server-state-from-file none не переносится: UniProxy читает файл состояния для всех бэкендов",
        ),
        Some("local") => cx.diags.warn(
            d.line,
            "load-server-state-from-file local не переносится: файл на каждый бэкенд нет, читается общий server_state",
        ),
        _ => cx.diags.error(d.line, "load-server-state-from-file: ожидалось global, local или none"),
    }
}
