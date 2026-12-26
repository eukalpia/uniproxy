//! `stats-file <file>` of the global section (configuration.txt 3.x): the file of the counters.
//! UniProxy reads it at start and writes it at a graceful stop, so the output keeps it as
//! `stats_file`. The directive is the same as HAProxy's; the contents are UniProxy's own writing.

use crate::interp::{Ctx, GlobalOpts};
use crate::sections::Directive;

/// `stats-file <file>` of the global section.
pub fn global(d: &Directive, cx: &mut Ctx<'_>, globals: &mut GlobalOpts) {
    let [_, arg] = d.words.as_slice() else {
        cx.diags.error(d.line, "stats-file: нужен один путь");
        return;
    };
    if globals.stats_file.is_some() {
        cx.diags.error(d.line, "stats-file задан дважды");
        return;
    }
    if !arg.text.starts_with('/') {
        cx.diags.warn(
            d.line,
            "stats-file с относительным путём: UniProxy считает его от каталога конфига, HAProxy — от текущего каталога",
        );
    }
    globals.stats_file = Some((arg.text.clone(), d.line));
}
