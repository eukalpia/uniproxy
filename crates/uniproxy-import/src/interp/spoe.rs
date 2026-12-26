//! `filter spoe [engine NAME] config FILE` and
//! `filter-config spoe id ID [enabled] [engine NAME] config FILE`:
//! attaches a SPOE engine to a frontend, backend, or listen section.

use super::{Ctx, Proxy};
use crate::lexer::Word;

/// A `filter spoe` directive parsed from a proxy section, resolved once all backends exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoeFilterRef {
    /// Optional `[NAME]` scope / engine id (`engine NAME`).
    pub engine: Option<String>,
    /// Path to the SPOE configuration file (`config FILE`).
    pub config_file: String,
    /// Line in `haproxy.cfg`.
    pub line: usize,
}

/// Parses `filter spoe [engine NAME] config FILE` or
/// `filter-config spoe id ID [enabled] [engine NAME] config FILE` (arguments after `spoe`).
pub(super) fn filter(p: &mut Proxy, args: &[Word], line: usize, is_config: bool, cx: &mut Ctx<'_>) {
    let kw = if is_config { "filter-config spoe" } else { "filter spoe" };
    let (enabled, opts) = if is_config {
        match args {
            [id_kw, _id, on, rest @ ..] if id_kw.is("id") && on.is("enabled") => (true, rest),
            [id_kw, _id, rest @ ..] if id_kw.is("id") => (false, rest),
            _ => {
                cx.diags.error(line, format!("{kw}: требуется id <имя>"));
                return;
            }
        }
    } else {
        (true, args)
    };

    let mut engine: Option<String> = None;
    let mut config_file: Option<String> = None;
    let mut i = 0;
    while i < opts.len() {
        let key = opts[i].text.as_str();
        let Some(val) = opts.get(i + 1) else {
            cx.diags.error(line, format!("{kw}: параметр \"{key}\" требует значение"));
            return;
        };
        match key {
            "engine" => {
                if engine.replace(val.text.clone()).is_some() {
                    cx.diags.error(line, format!("{kw}: параметр \"engine\" указан дважды"));
                    return;
                }
            }
            "config" => {
                if config_file.replace(val.text.clone()).is_some() {
                    cx.diags.error(line, format!("{kw}: параметр \"config\" указан дважды"));
                    return;
                }
            }
            other => {
                cx.diags.error(
                    line,
                    format!("{kw}: неизвестный параметр \"{other}\" (ожидались engine и config)"),
                );
                return;
            }
        }
        i += 2;
    }
    let Some(config_file) = config_file else {
        cx.diags.error(line, format!("{kw}: требуется параметр \"config <файл>\""));
        return;
    };
    if !enabled {
        cx.diags.warn(line, format!("{kw} без enabled: фильтр выключен и не переносится"));
        return;
    }
    p.spoe_filters.push(SpoeFilterRef { engine, config_file, line });
}
