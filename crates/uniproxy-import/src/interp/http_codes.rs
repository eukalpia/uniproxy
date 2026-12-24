//! The global `http-err-codes` and `http-fail-codes`: which status codes count as errors and as
//! failures. Each word is one argument, applied in order, so the lines together are the same as
//! the words of `http_err_codes` in the output.

use uniproxy_config::model::StatusCodes;

use super::Ctx;
use super::logging::GlobalOpts;
use crate::lexer::Word;

/// Handles `http-err-codes` and `http-fail-codes`. `false`: not one of them.
pub fn global(g: &mut GlobalOpts, kw: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) -> bool {
    let list = match kw {
        "http-err-codes" => &mut g.http_err,
        "http-fail-codes" => &mut g.http_fail,
        _ => return false,
    };
    if args.is_empty() {
        cx.diags.error(line, format!("{kw}: нужен диапазон кодов, например 400-499"));
        return true;
    }
    for w in args {
        // Checked here, as the output is read later: an argument that is no range is an error.
        match StatusCodes::EMPTY.checked(&w.text) {
            Ok(()) => list.push(w.text.clone()),
            Err(why) => cx.diags.error(line, format!("{kw}: {why}")),
        }
    }
    true
}
