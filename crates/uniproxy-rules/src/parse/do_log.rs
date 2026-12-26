//! `do-log [profile <name>] [to <loggers>]`: a line of the log, written for the request or the
//! connection. `to` names `loggers` sections, separated by commas; they receive the line instead of
//! the line's own log.

use super::{Cx, PResult, perr};
use crate::rule::Action;

pub(super) fn do_log(cx: &Cx) -> PResult<Action> {
    let mut profile = None;
    let mut to: Vec<String> = Vec::new();
    let mut i = 0;
    while let Some(word) = cx.args.get(i) {
        match word.text.as_str() {
            "profile" if profile.is_none() => {
                profile = Some(cx.arg(i + 1, "<profile>")?.text.clone());
            }
            "to" if to.is_empty() => {
                let list = cx.arg(i + 1, "<loggers>")?;
                for name in list.text.split(',') {
                    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')) {
                        return perr(list.pos, format!("do-log: недопустимое имя loggers '{name}'"));
                    }
                    to.push(name.to_string());
                }
            }
            "profile" | "to" => return perr(word.pos, format!("do-log: '{}' is given twice", word.text)),
            other => return perr(word.pos, format!("do-log: expects 'profile <name>' or 'to <loggers>', not '{other}'")),
        }
        i += 2;
    }
    Ok(Action::DoLog(profile, to))
}
