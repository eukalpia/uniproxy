//! `do-log [profile <name>]`: a line of the log, written for the request when it ends.

use super::{Cx, PResult, perr};
use crate::rule::Action;

pub(super) fn do_log(cx: &Cx) -> PResult<Action> {
    let Some(first) = cx.args.first() else {
        return Ok(Action::DoLog(None));
    };
    if first.text == "to" {
        return perr(first.pos, "do-log: 'to <loggers>' is not implemented yet");
    }
    if first.text != "profile" {
        return perr(first.pos, format!("do-log: expects 'profile <name>', not '{}'", first.text));
    }
    let name = cx.arg(1, "<profile>")?;
    cx.no_more(2)?;
    Ok(Action::DoLog(Some(name.text.clone())))
}
