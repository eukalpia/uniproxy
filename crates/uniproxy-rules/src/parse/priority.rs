//! `set-priority-class <expr>` and `set-priority-offset <expr>`.

use super::{Cx, PResult};
use crate::edits::PriorityPart;
use crate::rule::Action;

pub(super) fn set_priority(cx: &Cx, part: PriorityPart) -> PResult<Action> {
    let value = cx.expr(cx.arg(0, "<expr>")?)?;
    cx.no_more(1)?;
    Ok(Action::SetPriority { part, value })
}
