//! `add-acl`, `del-acl`, `set-map` and `del-map`: rules that change maps and the files of ACLs.

use super::{Cx, PResult, perr};
use crate::rule::{Action, ListChange, ListWhat};

pub(super) fn change_list(cx: &Cx) -> PResult<Action> {
    let what = match cx.name {
        "add-acl" => ListWhat::Add,
        "set-map" => ListWhat::Set(cx.fmt(cx.arg(1, "<value fmt>")?, false)?),
        _ => ListWhat::Remove,
    };
    let Some(name) = cx.inner.filter(|n| !n.is_empty()) else {
        return perr(cx.kw_pos, format!("'{}' needs the name of the list in parentheses", cx.name));
    };
    let key = cx.fmt(cx.arg(0, "<key fmt>")?, false)?;
    cx.no_more(if matches!(what, ListWhat::Set(_)) { 2 } else { 1 })?;
    Ok(Action::ChangeList(ListChange { list: cx.acls.lists().wanted(name), key, what }))
}
