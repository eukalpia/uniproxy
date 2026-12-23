//! Changing maps and the files of ACLs.

use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::lists::Change;

use super::RuleInfo;
use crate::edits::{EditedCtx, Edits};
use crate::rule::{ListChange, ListWhat};

/// Requests that come later see the change, on every thread. A key that is no pattern for the
/// list (a name in a list of addresses) changes nothing, as in HAProxy. Neither does an empty
/// one, which is what a header that is missing gives: with `-m beg` it would match everybody.
pub(super) fn change_list(c: &ListChange, ctx: &dyn Ctx, edits: &Edits, scratch: &mut Scratch) {
    let Some(list) = c.list.get() else { return };
    let view = EditedCtx::new(ctx, edits);
    let mut key = Vec::new();
    c.key.render(&view, &RuleInfo(&view), scratch, &mut key);
    let mut value = Vec::new();
    if let ListWhat::Set(fmt) = &c.what {
        fmt.render(&view, &RuleInfo(&view), scratch, &mut value);
    }
    // Undecided: the rule runs again when the answer it asked for is here.
    if key.is_empty() || ctx.undecided() {
        return;
    }
    match &c.what {
        ListWhat::Add => drop(list.add_by_rule(&key)),
        ListWhat::Remove => drop(list.remove(Change::Key(&key))),
        ListWhat::Set(_) => drop(list.set_by_rule(&key, &value)),
    }
}
