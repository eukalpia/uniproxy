//! `do-resolve` during an evaluation: the name is read from the request, and the rules wait for
//! its address when it is not known yet (see [`Edits::wanted_lookup`]).

use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::sample::Sample;

use crate::edits::{EditedCtx, Edits, Lookup, Suspend};
use crate::rule::ResolveArg;

/// What `do-resolve` looks up: the name that its expression gives. `None` when it gives none,
/// and then nothing is set and nothing is waited for.
pub(super) fn lookup_of(arg: &ResolveArg, ctx: &dyn Ctx, scratch: &mut Scratch, edits: &Edits) -> Option<Lookup> {
    let view = EditedCtx::new(ctx, edits);
    let name = match arg.expr.eval(&view, scratch)? {
        Sample::Str(text) => String::from_utf8(text.into_owned()).ok()?,
        _ => return None,
    };
    Some(Lookup { resolvers: arg.resolvers.clone(), name, ipv4_first: arg.ipv4_first })
}

/// Sets the variable from the answer to `key` if it is known. Otherwise asks for it, and returns
/// `true`: the evaluation stops at rule `index` until the answer is there.
pub(super) fn apply(arg: &ResolveArg, key: Lookup, index: usize, edits: &mut Edits) -> bool {
    match edits.lookup_answer(&key) {
        Some(Some(ip)) => {
            edits.set_var(&arg.var, Some(Sample::Ip(ip)));
            false
        }
        Some(None) => false,
        None => {
            edits.want_lookup(key);
            edits.suspend(Suspend::Lookup, index);
            true
        }
    }
}
