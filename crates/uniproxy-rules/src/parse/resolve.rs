//! `do-resolve(<var>,<resolvers>[,ipv4|ipv6]) <expr>`: the address of the name that `<expr>` gives.

use super::vars::var_name;
use super::{Cx, PResult, perr};
use crate::rule::{Action, ResolveArg};

pub(super) fn do_resolve(cx: &Cx) -> PResult<Action> {
    let var = var_name(cx)?;
    let inner = cx.inner()?;
    let parts: Vec<&str> = inner.split(',').collect();
    let usage = "expects 'do-resolve(<varname>,<resolvers>[,<options>]) <expr>', options are 'ipv4' and 'ipv6'";
    let resolvers = match parts.get(1) {
        Some(r) if !r.is_empty() && parts.len() <= 3 => r.to_string(),
        _ => return perr(cx.kw_pos, format!("do-resolve: {usage}")),
    };
    // HAProxy's default is IPv6 first.
    let ipv4_first = match parts.get(2).copied() {
        None | Some("ipv6") => false,
        Some("ipv4") => true,
        Some(other) => return perr(cx.kw_pos, format!("do-resolve: unknown option '{other}': {usage}")),
    };
    let expr = cx.expr(cx.arg(0, "<expr>")?)?;
    cx.no_more(1)?;
    Ok(Action::Resolve(Box::new(ResolveArg { var, resolvers, ipv4_first, expr })))
}
