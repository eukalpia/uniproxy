//! `do-resolve(<var>,<resolvers>[,ipv4|ipv6]) <expr>`: the address of the name that `<expr>` gives.
//! `do-ocsp-request status-var <var> [reason-var <var>]`: the standing of the client's certificate.

use uniproxy_acl::conv::is_var_name;

use super::vars::{scope_allowed, scope_message, var_name};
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

pub(super) fn do_ocsp_request(cx: &Cx) -> PResult<Action> {
    const USAGE: &str = "expects 'status-var <varname> [reason-var <varname>]'";
    let (mut status, mut reason) = (None, None);
    for i in (0..cx.args.len()).step_by(2) {
        let key = cx.arg(i, USAGE)?;
        let to = match key.text.as_str() {
            "status-var" => &mut status,
            "reason-var" => &mut reason,
            other => return perr(key.pos, format!("do-ocsp-request: unknown argument '{other}': {USAGE}")),
        };
        let name = cx.arg(i + 1, "<varname>")?;
        if !is_var_name(&name.text) {
            return perr(name.pos, format!("invalid variable name '{}'", name.text));
        }
        if !scope_allowed(&name.text, cx.phase) {
            return perr(name.pos, scope_message(&name.text, cx.phase));
        }
        if to.replace(name.text.clone()).is_some() {
            return perr(key.pos, format!("do-ocsp-request: '{}' is given twice", key.text));
        }
    }
    let Some(status) = status else { return perr(cx.end, format!("do-ocsp-request: {USAGE}")) };
    // The issuer may be among what the client sends.
    uniproxy_acl::fetch::want_chains();
    Ok(Action::CheckCert { status, reason })
}

pub(super) fn send_spoe_group(cx: &Cx) -> PResult<Action> {
    if cx.inner.is_some() {
        return perr(cx.kw_pos, "'send-spoe-group' takes no parenthesised arguments");
    }
    let engine = cx.arg(0, "<engine>")?.text.clone();
    let group = cx.arg(1, "<group>")?.text.clone();
    cx.no_more(2)?;
    Ok(Action::SpoeGroup {
        engine,
        group,
        bound: None,
    })
}
