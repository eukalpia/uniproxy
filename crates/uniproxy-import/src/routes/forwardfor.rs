//! `option forwardfor` of a route, as rules of the request. HAProxy adds X-Forwarded-For last, after
//! the rules of the frontend and of the backend (`http_handle_xff_header` in http_ext.c), so these
//! rules stand last in the route's `http_request`. UniProxy adds its own X-Forwarded-For unless a rule
//! has written one, so each case below has a rule that writes one: either it adds the header, or it
//! keeps the one the client sent.

use super::rules::rule_text;
use crate::interp::{Ctx, Proxy};
use uniproxy_config::model::RuleText;

const DEFAULT: &str = "x-forwarded-for";

/// The rules for a request that goes from `front` to `back`. Empty when neither has the option.
pub(super) fn rules(front: &Proxy, back: &Proxy, cx: &mut Ctx<'_>) -> Vec<RuleText> {
    let (f, b) = (front.xff.as_ref(), back.xff.as_ref());
    // The backend's option names the header when it has one; the frontend's otherwise.
    let Some(governing) = b.or(f) else { return Vec::new() };
    // The plain option needs no rule: UniProxy writes the same header itself. Rules come only where
    // the option says more: a network, another name, or only-if-none.
    let special = [f, b].into_iter().flatten().any(|x| x.except.is_some() || x.header.is_some() || x.if_none);
    if !special {
        return Vec::new();
    }
    let name = governing.header.clone().unwrap_or_else(|| DEFAULT.to_string());
    let line = governing.line;
    // A `defaults` option reaches the frontend and the backend alike: each network is written once.
    let mut excepts: Vec<&str> = Vec::new();
    for net in [f, b].into_iter().flatten().filter_map(|x| x.except.as_deref()) {
        if !excepts.contains(&net) {
            excepts.push(net);
        }
    }
    // HAProxy adds nothing when the header is there, but only if both sides say so.
    let if_none = f.is_none_or(|x| x.if_none) && b.is_none_or(|x| x.if_none);
    let found = format!("{{ req.hdr({name}) -m found }}");
    let keep = |on: &str| format!("replace-header {DEFAULT} ^(.*)$ \\1 if {on}");

    let mut out = Vec::new();
    if name != DEFAULT {
        // HAProxy leaves the client's X-Forwarded-For as it is; UniProxy drops it unless a rule wrote one.
        out.push(rule_text(&keep(&format!("{{ req.hdr({DEFAULT}) -m found }}")), line));
    }
    let keep_name = |on: &str| format!("replace-header {name} ^(.*)$ \\1 if {on}");
    if if_none {
        out.push(rule_text(&keep_name(&found), line));
    } else {
        for net in &excepts {
            out.push(rule_text(&keep_name(&format!("{{ src {net} }} {found}")), line));
        }
    }
    let mut unless: Vec<String> = Vec::new();
    if if_none {
        unless.push(found.clone());
    }
    unless.extend(excepts.iter().map(|net| format!("{{ src {net} }}")));
    let add = format!("add-header {name} %[src]");
    out.push(rule_text(&if unless.is_empty() { add } else { format!("{add} unless {}", unless.join(" || ")) }, line));

    if !excepts.is_empty() {
        cx.diags.warn(line, "option forwardfor except: запрос из сети except без X-Forwarded-For получит заголовок от UniProxy, а HAProxy ничего не добавляет");
    }
    if name != DEFAULT {
        cx.diags.warn(line, format!("option forwardfor header {name}: запрос без X-Forwarded-For получит его от UniProxy, а HAProxy такого заголовка не добавляет"));
    }
    out
}
