//! `tcp-request connection` and `session` of the HTTP frontends. The sites on the main addresses share
//! them, so the rules are one list (`listen.tcp_request`). Where frontends have rules of their own, each
//! rule says which listener it is for. The rules of `quic-initial` (`listen.quic_initial`) are those of
//! the one HTTP/3 listener. An address of `listen.more` has the rules of its own frontends.

use std::collections::HashSet;

use uniproxy_config::model::{NamedText, RuleText};
use uniproxy_core::front_rules::FrontRules as Compiled;

use super::rules::{rule_text, select_acls, with_condition};
use super::tcp::locate;
use super::validate::check_auth;
use crate::interp::{Ctx, Proxy};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FrontRules {
    pub acls: Vec<NamedText>,
    pub rules: Vec<RuleText>,
    pub quic: Vec<RuleText>,
}

/// What `fe_name` calls the listeners. HTTP/3 has the name of HTTPS.
const HTTP: &str = "http";
const HTTPS: &str = "https";

struct Front<'a> {
    proxy: &'a Proxy,
    listeners: Vec<&'static str>,
    rules: Vec<RuleText>,
}

/// Those of the main addresses. `mains`: the frontends there, with whether each is on `listen.http` and
/// whether it is on `listen.https`. `quic_listens`: there is a listener for those with `bind quic4@...`.
pub(super) fn of(mains: &[(&Proxy, (bool, bool))], quic_listens: bool, lists: &HashSet<String>, cx: &mut Ctx<'_>) -> FrontRules {
    let fronts: Vec<Front<'_>> = mains.iter().map(|(p, on)| front(p, *on, cx)).collect();
    let Some(rules) = one_list(&fronts, cx) else { return FrontRules::default() };
    let first_of_quic = quic_front(&fronts, quic_listens, cx);
    let quic: Vec<RuleText> = first_of_quic.iter().flat_map(|p| &p.quic_rules).map(|r| rule_text(&r.text, r.line)).collect();
    let texts: Vec<&str> = rules.iter().chain(&quic).map(|r| r.text.as_str()).collect();
    let sources: Vec<_> = fronts.iter().filter(|f| !f.rules.is_empty()).map(|f| f.proxy).chain(first_of_quic).map(|p| p.acls.as_slice()).collect();
    let acls = select_acls(&texts, &sources, cx);
    for (text, line) in acls.iter().map(|a| (&a.body.text, a.body.line)).chain(rules.iter().chain(&quic).map(|r| (&r.text, r.line))) {
        check_auth(text, line, lists, cx);
    }
    if let Err(messages) = Compiled::compile(&acls, &rules, &quic, cx.acls.clone()) {
        for (line, text) in messages.lines().map(locate) {
            cx.diags.error(line, text);
        }
    }
    FrontRules { acls, rules, quic }
}

/// Those of an address of `listen.more`, for all of its frontends.
pub(super) fn of_address(proxies: &[&Proxy], lists: &HashSet<String>, cx: &mut Ctx<'_>) -> FrontRules {
    let mains: Vec<_> = proxies.iter().map(|p| (*p, (true, false))).collect();
    of(&mains, false, lists, cx)
}

/// The frontend whose `quic-initial` rules are those of the HTTP/3 listener. All that share it must
/// want the same.
fn quic_front<'a>(fronts: &[Front<'a>], quic_listens: bool, cx: &mut Ctx<'_>) -> Option<&'a Proxy> {
    let (over_quic, others): (Vec<&Proxy>, Vec<&Proxy>) = fronts.iter().map(|f| f.proxy).partition(|p| quic_listens && !p.quic.is_empty());
    for rule in others.iter().filter_map(|p| p.quic_rules.iter().find(|r| !r.inherited)) {
        cx.diags.warn(rule.line, "quic-initial опущен: фронтенд не слушает QUIC, и правило ничего не делает");
    }
    let (first, rest) = over_quic.split_first()?;
    // (All of them have the one of the global section, or none.)
    let written = |p: &'a Proxy| p.quic_rules.iter().filter(|r| r.text != crate::LOW_QUIC_PORTS);
    for p in rest {
        let same = written(p).map(|r| &r.text).eq(written(first).map(|r| &r.text));
        if !same || !(written(first).next().is_none() || same_acls(first, p)) {
            let line = written(p).chain(written(first)).map(|r| r.line).next().unwrap_or(p.line);
            cx.diags.error(line, "у фронтендов с HTTP/3 разные quic-initial: UniProxy держит один набор listen.quic_initial");
            return None;
        }
    }
    Some(first)
}

fn front<'a>(proxy: &'a Proxy, (http, https): (bool, bool), cx: &mut Ctx<'_>) -> Front<'a> {
    let mut rules = Vec::new();
    for r in &proxy.tcp_rules {
        match r.text.split_whitespace().next() {
            Some("connection" | "session") => rules.push(rule_text(&r.text, r.line)),
            _ => cx.diags.error(r.line, "tcp-request content и inspect-delay в HTTP-фронтенде не переносятся: то же делают правила http-request"),
        }
    }
    let mut listeners = Vec::new();
    listeners.extend(http.then_some(HTTP));
    listeners.extend(https.then_some(HTTPS));
    Front { proxy, listeners, rules }
}

/// The rules of all frontends as one list; `None`: two of them want different things of one
/// listener.
fn one_list(fronts: &[Front<'_>], cx: &mut Ctx<'_>) -> Option<Vec<RuleText>> {
    let Some((first, others)) = fronts.split_first() else { return Some(Vec::new()) };
    let same = |other: &Front<'_>| {
        other.rules.iter().map(|r| &r.text).eq(first.rules.iter().map(|r| &r.text)) && (first.rules.is_empty() || same_acls(first.proxy, other.proxy))
    };
    if others.iter().all(same) {
        return Some(first.rules.clone());
    }
    for (i, a) in fronts.iter().enumerate() {
        for b in &fronts[i + 1..] {
            if a.listeners.iter().any(|name| b.listeners.contains(name)) {
                let line = b.rules.iter().chain(&a.rules).map(|r| r.line).next().unwrap_or(b.proxy.line);
                cx.diags.error(line, "у фронтендов с одним адресом разные tcp-request: UniProxy держит один набор listen.tcp_request на адрес");
                return None;
            }
        }
    }
    let limited = |f: &Front<'_>| {
        let here = format!("{{ fe_name {} }}", f.listeners.join(" "));
        f.rules.iter().map(|r| rule_text(&with_condition(&r.text, &here, &format!("!{here}")), r.line)).collect::<Vec<_>>()
    };
    Some(fronts.iter().flat_map(limited).collect())
}

fn same_acls(a: &Proxy, b: &Proxy) -> bool {
    a.acls.iter().map(|acl| (&acl.name, &acl.body)).eq(b.acls.iter().map(|acl| (&acl.name, &acl.body)))
}
