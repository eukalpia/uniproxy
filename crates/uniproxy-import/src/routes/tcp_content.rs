//! `tcp-request content` and `tcp-response content` where HAProxy runs them for HTTP: in a
//! `mode http` frontend they run for every request, before the `http-request` rules, so they become
//! the first rules of the site; in a backend they become the first rules of its route. A rule
//! that cannot mean the same in HTTP is an error with its line.

use crate::cond;
use crate::interp::http_rules::{HttpAction, HttpRule};
use crate::env::Env;
use crate::lexer;
use crate::interp::tcp::{TcpRule, is_content_or_delay, strip_content};
use crate::interp::{CondSrc, Ctx, Mode, Proxy};

/// What a `tcp-request content` rule became: its text as `http-request` takes it, and its line.
struct Converted {
    text: String,
    line: usize,
}

/// The rules that HAProxy runs on the content of a connection, moved into the HTTP rules of the
/// proxies that are `mode http`; the TCP backends keep theirs (see `routes/tcp.rs`).
pub(crate) fn lift(proxies: &mut [Proxy], cx: &mut Ctx<'_>) {
    for p in proxies.iter_mut() {
        match p.mode {
            Mode::Http => lift_http(p, cx),
            Mode::Tcp if !p.is_frontend() => {
                if let Some(r) = p.tcp_rules.iter().find(|r| !r.inherited && !is_content_or_delay(&r.text)) {
                    cx.diags.error(r.line, "tcp-request connection и session в backend не переносятся: их принимает фронтенд");
                }
                if let Some(r) = p.tcp_response.iter().find(|r| !r.inherited) {
                    cx.diags.error(r.line, "tcp-response в backend TCP не переносится: правила ответа задаются у слушателя");
                }
            }
            Mode::Tcp | Mode::Spop => {}
        }
    }
}

fn lift_http(p: &mut Proxy, cx: &mut Ctx<'_>) {
    let front = p.is_frontend();
    let is_listen = p.kind == crate::sections::Kind::Listen;
    // `inspect-delay` goes with them: the head is here already, so it is left out.
    let (content, rest): (Vec<TcpRule>, Vec<TcpRule>) =
        std::mem::take(&mut p.tcp_rules).into_iter().partition(|r| is_content_or_delay(&r.text));
    if !front
        && let Some(r) = rest.iter().find(|r| !r.inherited)
    {
        cx.diags.error(r.line, "tcp-request connection и session в backend не переносятся: их принимает фронтенд");
    }
    p.tcp_rules = rest;
    let requests = convert(&content, cx);
    p.http_rules.splice(0..0, requests.into_iter().map(|c| rule(front, c, false)));

    let responses: Vec<TcpRule> = std::mem::take(&mut p.tcp_response).into_iter().collect();
    if front && !is_listen {
        if let Some(r) = responses.iter().find(|r| !r.inherited) {
            cx.diags.error(r.line, "tcp-response в HTTP-фронтенде не переносится: ответ смотрят правила http-response");
        }
        return;
    }
    let answers = convert(&responses, cx);
    let at = p.http_rules.iter().position(|r| matches!(r.action, HttpAction::Verbatim { response: true, .. })).unwrap_or(p.http_rules.len());
    p.http_rules.splice(at..at, answers.into_iter().map(|c| rule(false, c, true)));
}

fn rule(frontend: bool, c: Converted, response: bool) -> HttpRule {
    HttpRule { frontend, inherited: false, action: HttpAction::Verbatim { response, text: c.text }, cond: CondSrc::Always, line: c.line }
}

/// The most groups a negated condition may have: above that the rule is an error.
const MAX_GROUPS: usize = 32;

/// One term of a condition, as the text it is written with, and whether it is negated.
#[derive(Clone)]
struct Lit {
    body: String,
    neg: bool,
}

impl Lit {
    fn text(&self) -> String {
        format!("{}{}", if self.neg { "!" } else { "" }, self.body)
    }

    fn flipped(&self) -> Lit {
        Lit { body: self.body.clone(), neg: !self.neg }
    }
}

/// A condition as groups (OR) of terms (AND).
type Groups = Vec<Vec<Lit>>;

fn groups_text(groups: &Groups) -> String {
    groups.iter().map(|g| g.iter().map(Lit::text).collect::<Vec<_>>().join(" ")).collect::<Vec<_>>().join(" || ")
}

/// The condition `expr` as groups of terms, with its place for errors; `None` when it is wrong.
fn parse_groups(expr: &str, cx: &mut Ctx<'_>, line: usize) -> Option<Groups> {
    let split = match lexer::split(expr, &Env::default()) {
        Ok(split) => split,
        Err(e) => {
            cx.diags.error(line, format!("условие tcp-request content: {e:?}"));
            return None;
        }
    };
    let mut out = Groups::new();
    for group in split.words.split(|w| w.is("||") || w.text.eq_ignore_ascii_case("or")) {
        let terms = cond::terms(group, cx, line)?;
        // (The first word has the `!` of the term in it.)
        let body = |t: &cond::Term<'_>| std::iter::once(cond::written(t.first)).chain(t.words[1..].iter().map(|w| cond::written(&w.text))).collect::<Vec<_>>().join(" ");
        out.push(terms.iter().map(|t| Lit { body: body(t), neg: t.negated }).collect());
    }
    Some(out)
}

/// `run` and not `groups`: each group gets one of the turned terms, for every group that must not hold.
fn and_not(run: Groups, groups: &Groups) -> Option<Groups> {
    let mut run = run;
    for group in groups {
        let next: Groups = run.iter().flat_map(|g| group.iter().map(|t| g.iter().cloned().chain([t.flipped()]).collect())).collect();
        if next.len() > MAX_GROUPS {
            return None;
        }
        run = next;
    }
    Some(run)
}

/// `run` and `groups`.
fn and(run: Groups, groups: &Groups) -> Option<Groups> {
    let both: Groups = run.iter().flat_map(|g| groups.iter().map(|x| g.iter().chain(x).cloned().collect())).collect();
    (both.len() <= MAX_GROUPS).then_some(both)
}

/// `accept`: the rules behind it run only if its condition does not hold.
struct Accept {
    unless: bool,
    groups: Groups,
}

/// The rules as HTTP takes them. `accept` ends the rules of its list, but not those of `http-request`
/// that come after them. So each rule behind it says itself when it does not run.
fn convert(rules: &[TcpRule], cx: &mut Ctx<'_>) -> Vec<Converted> {
    let mut out = Vec::new();
    // Those before the rule that is written now.
    let mut accepts: Vec<Accept> = Vec::new();
    for r in rules {
        let Some(body) = strip_content(&r.text).map(str::trim) else { continue };
        let (action, rest) = body.split_once(char::is_whitespace).unwrap_or((body, ""));
        let (head, cond) = split_cond(rest.trim());
        // The head of a request is here already: a condition that waits for the end of the content
        // means nothing, and one that reads the payload sees nothing.
        let cond = match cond {
            Some(("if", "WAIT_END")) => None,
            Some((_, expr)) if reads_payload(expr) => {
                cx.diags.error(r.line, "tcp-request content: условие читает содержимое соединения (req.payload, req.len, req.ssl_hello_type), в HTTP его нет");
                continue;
            }
            other => other,
        };
        if action == "accept" {
            // Nothing behind an unconditional one runs.
            let Some((kw, expr)) = cond else { break };
            let Some(groups) = parse_groups(expr, cx, r.line) else { return out };
            accepts.push(Accept { unless: kw == "unless", groups });
            continue;
        }
        let head = if head.is_empty() { action.to_string() } else { format!("{action} {head}") };
        let Some(cond) = behind(&accepts, cond, cx, r.line) else { continue };
        let text = if cond.is_empty() { head } else { format!("{head} {cond}") };
        out.push(Converted { text, line: r.line });
    }
    out
}

/// The condition of a rule behind `accepts`, with its `if` or `unless`; empty if it always runs.
fn behind(accepts: &[Accept], cond: Option<(&str, &str)>, cx: &mut Ctx<'_>, line: usize) -> Option<String> {
    if accepts.is_empty() {
        return Some(cond.map_or_else(String::new, |(kw, expr)| format!("{kw} {expr}")));
    }
    // What must not hold, if that is all there is to say, is said in one go.
    if accepts.iter().all(|a| !a.unless) && cond.is_none_or(|(kw, _)| kw == "unless") {
        let not: Groups = accepts.iter().flat_map(|a| a.groups.iter().cloned()).collect();
        let own = cond.map_or_else(String::new, |(_, expr)| format!("{expr} || "));
        return Some(format!("unless {own}{}", groups_text(&not)));
    }
    let always = vec![Vec::new()];
    let mut run = match cond {
        None => Some(always),
        Some((kw, expr)) => {
            let own = parse_groups(expr, cx, line)?;
            if kw == "unless" { and_not(always, &own) } else { Some(own) }
        }
    };
    for a in accepts {
        run = run.and_then(|run| if a.unless { and(run, &a.groups) } else { and_not(run, &a.groups) });
    }
    let Some(run) = run else {
        cx.diags.error(line, format!("tcp-request content: вместе с accept перед ним условие даёт больше {MAX_GROUPS} вариантов"));
        return None;
    };
    Some(format!("if {}", groups_text(&run)))
}

/// Splits `if COND` or `unless COND` off the words of a rule: the words before it, and the keyword
/// with its condition.
fn split_cond(rest: &str) -> (&str, Option<(&str, &str)>) {
    let starts = std::iter::once(0).chain(rest.match_indices(char::is_whitespace).map(|(i, _)| i + 1));
    for s in starts {
        let tail = &rest[s..];
        for kw in ["if", "unless"] {
            if let Some(expr) = tail.strip_prefix(kw).filter(|e| e.starts_with(char::is_whitespace)) {
                return (rest[..s].trim_end(), Some((kw, expr.trim())));
            }
        }
    }
    (rest.trim(), None)
}

fn reads_payload(expr: &str) -> bool {
    ["req.payload", "req.len", "req.ssl_hello_type"].iter().any(|w| expr.contains(w))
}
