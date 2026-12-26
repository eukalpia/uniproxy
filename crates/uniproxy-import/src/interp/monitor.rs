//! `monitor-uri` and `monitor fail`: the frontend answers a probe itself, ahead of every other
//! rule, with 200 or, while a `monitor fail` condition holds, with 503. Here they become the first
//! rules of `http_request`.

use super::http_rules::{HttpAction, HttpRule};
use super::{CondSrc, Ctx, Kind, Mode, Proxy, wrong_section};
use crate::cond;
use crate::sections::Directive;

#[derive(Debug, Clone, Default)]
pub struct Monitor {
    uri: Option<(String, usize)>,
    /// The `monitor fail` lines.
    fail: Vec<Directive>,
}

const OK: &str = "status 200 content-type text/html string \"<html><body><h1>200 OK</h1> Service ready. </body></html>\"";
const DOWN: &str = "status 503 content-type text/html string \"<html><body><h1>503 Service Unavailable</h1> No server is available to handle this request. </body></html>\"";

/// `monitor-uri <uri>`.
pub(super) fn uri(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) {
    if wrong_section(p, d, cx, inherited, &[Kind::Defaults, Kind::Frontend, Kind::Listen]) {
        return;
    }
    match d.words.as_slice() {
        // The URI goes into a condition as one word.
        [_, uri] if uri.text.starts_with('/') && !uri.text.contains([' ', '"', '\'', '\\', '{', '}', '#', '$']) => {
            p.monitor.uri = Some((uri.text.clone(), d.line));
        }
        _ => cx.diags.error(d.line, "monitor-uri: нужен один путь, начинающийся с /, без пробелов и кавычек"),
    }
}

/// `monitor fail {if|unless} <condition>`.
pub(super) fn fail(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) {
    if wrong_section(p, d, cx, inherited, &[Kind::Frontend, Kind::Listen]) {
        return;
    }
    let words: Vec<&str> = d.words.iter().map(|w| w.text.as_str()).collect();
    match words.as_slice() {
        [_, "fail", "if" | "unless", _, ..] => p.monitor.fail.push(d.clone()),
        _ => cx.diags.error(d.line, "monitor: нужно monitor fail if|unless <условие>"),
    }
}

/// The alternatives of a `monitor fail`, each for a rule of its own: `||` binds less than the AND that joins
/// the probe to the condition.
fn groups(d: &Directive) -> impl Iterator<Item = &str> {
    cond::alternatives(&d.words[3..]).filter_map(|group| Some(&d.src[group.first()?.start..group.last()?.end]))
}

/// Puts the rules of the section's monitor in front of its other rules.
pub(super) fn rules(p: &mut Proxy, cx: &mut Ctx<'_>) {
    let monitor = std::mem::take(&mut p.monitor);
    if p.kind == Kind::Defaults {
        return;
    }
    let Some((uri, line)) = monitor.uri else {
        if let Some(d) = monitor.fail.first() {
            cx.diags.warn(d.line, "monitor fail без monitor-uri ничего не делает: пропущено");
        }
        return;
    };
    if p.mode != Mode::Http {
        cx.diags.warn(line, "monitor-uri действует только в mode http: пропущено");
        return;
    }
    let probe = format!("{{ pathq -m str {uri} }}");
    let mut out = Vec::new();
    let unless: Vec<&Directive> = monitor.fail.iter().filter(|d| d.words[2].is("unless")).collect();
    // Two `unless` lines fail when either condition does not hold, which one rule cannot say.
    if let [_, second, ..] = unless.as_slice() {
        cx.diags.error(second.line, "несколько monitor fail unless не переносятся: объедините условия");
    }
    for d in monitor.fail.iter().filter(|d| d.words[2].is("if")) {
        out.extend(groups(d).map(|group| (format!("return {DOWN} if {probe} {group}"), d.line)));
    }
    if let Some(d) = unless.first() {
        out.extend(groups(d).map(|group| (format!("return {OK} if {probe} {group}"), d.line)));
        out.push((format!("return {DOWN} if {probe}"), d.line));
    } else {
        out.push((format!("return {OK} if {probe}"), line));
    }
    let frontend = p.is_frontend();
    let rules = out.into_iter().map(|(text, line)| HttpRule {
        frontend,
        inherited: false,
        action: HttpAction::Verbatim { response: false, text },
        cond: CondSrc::Always,
        line,
    });
    p.http_rules.splice(0..0, rules);
}
