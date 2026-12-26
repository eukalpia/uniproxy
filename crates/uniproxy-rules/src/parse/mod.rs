//! Parsing of rule lines in HAProxy syntax: `<action> [args...] [{ if | unless } <condition>]`.
//!
//! The line is split into words with [`split_words`]. The condition starts at the first word
//! `if` or `unless` after the keyword and is compiled by [`AclSet::condition`]. Every error
//! carries the byte offset of the word it concerns in the line. A word that is quoted or escaped
//! has its offset at its first character in the raw line.

use std::cell::{Cell, RefCell};
use std::sync::Arc;
use std::time::Duration;
use uniproxy_acl::conv::Effect;

use crate::logfmt::LogFmt;
use regex::bytes::{Regex, RegexBuilder};
use uniproxy_acl::cond::{AclSet, Expr, ParseError, Word, split_words};
use crate::edits::{End, LogLevel, Peer, PriorityPart};
use crate::matrix::{IMPLEMENTED, MATRIX, QUIC_IMPLEMENTED, TCP_IMPLEMENTED, TCP_MATRIX};
use crate::rule::{Action, Phase, Pos, ReplyKind, Rule, RuleError, RuleSet, StickAction, UriPart};
use self::bandwidth::set_bandwidth_limit;
use self::flow::{expect_proxy, optional_no_warn};
use self::headers::{bin_headers, capture, del_bin_headers, del_header, replace_uri, uri_fmt};
use self::lists::change_list;
use self::normalize::normalize_uri;
use self::priority::set_priority;
use self::reply::{auth, redirect, reply, silent_drop, status};
use self::stick::{stick, stick_id, stick_ids, stick_value, track, tracked_by};
use self::timing::{disable_l7_retry, pause, set_retries, set_timeout, wait_for_body};
use self::vars::{set_var, set_var_fmt, set_vars_from_map, var_name};
use self::words::{first_word_is, is_tchar, one_line, parse_inspect_delay};

mod bandwidth;
mod do_log;
mod client;
mod flow;
mod headers;
mod lists;
mod normalize;
mod priority;
mod resolve;
mod reply;
mod stick;
mod timing;
mod vars;
mod words;

type PResult<T> = Result<T, ParseError>;

fn perr<T>(pos: usize, message: impl Into<String>) -> PResult<T> {
    Err(ParseError {
        pos,
        message: message.into(),
    })
}

impl RuleSet {
    /// Parses rule lines of `phase`. Each line is the rule text without its `http-request`
    /// (or `http-response`, `http-after-response`, `tcp-request ...`) keyword. Blank and comment
    /// lines are skipped. All errors of all lines are returned.
    ///
    /// In the content phases, `inspect-delay <time>` is a line of its own: it sets the phase's
    /// [`inspect_delay`](RuleSet::inspect_delay) and is not a rule. At most one per phase.
    pub fn parse(
        lines: &[(&str, Pos)],
        acls: &AclSet,
        phase: Phase,
    ) -> Result<RuleSet, Vec<RuleError>> {
        let mut rules = Vec::new();
        let mut errors = Vec::new();
        let mut inspect_delay: Option<Duration> = None;
        for (text, pos) in lines {
            let result = if phase.is_tcp() && first_word_is(text, "inspect-delay") {
                match parse_inspect_delay(text, phase) {
                    Ok(_) if inspect_delay.is_some() => Err(ParseError {
                        pos: 0,
                        message: "'inspect-delay' is already set in this rule set".into(),
                    }),
                    Ok(delay) => {
                        inspect_delay = Some(delay);
                        Ok(None)
                    }
                    Err(e) => Err(e),
                }
            } else {
                parse_line(text, pos, acls, phase)
            };
            match result {
                Ok(Some(rule)) => rules.push(rule),
                Ok(None) => {}
                Err(e) => errors.push(RuleError {
                    pos: pos.clone(),
                    offset: e.pos,
                    message: e.message,
                }),
            }
        }
        if errors.is_empty() {
            Ok(RuleSet {
                phase,
                rules,
                tarpit_delay: Duration::from_secs(5),
                inspect_delay,
            })
        } else {
            Err(errors)
        }
    }
}

/// What the converters of a rule do besides their results.
#[derive(Debug, Default)]
pub(crate) struct Effects {
    /// `set-var` or `unset-var`: the rule changes variables.
    pub(crate) vars: bool,
    /// `capture-req` and `capture-res`: (response?, slot).
    pub(crate) captures: Vec<(bool, usize)>,
    /// `debug`: the rule writes lines.
    pub(crate) debug: bool,
}

impl Effects {
    /// Takes note of the effects that `walk` goes through. An error when `phase` has no place for
    /// one: `at` is where the expression begins.
    fn note(&mut self, phase: Phase, at: usize, walk: impl FnOnce(&mut dyn FnMut(Effect<'_>))) -> PResult<()> {
        let mut wrong = None;
        walk(&mut |effect| {
            let bad = match effect {
                Effect::Var(name) => {
                    self.vars = true;
                    (!vars::scope_allowed(name, phase)).then(|| vars::scope_message(name, phase))
                }
                Effect::Capture { response, id } => {
                    self.captures.push((response, id));
                    phase.is_tcp().then(|| format!("{} is for HTTP rules, not {}", effect.converter(), phase.keyword()))
                }
                Effect::Debug => {
                    self.debug = true;
                    phase.is_tcp().then(|| format!("debug is for HTTP rules, not {}: these have no log line yet", phase.keyword()))
                }
            };
            wrong = wrong.take().or(bad);
        });
        wrong.map_or(Ok(()), |message| perr(at, message))
    }
}

fn parse_line(text: &str, pos: &Pos, acls: &AclSet, phase: Phase) -> PResult<Option<Rule>> {
    let words = split_words(text)?;
    let Some(kw) = words.first() else {
        return Ok(None);
    };
    let cond_at = words
        .iter()
        .position(|w| w.text == "if" || w.text == "unless")
        .filter(|&i| i > 0);
    let args_end = cond_at.unwrap_or(words.len());
    let mut effects = Effects::default();
    let condition = match cond_at {
        Some(i) => {
            let start = words[i].pos;
            let cond = acls.rule_condition(&text[start..]).map_err(|e| ParseError {
                pos: start + e.pos,
                message: e.message,
            })?;
            effects.note(phase, start, |f| cond.effects(f))?;
            Some(cond)
        }
        None => None,
    };

    let (name, inner) = split_keyword(kw)?;
    let known =
        MATRIX.iter().any(|(k, _)| *k == in_matrix(name)) || TCP_MATRIX.iter().any(|(k, _)| *k == in_matrix(name));
    if !known {
        return perr(kw.pos, format!("unknown action '{name}'"));
    }
    if !valid_in(name, phase) {
        return perr(
            kw.pos,
            format!("'{name}' is not valid in {} rules", phase.keyword()),
        );
    }
    let implemented = match phase {
        Phase::QuicInitial => QUIC_IMPLEMENTED,
        _ if phase.is_tcp() => TCP_IMPLEMENTED,
        _ => IMPLEMENTED,
    };
    if !implemented.contains(&in_matrix(name)) {
        return perr(kw.pos, format!("not implemented yet: {name}"));
    }
    let cx = Cx {
        acls,
        phase,
        name,
        inner,
        kw_pos: kw.pos,
        args: &words[1..args_end],
        end: text.len(),
        effects: RefCell::new(effects),
        asks: Cell::new(false),
        no_warn: Cell::new(false),
    };
    let action = dispatch(&cx)?;
    let (asks, no_warn) = (cx.asks.get(), cx.no_warn.get());
    let effects = cx.effects.into_inner();
    Ok(Some(Rule { condition, action, pos: Arc::new(pos.clone()), asks, effects, no_warn }))
}

/// The name of an action in the matrices: there is a row for the first counters only.
fn in_matrix(name: &str) -> &str {
    if tracked_by(name).is_some() { "track-sc0" } else { name }
}

/// Whether the action keyword `name` is valid in `phase`, by the matrix of that phase's family.
fn valid_in(name: &str, phase: Phase) -> bool {
    let name = in_matrix(name);
    match (phase.http_column(), phase.tcp_column()) {
        (Some(c), _) => MATRIX
            .iter()
            .find(|(k, _)| *k == name)
            .is_some_and(|(_, f)| f[c]),
        (_, Some(c)) => TCP_MATRIX
            .iter()
            .find(|(k, _)| *k == name)
            .is_some_and(|(_, f)| f[c]),
        _ => name == "do-log" || QUIC_IMPLEMENTED.contains(&name),
    }
}

/// `set-var(txn.x,ifgt)` is the keyword `set-var` with the parenthesised argument `txn.x,ifgt`.
fn split_keyword(kw: &Word) -> PResult<(&str, Option<&str>)> {
    match kw.text.find('(') {
        None => Ok((&kw.text, None)),
        Some(i) => match kw.text[i + 1..].strip_suffix(')') {
            Some(inner) => Ok((&kw.text[..i], Some(inner))),
            None => perr(kw.pos + i, "missing ')' after the action argument"),
        },
    }
}

/// What an action's parser needs about its line.
struct Cx<'a> {
    acls: &'a AclSet,
    phase: Phase,
    name: &'a str,
    inner: Option<&'a str>,
    kw_pos: usize,
    /// The words between the keyword and the condition.
    args: &'a [Word],
    /// Length of the line, for errors about missing arguments.
    end: usize,
    /// What its converters do, gathered while its expressions are compiled.
    effects: RefCell<Effects>,
    /// Whether any compiled expression or format in the action may ask for an off-thread answer.
    asks: Cell<bool>,
    /// The action has the argument `no-warn`.
    no_warn: Cell<bool>,
}

impl Cx<'_> {
    fn no_more(&self, n: usize) -> PResult<()> {
        match self.args.get(n) {
            Some(w) => perr(w.pos, format!("unexpected argument '{}'", w.text)),
            None => Ok(()),
        }
    }

    fn arg(&self, i: usize, what: &str) -> PResult<&Word> {
        match self.args.get(i) {
            Some(w) => Ok(w),
            None => perr(self.end, format!("'{}' needs a {what} argument", self.name)),
        }
    }

    fn inner(&self) -> PResult<&str> {
        match self.inner {
            Some(s) => Ok(s),
            None => perr(
                self.kw_pos,
                format!("'{}' needs its variable name in parentheses", self.name),
            ),
        }
    }

    pub(super) fn note_fmt(&self, fmt: &LogFmt) {
        if fmt.asks_async() {
            self.asks.set(true);
        }
    }

    pub(super) fn note_expr(&self, expr: &Expr) {
        if matches!(expr.fetch_name(), "http_auth" | "http_auth_group" | "acl") {
            self.asks.set(true);
        }
    }

    fn fmt(&self, w: &Word, backrefs: bool) -> PResult<LogFmt> {
        let fmt = LogFmt::compile_rule(&w.text, self.acls, backrefs).map_err(|e| ParseError {
            pos: w.pos,
            message: e.message,
        })?;
        self.effects.borrow_mut().note(self.phase, w.pos, |f| fmt.effects(f))?;
        self.note_fmt(&fmt);
        Ok(fmt)
    }

    fn expr(&self, w: &Word) -> PResult<Expr> {
        let expr = self.acls.rule_expr(&w.text).map_err(|e| ParseError {
            pos: w.pos,
            message: e.message,
        })?;
        self.effects.borrow_mut().note(self.phase, w.pos, |f| expr.effects(f))?;
        self.note_expr(&expr);
        Ok(expr)
    }

    fn token(&self, w: &Word) -> PResult<String> {
        if !w.text.is_empty() && w.text.bytes().all(is_tchar) {
            Ok(w.text.clone())
        } else {
            perr(w.pos, format!("invalid header name '{}'", w.text))
        }
    }

    fn regex(&self, w: &Word) -> PResult<Regex> {
        RegexBuilder::new(&w.text).build().map_err(|e| ParseError {
            pos: w.pos,
            message: format!("invalid regex: {}", one_line(&e.to_string())),
        })
    }

    /// `\N` in a replacement must name a group of the regular expression.
    fn check_backrefs(&self, fmt: &LogFmt, re: &Regex, w: &Word) -> PResult<()> {
        if let Some(n) = fmt.max_backref() {
            let groups = re.captures_len() - 1;
            if n > groups {
                return perr(
                    w.pos,
                    format!("backreference \\{n} but the regex has {groups} capture group(s)"),
                );
            }
        }
        Ok(())
    }
}

fn dispatch(cx: &Cx) -> PResult<Action> {
    match cx.name {
        "allow" => match cx.args.first() {
            Some(w) => perr(w.pos, "'allow' takes no arguments"),
            None => Ok(Action::Allow),
        },
        "early-hint" => {
            let name_w = cx.arg(0, "<name>")?;
            let name = cx.token(name_w)?;
            // Neither a field that frames the message nor one of the connection is advice.
            if crate::eval::is_immutable(name.as_bytes()) {
                return perr(name_w.pos, format!("early-hint: '{name}' is not for a 103 response"));
            }
            let fmt = cx.fmt(cx.arg(1, "<fmt>")?, false)?;
            cx.no_more(2)?;
            Ok(Action::EarlyHint { name, fmt })
        }
        "wait-for-handshake" => match cx.args.first() {
            Some(w) => perr(w.pos, "'wait-for-handshake' takes no arguments"),
            None => Ok(Action::WaitForHandshake),
        },
        "add-acl" | "del-acl" | "set-map" | "del-map" => change_list(cx),
        "set-bandwidth-limit" => set_bandwidth_limit(cx),
        "deny" => reply(cx, ReplyKind::Deny),
        "return" => reply(cx, ReplyKind::Return),
        "tarpit" => reply(cx, ReplyKind::Tarpit),
        "redirect" => redirect(cx),
        "auth" => auth(cx),
        "set-header" | "add-header" => {
            let name = cx.token(cx.arg(0, "<name>")?)?;
            let fmt = cx.fmt(cx.arg(1, "<fmt>")?, false)?;
            cx.no_more(2)?;
            Ok(if cx.name == "set-header" {
                Action::SetHeader { name, fmt }
            } else {
                Action::AddHeader { name, fmt }
            })
        }
        "del-header" => del_header(cx),
        "set-vars-from-map" => set_vars_from_map(cx),
        "set-headers-bin" => bin_headers(cx, true),
        "add-headers-bin" => bin_headers(cx, false),
        "del-headers-bin" => del_bin_headers(cx),
        "replace-header" | "replace-value" => {
            let name = cx.token(cx.arg(0, "<name>")?)?;
            let re_w = cx.arg(1, "<regex>")?;
            let re = cx.regex(re_w)?;
            let fmt_w = cx.arg(2, "<fmt>")?;
            let fmt = cx.fmt(fmt_w, true)?;
            cx.check_backrefs(&fmt, &re, fmt_w)?;
            cx.no_more(3)?;
            Ok(Action::ReplaceHeader {
                name,
                re,
                fmt,
                per_value: cx.name == "replace-value",
            })
        }
        "set-path" => uri_fmt(cx, UriPart::Path),
        "set-pathq" => uri_fmt(cx, UriPart::PathQ),
        "set-query" => uri_fmt(cx, UriPart::Query),
        "set-uri" => uri_fmt(cx, UriPart::Uri),
        "set-method" => {
            let fmt = cx.fmt(cx.arg(0, "<fmt>")?, false)?;
            cx.no_more(1)?;
            Ok(Action::SetMethod(fmt))
        }
        "replace-path" => replace_uri(cx, UriPart::Path),
        "replace-pathq" => replace_uri(cx, UriPart::PathQ),
        "replace-uri" => replace_uri(cx, UriPart::Uri),
        "set-var" => set_var(cx),
        "set-var-fmt" => set_var_fmt(cx),
        "unset-var" => {
            let name = var_name(cx)?;
            if cx.inner()?.contains(',') {
                return perr(cx.kw_pos, "'unset-var' takes no conditions");
            }
            cx.no_more(0)?;
            Ok(Action::UnsetVar(name))
        }
        "set-log-level" => {
            let w = cx.arg(0, "<level>")?;
            let level = LogLevel::from_name(&w.text).ok_or_else(|| ParseError {
                pos: w.pos,
                message: format!("unknown log level '{}'", w.text),
            })?;
            cx.no_more(1)?;
            Ok(Action::SetLogLevel(level))
        }
        "set-status" => status(cx),
        "capture" => capture(cx),
        "normalize-uri" => normalize_uri(cx),
        "set-timeout" => set_timeout(cx),
        "set-retries" => set_retries(cx),
        "set-priority-class" => set_priority(cx, PriorityPart::Class),
        "set-priority-offset" => set_priority(cx, PriorityPart::Offset),
        "disable-l7-retry" => disable_l7_retry(cx),
        "pause" => pause(cx),
        "wait-for-body" => wait_for_body(cx),
        "do-resolve" => resolve::do_resolve(cx),
        "do-ocsp-request" => resolve::do_ocsp_request(cx),
        "send-spoe-group" => resolve::send_spoe_group(cx),
        "do-log" => do_log::do_log(cx),
        // --- TCP ---
        "accept" => {
            cx.no_more(0)?;
            Ok(Action::TcpAccept)
        }
        "close" => {
            cx.no_more(0)?;
            Ok(Action::Close)
        }
        "reject" => {
            optional_no_warn(cx, 0)?;
            Ok(Action::Reject)
        }
        "silent-drop" => silent_drop(cx),
        "dgram-drop" => {
            cx.no_more(0)?;
            Ok(Action::SilentDrop { rst_ttl: None })
        }
        "send-retry" => {
            cx.no_more(0)?;
            Ok(Action::SendRetry)
        }
        "expect-proxy" => expect_proxy(cx),
        name if let Some(counter) = tracked_by(name) => track(cx, counter),
        "sc-inc-gpc" => {
            let (index, counter) = stick_ids(cx)?;
            cx.no_more(0)?;
            Ok(stick(counter, StickAction::IncGpc { index }))
        }
        "sc-inc-gpc0" | "sc-inc-gpc1" => {
            let counter = stick_id(cx)?;
            cx.no_more(0)?;
            let gpc = u8::from(cx.name == "sc-inc-gpc1");
            Ok(stick(counter, StickAction::IncGpcLegacy { gpc }))
        }
        "sc-add-gpc" => {
            let (index, counter) = stick_ids(cx)?;
            let value = stick_value(cx)?;
            Ok(stick(counter, StickAction::AddGpc { index, value }))
        }
        "sc-set-gpt" => {
            let (index, counter) = stick_ids(cx)?;
            let value = stick_value(cx)?;
            Ok(stick(counter, StickAction::SetGpt { index, value }))
        }
        "sc-set-gpt0" => {
            let counter = stick_id(cx)?;
            let value = stick_value(cx)?;
            Ok(stick(counter, StickAction::SetGpt { index: 0, value }))
        }
        "set-src" => client::address(cx, End::Src),
        "set-dst" => client::address(cx, End::Dst),
        "set-src-port" => client::port(cx, End::Src),
        "set-dst-port" => client::port(cx, End::Dst),
        "set-fc-mark" | "set-mark" => client::mark(cx, Peer::Client),
        "set-fc-tos" | "set-tos" => client::tos(cx, Peer::Client),
        "set-bc-mark" => client::mark(cx, Peer::Server),
        "set-bc-tos" => client::tos(cx, Peer::Server),
        other => perr(cx.kw_pos, format!("not implemented yet: {other}")),
    }
}
