//! Parsing of rule lines in HAProxy syntax: `<action> [args...] [{ if | unless } <condition>]`.
//!
//! The line is split into words with [`split_words`]. The condition starts at the first word
//! `if` or `unless` after the keyword and is compiled by [`AclSet::condition`]. Every error
//! carries the byte offset of the word it concerns in the line. A word that is quoted or escaped
//! has its offset at its first character in the raw line.

use std::time::Duration;

use regex::bytes::{Regex, RegexBuilder};
use uniproxy_acl::cond::{AclSet, Expr, ParseError, Word, split_words};
use uniproxy_acl::conv::is_var_name;

use crate::edits::{Expect, LogLevel};
use crate::logfmt::LogFmt;
use crate::matrix::{IMPLEMENTED, MATRIX, TCP_IMPLEMENTED, TCP_MATRIX};
use crate::rule::{
    Action, Cookie, ErrorPage, NameMatch, Payload, Phase, Pos, Redirect, RedirectKind, ReplyKind,
    ReplySpec, Rule, RuleError, RuleSet, StickAction, UriPart, Value, VarCond,
};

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
                parse_line(text, acls, phase)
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

/// Whether the first word of `text` is `keyword`.
fn first_word_is(text: &str, keyword: &str) -> bool {
    text.split_whitespace().next() == Some(keyword)
}

/// `inspect-delay <time>`: a time in us, ms, s, m, h or d; a bare number is milliseconds
/// (configuration.txt 2.4). Only the content phases accept it.
fn parse_inspect_delay(text: &str, phase: Phase) -> PResult<Duration> {
    let words = split_words(text)?;
    if !phase.inspects_content() {
        return perr(
            words[0].pos,
            format!("'inspect-delay' is not valid in {} rules", phase.keyword()),
        );
    }
    let Some(time) = words.get(1) else {
        return perr(text.len(), "'inspect-delay' needs a <timeout> argument");
    };
    if let Some(extra) = words.get(2) {
        return if extra.text == "if" || extra.text == "unless" {
            perr(extra.pos, "'inspect-delay' takes no condition")
        } else {
            perr(extra.pos, format!("unexpected argument '{}'", extra.text))
        };
    }
    parse_time(&time.text).ok_or_else(|| ParseError {
        pos: time.pos,
        message: format!("invalid time '{}'", time.text),
    })
}

/// A HAProxy time: digits and an optional unit (`us`, `ms`, `s`, `m`, `h`, `d`). No unit means
/// milliseconds. `None` on a bad form or an overflow.
fn parse_time(text: &str) -> Option<Duration> {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    let value: u64 = text[..digits].parse().ok()?;
    let micros_per = match &text[digits..] {
        "us" => 1,
        "" | "ms" => 1_000,
        "s" => 1_000_000,
        "m" => 60 * 1_000_000,
        "h" => 3_600 * 1_000_000,
        "d" => 86_400 * 1_000_000,
        _ => return None,
    };
    let micros = value.checked_mul(micros_per)?;
    Some(Duration::from_micros(micros))
}

fn parse_line(text: &str, acls: &AclSet, phase: Phase) -> PResult<Option<Rule>> {
    let words = split_words(text)?;
    let Some(kw) = words.first() else {
        return Ok(None);
    };
    let cond_at = words
        .iter()
        .position(|w| w.text == "if" || w.text == "unless")
        .filter(|&i| i > 0);
    let args_end = cond_at.unwrap_or(words.len());
    let condition = match cond_at {
        Some(i) => {
            let start = words[i].pos;
            let cond = acls.condition(&text[start..]).map_err(|e| ParseError {
                pos: start + e.pos,
                message: e.message,
            })?;
            Some(cond)
        }
        None => None,
    };

    let (name, inner) = split_keyword(kw)?;
    let known =
        MATRIX.iter().any(|(k, _)| *k == name) || TCP_MATRIX.iter().any(|(k, _)| *k == name);
    if !known {
        return perr(kw.pos, format!("unknown action '{name}'"));
    }
    if !valid_in(name, phase) {
        return perr(
            kw.pos,
            format!("'{name}' is not valid in {} rules", phase.keyword()),
        );
    }
    let implemented = if phase.is_tcp() {
        TCP_IMPLEMENTED.contains(&name)
    } else {
        IMPLEMENTED.contains(&name)
    };
    if !implemented {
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
    };
    let action = dispatch(&cx)?;
    Ok(Some(Rule { condition, action }))
}

/// Whether the action keyword `name` is valid in `phase`, by the matrix of that phase's family.
fn valid_in(name: &str, phase: Phase) -> bool {
    match (phase.http_column(), phase.tcp_column()) {
        (Some(c), _) => MATRIX
            .iter()
            .find(|(k, _)| *k == name)
            .is_some_and(|(_, f)| f[c]),
        (_, Some(c)) => TCP_MATRIX
            .iter()
            .find(|(k, _)| *k == name)
            .is_some_and(|(_, f)| f[c]),
        _ => false,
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

    fn fmt(&self, w: &Word, backrefs: bool) -> PResult<LogFmt> {
        LogFmt::compile(&w.text, self.acls, backrefs).map_err(|e| ParseError {
            pos: w.pos,
            message: e.message,
        })
    }

    fn expr(&self, w: &Word) -> PResult<Expr> {
        self.acls.expr(&w.text).map_err(|e| ParseError {
            pos: w.pos,
            message: e.message,
        })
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

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn has_ctl(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn dispatch(cx: &Cx) -> PResult<Action> {
    match cx.name {
        "allow" => match cx.args.first() {
            Some(w) => perr(w.pos, "'allow' takes no arguments"),
            None => Ok(Action::Allow),
        },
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
            Ok(Action::TcpReject)
        }
        "silent-drop" => silent_drop(cx),
        "expect-proxy" => expect(cx, Expect::Proxy),
        "expect-netscaler-cip" => expect(cx, Expect::NetScalerCip),
        "switch-mode" => switch_mode(cx),
        "use-service" => use_service(cx),
        "track-sc0" | "track-sc1" | "track-sc2" => track(cx),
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
        "set-src" | "set-dst" => {
            let expr = cx.expr(cx.arg(0, "<expr>")?)?;
            cx.no_more(1)?;
            Ok(if cx.name == "set-src" {
                Action::SetSrc(expr)
            } else {
                Action::SetDst(expr)
            })
        }
        other => perr(cx.kw_pos, format!("not implemented yet: {other}")),
    }
}

/// `no-warn` (accepted and ignored), at argument `from` or nothing.
fn optional_no_warn(cx: &Cx, from: usize) -> PResult<()> {
    match cx.args.get(from) {
        None => Ok(()),
        Some(w) if w.text == "no-warn" => cx.no_more(from + 1),
        Some(w) => perr(w.pos, format!("unexpected argument '{}'", w.text)),
    }
}

/// `silent-drop [rst-ttl <ttl>] [no-warn]` (configuration.txt 4.4).
fn silent_drop(cx: &Cx) -> PResult<Action> {
    let mut rst_ttl = None;
    let mut next = 0;
    if cx.args.first().is_some_and(|w| w.text == "rst-ttl") {
        let Some(v) = cx.args.get(1) else {
            return perr(cx.end, "'rst-ttl' needs a <ttl> value");
        };
        let ttl = v
            .text
            .parse::<u8>()
            .ok()
            .filter(|t| *t >= 1)
            .ok_or_else(|| ParseError {
                pos: v.pos,
                message: "rst-ttl must be 1 to 255".into(),
            })?;
        rst_ttl = Some(ttl);
        next = 2;
    }
    optional_no_warn(cx, next)?;
    Ok(Action::SilentDrop { rst_ttl })
}

/// `expect-proxy layer4`, `expect-netscaler-cip layer4`.
fn expect(cx: &Cx, which: Expect) -> PResult<Action> {
    let w = cx.arg(0, "layer4")?;
    if w.text != "layer4" {
        return perr(w.pos, format!("unsupported '{}', expected layer4", w.text));
    }
    cx.no_more(1)?;
    Ok(Action::Expect(which))
}

/// `switch-mode http [proto <name>]`. Only HTTP upgrades exist.
fn switch_mode(cx: &Cx) -> PResult<Action> {
    let w = cx.arg(0, "<mode>")?;
    if w.text != "http" {
        return perr(w.pos, format!("unsupported switch-mode '{}'", w.text));
    }
    let mut proto = None;
    if let Some(p) = cx.args.get(1) {
        if p.text != "proto" {
            return perr(p.pos, format!("unexpected argument '{}'", p.text));
        }
        proto = Some(cx.arg(2, "<name>")?.text.clone());
        cx.no_more(3)?;
    }
    Ok(Action::SwitchMode { proto })
}

/// `use-service <name>`: the built-in services, and Lua services (`lua.<name>`).
fn use_service(cx: &Cx) -> PResult<Action> {
    let w = cx.arg(0, "<service-name>")?;
    if w.text != "prometheus-exporter" && !w.text.starts_with("lua.") {
        return perr(w.pos, format!("unknown service '{}'", w.text));
    }
    cx.no_more(1)?;
    Ok(Action::UseService(w.text.clone()))
}

/// `track-sc<N> <key> [table <table>]`.
fn track(cx: &Cx) -> PResult<Action> {
    let counter = cx.name.as_bytes()[cx.name.len() - 1] - b'0';
    let expr = cx.expr(cx.arg(0, "<key>")?)?;
    let mut table = None;
    if let Some(w) = cx.args.get(1) {
        if w.text != "table" {
            return perr(w.pos, format!("unexpected argument '{}'", w.text));
        }
        table = Some(cx.arg(2, "<table>")?.text.clone());
        cx.no_more(3)?;
    }
    Ok(Action::Track {
        counter,
        table,
        expr,
    })
}

fn stick(counter: u8, op: StickAction) -> Action {
    Action::Stick { counter, op }
}

/// A stick-counter id in `0..=2`, from the parentheses of `sc-*0(<sc-id>)`-style keywords.
fn bounded_id(cx: &Cx, text: &str, max: u32, what: &str) -> PResult<u8> {
    match text.parse::<u32>() {
        Ok(v) if v <= max => Ok(v as u8),
        _ => perr(cx.kw_pos, format!("{what}, got '{text}'")),
    }
}

fn stick_id(cx: &Cx) -> PResult<u8> {
    let inner = cx.inner()?;
    bounded_id(cx, inner, 2, "the stick-counter id must be 0..2")
}

/// `(<idx>,<sc-id>)` of `sc-inc-gpc`, `sc-add-gpc` and `sc-set-gpt`. Returns `(index, counter)`.
fn stick_ids(cx: &Cx) -> PResult<(u8, u8)> {
    let inner = cx.inner()?;
    let Some((index, counter)) = inner.split_once(',') else {
        return perr(cx.kw_pos, format!("'{}' needs (<idx>,<sc-id>)", cx.name));
    };
    let index = bounded_id(cx, index, 99, "the gpc index must be 0..99")?;
    let counter = bounded_id(cx, counter, 2, "the stick-counter id must be 0..2")?;
    Ok((index, counter))
}

/// The `<int> | <expr>` value of `sc-add-gpc` and `sc-set-gpt`.
fn stick_value(cx: &Cx) -> PResult<Value> {
    let w = cx.arg(0, "<int> or <expr>")?;
    let value = if !w.text.is_empty() && w.text.bytes().all(|b| b.is_ascii_digit()) {
        let v = w.text.parse::<u32>().map_err(|_| ParseError {
            pos: w.pos,
            message: "the value must be an unsigned 32-bit integer".into(),
        })?;
        Value::Const(v)
    } else {
        Value::Expr(cx.expr(w)?)
    };
    cx.no_more(1)?;
    Ok(value)
}

/// The value of the argument at `i` for the keyword at `i - 1`.
fn value<'w>(cx: &Cx, args: &'w [Word], i: usize, what: &str) -> PResult<&'w Word> {
    match args.get(i) {
        Some(w) => Ok(w),
        None => perr(cx.end, format!("'{}' needs a {what} argument", cx.name)),
    }
}

fn uri_fmt(cx: &Cx, part: UriPart) -> PResult<Action> {
    let fmt = cx.fmt(cx.arg(0, "<fmt>")?, false)?;
    cx.no_more(1)?;
    Ok(Action::SetUri { part, fmt })
}

fn replace_uri(cx: &Cx, part: UriPart) -> PResult<Action> {
    let re_w = cx.arg(0, "<regex>")?;
    let re = cx.regex(re_w)?;
    let fmt_w = cx.arg(1, "<fmt>")?;
    let fmt = cx.fmt(fmt_w, true)?;
    cx.check_backrefs(&fmt, &re, fmt_w)?;
    cx.no_more(2)?;
    Ok(Action::ReplaceUri { part, re, fmt })
}

fn del_header(cx: &Cx) -> PResult<Action> {
    let name_w = cx.arg(0, "<name>")?;
    let mut method = "str";
    let mut method_w = None;
    let mut next = 1;
    if cx.args.get(1).is_some_and(|w| w.text == "-m") {
        let m = cx.arg(2, "matching method")?;
        method = m.text.as_str();
        method_w = Some(m);
        next = 3;
    }
    cx.no_more(next)?;
    let nm = match method {
        "str" => NameMatch::Str(cx.token(name_w)?),
        "beg" => NameMatch::Beg(cx.token(name_w)?),
        "end" => NameMatch::End(cx.token(name_w)?),
        "sub" => NameMatch::Sub(cx.token(name_w)?),
        "reg" => NameMatch::Reg(cx.regex(name_w)?),
        other => {
            let pos = method_w.map_or(name_w.pos, |w| w.pos);
            return perr(pos, format!("unknown matching method '{other}'"));
        }
    };
    Ok(Action::DelHeader(nm))
}

fn auth(cx: &Cx) -> PResult<Action> {
    let mut realm = String::new();
    let mut i = 0;
    while i < cx.args.len() {
        let w = &cx.args[i];
        match w.text.as_str() {
            "realm" => {
                i += 1;
                realm = value(cx, cx.args, i, "<realm>")?.text.clone();
            }
            "no-warn" => {}
            _ => return perr(w.pos, format!("unexpected argument '{}'", w.text)),
        }
        i += 1;
    }
    Ok(Action::Auth { realm })
}

/// `deny`, `return` and `tarpit` share one argument syntax (configuration.txt 4.4 `return`).
fn reply(cx: &Cx, kind: ReplyKind) -> PResult<Action> {
    let args = cx.args;
    let mut status: Option<u16> = None;
    let mut content_type: Option<(String, usize)> = None;
    let mut payload: Option<(Payload, usize, &'static str)> = None;
    let mut headers: Vec<(String, LogFmt)> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        match w.text.as_str() {
            "status" => {
                i += 1;
                status = Some(status_code(value(cx, args, i, "<code>")?)?);
            }
            "deny_status" if kind != ReplyKind::Return => {
                i += 1;
                status = Some(status_code(value(cx, args, i, "<code>")?)?);
            }
            "content-type" => {
                i += 1;
                let t = value(cx, args, i, "<type>")?;
                if has_ctl(&t.text) {
                    return perr(t.pos, "content-type contains control characters");
                }
                content_type = Some((t.text.clone(), t.pos));
            }
            "default-errorfiles" => set_payload(
                &mut payload,
                Payload::Error(ErrorPage::Default),
                w,
                "default-errorfiles",
            )?,
            "errorfile" => {
                i += 1;
                let p = value(cx, args, i, "<file>")?;
                set_payload(
                    &mut payload,
                    Payload::Error(ErrorPage::File(p.text.clone())),
                    w,
                    "errorfile",
                )?;
            }
            "errorfiles" => {
                i += 1;
                let n = value(cx, args, i, "<name>")?;
                set_payload(
                    &mut payload,
                    Payload::Error(ErrorPage::Named(n.text.clone())),
                    w,
                    "errorfiles",
                )?;
            }
            "file" => {
                i += 1;
                let p = value(cx, args, i, "<file>")?;
                let bytes = std::fs::read(&p.text).map_err(|e| ParseError {
                    pos: p.pos,
                    message: format!("cannot read '{}': {e}", p.text),
                })?;
                set_payload(&mut payload, Payload::Raw(bytes), w, "file")?;
            }
            "lf-file" => {
                i += 1;
                let p = value(cx, args, i, "<file>")?;
                let bytes = std::fs::read(&p.text).map_err(|e| ParseError {
                    pos: p.pos,
                    message: format!("cannot read '{}': {e}", p.text),
                })?;
                let text = String::from_utf8(bytes).map_err(|_| ParseError {
                    pos: p.pos,
                    message: format!("'{}' is not UTF-8", p.text),
                })?;
                let fmt = LogFmt::compile(&text, cx.acls, false).map_err(|e| ParseError {
                    pos: p.pos,
                    message: e.message,
                })?;
                set_payload(&mut payload, Payload::Fmt(fmt), w, "lf-file")?;
            }
            "string" => {
                i += 1;
                let s = value(cx, args, i, "<str>")?;
                set_payload(
                    &mut payload,
                    Payload::Raw(s.text.as_bytes().to_vec()),
                    w,
                    "string",
                )?;
            }
            "lf-string" => {
                i += 1;
                let s = value(cx, args, i, "<fmt>")?;
                let fmt = cx.fmt(s, false)?;
                set_payload(&mut payload, Payload::Fmt(fmt), w, "lf-string")?;
            }
            "hdr" => {
                i += 1;
                let n = value(cx, args, i, "<name>")?;
                let name = cx.token(n)?;
                i += 1;
                let f = value(cx, args, i, "<fmt>")?;
                headers.push((name, cx.fmt(f, false)?));
            }
            "no-warn" => {}
            _ => return perr(w.pos, format!("unexpected argument '{}'", w.text)),
        }
        i += 1;
    }

    let phase = cx.phase;
    let status = status.unwrap_or(match kind {
        ReplyKind::Return => 200,
        ReplyKind::Deny if phase == Phase::Request => 403,
        ReplyKind::Deny => 502,
        ReplyKind::Tarpit => 500,
    });
    let (payload, content_type) = match payload {
        Some((p @ (Payload::Raw(_) | Payload::Fmt(_)), pos, kw)) => {
            let ct = match content_type {
                Some((t, _)) => t,
                None => return perr(pos, format!("'{kw}' needs a 'content-type'")),
            };
            (p, Some(ct))
        }
        Some((p, _, _)) => (p, None),
        None => match kind {
            ReplyKind::Return => (Payload::None, None),
            ReplyKind::Deny | ReplyKind::Tarpit => (Payload::Error(ErrorPage::Default), None),
        },
    };
    Ok(Action::Reply(ReplySpec {
        kind,
        status,
        content_type,
        payload,
        headers,
    }))
}

fn set_payload(
    slot: &mut Option<(Payload, usize, &'static str)>,
    p: Payload,
    w: &Word,
    kw: &'static str,
) -> PResult<()> {
    if slot.is_some() {
        return perr(
            w.pos,
            "only one payload argument (string, file, errorfile...) is allowed",
        );
    }
    *slot = Some((p, w.pos, kw));
    Ok(())
}

fn status_code(w: &Word) -> PResult<u16> {
    let code: u16 = w.text.parse().map_err(|_| ParseError {
        pos: w.pos,
        message: "status code must be a number".into(),
    })?;
    if !(200..=599).contains(&code) {
        return perr(w.pos, "status code must be between 200 and 599");
    }
    Ok(code)
}

fn redirect(cx: &Cx) -> PResult<Action> {
    let kind_w = cx.arg(0, "<type>")?;
    let kind = match kind_w.text.as_str() {
        "location" => RedirectKind::Location,
        "prefix" => RedirectKind::Prefix,
        "scheme" => RedirectKind::Scheme,
        other => return perr(kind_w.pos, format!("unknown redirect type '{other}'")),
    };
    if cx.phase == Phase::Response && kind != RedirectKind::Location {
        return perr(
            kind_w.pos,
            "only 'redirect location' is allowed in http-response rules",
        );
    }
    let target_w = cx.arg(1, "<fmt>")?;
    let target = cx.fmt(target_w, false)?;
    let mut r = Redirect {
        kind,
        target,
        code: 302,
        drop_query: false,
        append_slash: false,
        keep_query: false,
        ignore_empty: false,
        cookies: Vec::new(),
    };
    let args = cx.args;
    let mut i = 2;
    while i < args.len() {
        let w = &args[i];
        match w.text.as_str() {
            "code" => {
                i += 1;
                let c = value(cx, args, i, "<code>")?;
                r.code = match c.text.as_str() {
                    "301" | "302" | "303" | "307" | "308" => c.text.parse().unwrap_or(302),
                    _ => {
                        return perr(
                            c.pos,
                            "redirect code must be one of 301, 302, 303, 307, 308",
                        );
                    }
                };
            }
            "drop-query" => r.drop_query = true,
            "append-slash" => r.append_slash = true,
            "keep-query" => r.keep_query = true,
            "ignore-empty" => r.ignore_empty = true,
            "set-cookie" => {
                i += 1;
                let c = value(cx, args, i, "<NAME[=value]>")?;
                r.cookies.push(Cookie::Raw(cookie_text(c)?));
            }
            "clear-cookie" => {
                i += 1;
                let c = value(cx, args, i, "<NAME[=]>")?;
                r.cookies.push(Cookie::Clear(cookie_text(c)?));
            }
            "set-cookie-fmt" => {
                i += 1;
                let c = value(cx, args, i, "<fmt>")?;
                r.cookies.push(Cookie::Fmt(cx.fmt(c, false)?));
            }
            _ => return perr(w.pos, format!("unexpected argument '{}'", w.text)),
        }
        i += 1;
    }
    Ok(Action::Redirect(r))
}

fn cookie_text(w: &Word) -> PResult<Vec<u8>> {
    if has_ctl(&w.text) {
        return perr(w.pos, "cookie contains control characters");
    }
    if w.text.split('=').next().unwrap_or("").is_empty() {
        return perr(w.pos, "empty cookie name");
    }
    Ok(w.text.as_bytes().to_vec())
}

fn var_name(cx: &Cx) -> PResult<String> {
    let inner = cx.inner()?;
    let name = inner.split(',').next().unwrap_or("");
    if !is_var_name(name) {
        return perr(cx.kw_pos, format!("invalid variable name '{name}'"));
    }
    Ok(name.to_owned())
}

fn var_conds(cx: &Cx) -> PResult<Vec<VarCond>> {
    let inner = cx.inner()?;
    let mut conds = Vec::new();
    for c in inner.split(',').skip(1) {
        conds.push(match c {
            "ifexists" => VarCond::Exists,
            "ifnotexists" => VarCond::NotExists,
            "ifempty" => VarCond::Empty,
            "ifnotempty" => VarCond::NotEmpty,
            "ifset" => VarCond::Set,
            "ifnotset" => VarCond::NotSet,
            "ifgt" => VarCond::Gt,
            "iflt" => VarCond::Lt,
            other => return perr(cx.kw_pos, format!("unknown set-var condition '{other}'")),
        });
    }
    Ok(conds)
}

fn set_var(cx: &Cx) -> PResult<Action> {
    let name = var_name(cx)?;
    let conds = var_conds(cx)?;
    let expr = cx.expr(cx.arg(0, "<expr>")?)?;
    cx.no_more(1)?;
    Ok(Action::SetVar { name, conds, expr })
}

fn set_var_fmt(cx: &Cx) -> PResult<Action> {
    let name = var_name(cx)?;
    let conds = var_conds(cx)?;
    let fmt = cx.fmt(cx.arg(0, "<fmt>")?, false)?;
    cx.no_more(1)?;
    Ok(Action::SetVarFmt { name, conds, fmt })
}

fn status(cx: &Cx) -> PResult<Action> {
    let w = cx.arg(0, "<status>")?;
    let code: u16 = w.text.parse().map_err(|_| ParseError {
        pos: w.pos,
        message: "status code must be a number".into(),
    })?;
    if !(100..=999).contains(&code) {
        return perr(w.pos, "status code must be between 100 and 999");
    }
    let mut reason = None;
    let mut next = 1;
    if cx.args.get(1).is_some_and(|w| w.text == "reason") {
        let r = cx.arg(2, "<str>")?;
        if has_ctl(&r.text) {
            return perr(r.pos, "reason contains control characters");
        }
        reason = Some(r.text.clone());
        next = 3;
    }
    cx.no_more(next)?;
    Ok(Action::SetStatus { code, reason })
}

fn capture(cx: &Cx) -> PResult<Action> {
    let expr = cx.expr(cx.arg(0, "<sample>")?)?;
    let key = cx.arg(1, "len <length>")?;
    match key.text.as_str() {
        "len" => {
            let n = cx.arg(2, "<length>")?;
            let len: usize = n.text.parse().map_err(|_| ParseError {
                pos: n.pos,
                message: "capture length must be a number".into(),
            })?;
            cx.no_more(3)?;
            Ok(Action::Capture { expr, len })
        }
        "id" => {
            if cx.phase.is_tcp() {
                return perr(key.pos, "capture id is for HTTP rules; TCP captures take len");
            }
            let n = cx.arg(2, "<id>")?;
            let id: usize = n.text.parse().map_err(|_| ParseError {
                pos: n.pos,
                message: "capture id must be a number".into(),
            })?;
            cx.no_more(3)?;
            Ok(Action::CaptureSlot { expr, id, len: usize::MAX })
        }
        other => perr(key.pos, format!("unexpected argument '{other}'")),
    }
}
