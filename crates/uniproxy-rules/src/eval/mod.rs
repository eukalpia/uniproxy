//! Evaluation of a rule list against a request or response (configuration.txt 4.4 rule
//! semantics).
//!
//! Rules run in order. A rule whose condition holds runs its action. A final action ends the
//! evaluation: `allow` with [`Verdict::Continue`], `deny`, `return`, `tarpit`, `auth` and
//! `redirect` with [`Verdict::Respond`], `reject` and `silent-drop` with verdicts of their own. The
//! others record their effect in [`Edits`] and the
//! next rule runs. Every condition and every format sees the original message with the edits
//! so far laid over it ([`EditedCtx`]), as HAProxy applies actions immediately.

use regex::bytes::Captures;
use uniproxy_acl::cast::cast;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::fact::Fact;
use uniproxy_acl::sample::{Kind, Sample};
use self::bandwidth::bandwidth_of;
use self::client::change_client;
use crate::edits::{EditedCtx, Edits, StickOp, Suspend, TimeoutKind};
use crate::logfmt::{LogFmt, RuleInfo, put_sample};
use crate::rule::{Action, Phase, ReplyKind, RuleSet, StickAction};
use crate::vars::VarCond;
use self::headers::{header_updates, replace_uri_part, set_uri_part};
use self::lists::change_list;
use self::reply::{build_redirect, build_reply, put_quoted_string};
use self::stick::{apply_stick, stick_value};
use self::timing::{retries_of, suspension_of, time_of};
use self::value::number;

mod bandwidth;
mod bin_headers;
pub(crate) use bin_headers::is_immutable;
mod client;
mod from_map;
mod headers;
mod lists;
mod reply;
mod resolve;
mod stick;
mod tcp;
mod timing;
mod value;

pub use reply::{Reply, reason_phrase};
pub use tcp::TcpVerdict;

/// The outcome of evaluating a rule list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// No rule answered: the message goes on (after `allow`, or when no rule matched).
    Continue,
    /// Stop and answer with this reply instead of forwarding.
    Respond(Reply),
    /// `reject`: break off the connection of the client. It gets no answer.
    Reject,
    /// `silent-drop [rst-ttl n]`: the same, and the client is not even to notice. `hops`: how far
    /// a reset may get.
    Vanish { hops: Option<u8> },
}

enum Flow {
    Next,
    Stop(Verdict),
}

impl RuleSet {
    /// Runs the rules against `ctx`, recording header, path, variable and other changes in
    /// `edits`. Returns the first final action's verdict, or [`Verdict::Continue`].
    ///
    /// For an HTTP rule set. A TCP rule set gives [`Verdict::Continue`] here and nothing is
    /// done; use [`RuleSet::eval_tcp`].
    pub fn eval(&self, ctx: &dyn Ctx, scratch: &mut Scratch, edits: &mut Edits) -> Verdict {
        self.eval_from(ctx, scratch, edits, 0)
    }

    /// As [`RuleSet::eval`], but the rules before `start` are not run: an evaluation that
    /// stopped by [`Edits::suspended`] goes on from [`Edits::resume_at`] with the same `edits`.
    /// So no rule has its effect twice (a list or a stick table would see both).
    pub fn eval_from(&self, ctx: &dyn Ctx, scratch: &mut Scratch, edits: &mut Edits, start: usize) -> Verdict {
        if self.phase.is_tcp() {
            return Verdict::Continue;
        }
        // Resuming: the wait is over. A new wait sets it again.
        edits.clear_suspend();
        edits.set_response(matches!(self.phase, Phase::Response | Phase::AfterResponse));
        for (index, rule) in self.rules.iter().enumerate().skip(start) {
            if let Some(cond) = &rule.condition {
                let matched = {
                    let view = EditedCtx::new(ctx, &*edits);
                    cond.eval(&view, scratch)
                };
                edits.settle(!ctx.undecided());
                if ctx.undecided() {
                    edits.suspend(Suspend::Answer, index);
                    return Verdict::Continue;
                }
                if !matched {
                    continue;
                }
            }
            match resolve::ask(&rule.action, index, ctx, scratch, edits, crate::spoe::SpoeMode::Http) {
                Some(true) => return Verdict::Continue,
                Some(false) => continue,
                None => {}
            }
            // A wait ends the evaluation here, whatever the rules after it do.
            if matches!(rule.action, Action::Pause(_) | Action::WaitForBody { .. }) {
                let suspend = {
                    let view = EditedCtx::new(ctx, &*edits);
                    suspension_of(&rule.action, &view, scratch)
                };
                edits.settle(!ctx.undecided());
                if ctx.undecided() {
                    edits.suspend(Suspend::Answer, index);
                    return Verdict::Continue;
                }
                if let Some(how) = suspend {
                    edits.suspend(how, index + 1);
                    return Verdict::Continue;
                }
                continue;
            }
            let before = rule.asks.then(|| edits.clone());
            let flow = self.run(&rule.action, ctx, scratch, edits);
            edits.settle(!ctx.undecided());
            if ctx.undecided() {
                if let Some(before) = before {
                    *edits = before;
                }
                edits.suspend(Suspend::Answer, index);
                return Verdict::Continue;
            }
            match flow {
                Flow::Next => {}
                Flow::Stop(verdict) => {
                    edits.ended_by(&rule.pos);
                    return verdict;
                }
            }
        }
        Verdict::Continue
    }

    fn run(
        &self,
        action: &Action,
        ctx: &dyn Ctx,
        scratch: &mut Scratch,
        edits: &mut Edits,
    ) -> Flow {
        let response = self.phase.is_response();
        if !matches!(action, Action::EarlyHint { .. }) {
            edits.end_early_hints();
        }
        match action {
            Action::Allow => return Flow::Stop(Verdict::Continue),
            // 0-RTT is never offered, so the handshake is over when the request is read.
            Action::WaitForHandshake => {}
            Action::EarlyHint { name, fmt } => {
                let value = render(fmt, &EditedCtx::new(ctx, &*edits), scratch, None);
                edits.push_early_hint(name.as_bytes(), value);
            }
            Action::Reject => return Flow::Stop(Verdict::Reject),
            Action::SilentDrop { rst_ttl } => return Flow::Stop(Verdict::Vanish { hops: *rst_ttl }),
            Action::Reply(spec) => {
                // `set-timeout tarpit` before the rule replaces the route's delay.
                let delay = (spec.kind == ReplyKind::Tarpit).then(|| edits.timeout(TimeoutKind::Tarpit).unwrap_or(self.tarpit_delay));
                let reply = build_reply(spec, delay, &EditedCtx::new(ctx, &*edits), scratch);
                return Flow::Stop(Verdict::Respond(reply));
            }
            Action::Redirect(r) => {
                return match build_redirect(r, &EditedCtx::new(ctx, &*edits), scratch) {
                    Some(reply) => Flow::Stop(Verdict::Respond(reply)),
                    None => Flow::Next,
                };
            }
            Action::Auth { realm } => {
                let mut value = b"Basic realm=".to_vec();
                put_quoted_string(&mut value, realm.as_bytes());
                // Who speaks to a proxy is asked as by one (RFC 9110 11.7).
                let as_proxy = matches!(ctx.fact(Fact::AsProxy), Some(Sample::Bool(true)));
                let (status, field) = if as_proxy { (407, &b"Proxy-Authenticate"[..]) } else { (401, &b"WWW-Authenticate"[..]) };
                let reply = Reply {
                    status,
                    reason: reason_phrase(status).to_owned(),
                    headers: vec![(field.to_vec(), value)],
                    body: Vec::new(),
                    delay: None,
                    error_page: None,
                    refusal: true,
                };
                return Flow::Stop(Verdict::Respond(reply));
            }
            Action::SetHeader { name, fmt } => {
                let value = render(fmt, &EditedCtx::new(ctx, &*edits), scratch, None);
                if !response && name.eq_ignore_ascii_case("host") && !crate::uri::is_valid_host(&value) {
                    return Flow::Next;
                }
                let list = edits.headers_mut(response, ctx);
                list.retain(|(n, _)| !n.eq_ignore_ascii_case(name.as_bytes()));
                list.push((name.as_bytes().to_vec(), value));
                if !response {
                    edits.note_written(name.as_bytes());
                }
            }
            Action::AddHeader { name, fmt } => {
                let value = render(fmt, &EditedCtx::new(ctx, &*edits), scratch, None);
                let is_host = !response && name.eq_ignore_ascii_case("host");
                if is_host && !crate::uri::is_valid_host(&value) {
                    return Flow::Next;
                }
                let list = edits.headers_mut(response, ctx);
                // A request has one Host (RFC 9112 3.2): the rules after this, the server and the
                // cache all go by the one that was written last.
                if is_host {
                    list.retain(|(n, _)| !n.eq_ignore_ascii_case(b"host"));
                }
                list.push((name.as_bytes().to_vec(), value));
                if !response {
                    edits.note_written(name.as_bytes());
                }
            }
            Action::DelHeader(matcher) => {
                edits
                    .headers_mut(response, ctx)
                    .retain(|(n, _)| !matcher.matches(n));
            }
            Action::BinHeaders { set, expr, prefix } => {
                let block = {
                    let view = EditedCtx::new(ctx, &*edits);
                    expr.eval(&view, scratch).and_then(|s| cast(s, Kind::Bin)).map(|s| match s {
                        Sample::Bin(b) => b.into_owned(),
                        _ => Vec::new(),
                    })
                };
                // A sample that is not there changes nothing, as in HAProxy.
                if let Some(block) = block {
                    let prefix = prefix.as_deref().map(str::as_bytes);
                    if bin_headers::set_or_add(edits, response, ctx, &block, prefix, *set).is_err() {
                        return Flow::Stop(Verdict::Respond(internal_error()));
                    }
                }
            }
            Action::DelBinHeaders { expr, method } => {
                let block = {
                    let view = EditedCtx::new(ctx, &*edits);
                    expr.eval(&view, scratch).and_then(|s| cast(s, Kind::Bin)).map(|s| match s {
                        Sample::Bin(b) => b.into_owned(),
                        _ => Vec::new(),
                    })
                };
                if let Some(block) = block
                    && bin_headers::delete(edits, response, ctx, &block, *method).is_err()
                {
                    return Flow::Stop(Verdict::Respond(internal_error()));
                }
            }
            Action::ReplaceHeader {
                name,
                re,
                fmt,
                per_value,
            } => {
                let mut updates = {
                    let view = EditedCtx::new(ctx, &*edits);
                    header_updates(&view, response, name, re, fmt, *per_value, scratch)
                };
                if !response && name.eq_ignore_ascii_case("host") {
                    updates.retain(|(_, value)| crate::uri::is_valid_host(value));
                }
                if !response && !updates.is_empty() {
                    edits.note_written(name.as_bytes());
                }
                let list = edits.headers_mut(response, ctx);
                for (i, value) in updates {
                    list[i].1 = value;
                }
            }
            Action::SetUri { part, fmt } => {
                let new = {
                    let view = EditedCtx::new(ctx, &*edits);
                    let value = render(fmt, &view, scratch, None);
                    set_uri_part(&view, *part, value)
                };
                if let Some(new) = new {
                    edits.set_uri(new);
                }
            }
            Action::SetMethod(fmt) => {
                let ok = {
                    let view = EditedCtx::new(ctx, &*edits);
                    let value = render(fmt, &view, scratch, None);
                    (is_token(&value) && view.url().is_none_or(|u| crate::uri::is_valid_target(&value, u)))
                        .then_some(value)
                };
                if let Some(value) = ok {
                    edits.set_method(value);
                }
            }
            Action::ReplaceUri { part, re, fmt } => {
                let new = {
                    let view = EditedCtx::new(ctx, &*edits);
                    replace_uri_part(&view, *part, re, fmt, scratch)
                };
                if let Some(new) = new {
                    edits.set_uri(new);
                }
            }
            Action::SetVar { name, conds, expr } => {
                let stored = {
                    let view = EditedCtx::new(ctx, &*edits);
                    match expr.eval(&view, scratch) {
                        Some(s) if VarCond::all_hold(conds, name, &s, &view) => {
                            Some(s.into_owned())
                        }
                        _ => None,
                    }
                };
                if let Some(s) = stored {
                    edits.set_var(name, Some(s));
                }
            }
            Action::SetVarFmt { name, conds, fmt } => {
                let stored = {
                    let view = EditedCtx::new(ctx, &*edits);
                    let mut out = Vec::new();
                    fmt.render_raw(&view, &RuleInfo(&view), scratch, &mut out);
                    let s = Sample::Str(std::borrow::Cow::Owned(out));
                    VarCond::all_hold(conds, name, &s, &view).then_some(s)
                };
                if let Some(s) = stored {
                    edits.set_var(name, Some(s));
                }
            }
            Action::UnsetVar(name) => edits.set_var(name, None),
            Action::SetVarsFromMap { scope, list, kind, max } => from_map::set_from_map(edits, scope, list, *kind, *max),
            Action::ChangeList(c) => change_list(c, ctx, &*edits, scratch),
            Action::SetLogLevel(level) => edits.set_log_level(*level),
            Action::SetStatus { code, reason } => edits.set_status(*code, reason.clone()),
            Action::Capture { expr, id, len } => {
                let value = {
                    let view = EditedCtx::new(ctx, &*edits);
                    expr.eval(&view, scratch).map(|s| {
                        let mut out = Vec::new();
                        put_sample(&mut out, s, false);
                        out
                    })
                };
                if let (Some(id), Some(mut value)) = (*id, value) {
                    value.truncate(len.unwrap_or(usize::MAX));
                    edits.capture(response, id, value);
                }
            }
            Action::Normalize(n) => {
                let new = {
                    let view = EditedCtx::new(ctx, &*edits);
                    view.url().map(|url| crate::uri::normalize::normalize(url, *n))
                };
                match new {
                    Some(Ok(url)) => edits.set_uri(url),
                    // HAProxy answers a target that a strict normalizer refuses with 400.
                    Some(Err(_)) => return Flow::Stop(Verdict::Respond(bad_request())),
                    None => {}
                }
            }
            Action::SetTimeout { kind, time } => {
                let value = {
                    let view = EditedCtx::new(ctx, &*edits);
                    time_of(time, &view, scratch)
                };
                if let Some(d) = value {
                    edits.set_timeout(*kind, d);
                }
            }
            Action::SetRetries(value) => {
                let n = {
                    let view = EditedCtx::new(ctx, &*edits);
                    retries_of(value, &view, scratch)
                };
                if let Some(n) = n {
                    edits.set_retries(n);
                }
            }
            // As in TCP rules: a value that does not come changes nothing.
            Action::SetPriority { part, value } => {
                let asked = number(value, &EditedCtx::new(ctx, &*edits), scratch);
                if let Ok(Some(n)) = asked {
                    edits.set_priority(*part, n);
                }
            }
            Action::DisableL7Retry => edits.disable_l7_retry(),
            Action::SetBandwidth(arg) => {
                let asked = bandwidth_of(arg, &EditedCtx::new(ctx, &*edits), scratch);
                if let Ok(Some(limit)) = asked {
                    edits.set_bandwidth(limit);
                }
            }
            // (Nothing is still to come: `ctx` says so.)
            Action::Client(action) => {
                let _ = change_client(action, ctx, ctx.payload_may_change(), scratch, edits);
            }
            // Stopped in `eval_from`, before `run` sees them.
            Action::Pause(_)
            | Action::WaitForBody { .. }
            | Action::Resolve(_)
            | Action::CheckCert { .. }
            | Action::SpoeEvent { .. }
            | Action::SpoeGroup { .. } => {}
            Action::DoLog(profile, to) => edits.push_do_log(profile.clone(), self.phase, to.clone()),
            // TCP-only actions: the parser never puts them in an HTTP rule set.
            Action::TcpAccept | Action::SendRetry | Action::Close | Action::ExpectProxy => {}
            Action::Track { counter, table, expr } => {
                let key = {
                    let view = EditedCtx::new(ctx, &*edits);
                    expr.eval(&view, scratch).map(Sample::into_owned)
                };
                if let Some(key) = key {
                    let op = StickOp::Track { counter: *counter, table: table.clone(), key };
                    apply_stick(ctx, &op);
                    edits.push_stick(op);
                }
            }
            Action::Stick { counter, op } => {
                let view_value = |value: &_, ctx: &dyn Ctx, edits: &Edits, scratch: &mut Scratch| {
                    stick_value(value, &EditedCtx::new(ctx, edits), scratch).ok().flatten()
                };
                let op = match op {
                    StickAction::IncGpc { index } => Some(StickOp::IncGpc { counter: *counter, index: *index }),
                    StickAction::IncGpcLegacy { gpc } => Some(StickOp::IncGpcLegacy { counter: *counter, gpc: *gpc }),
                    StickAction::AddGpc { index, value } => view_value(value, ctx, edits, scratch)
                        .map(|value| StickOp::AddGpc { counter: *counter, index: *index, value }),
                    StickAction::SetGpt { index, value } => view_value(value, ctx, edits, scratch)
                        .map(|value| StickOp::SetGpt { counter: *counter, index: *index, value }),
                };
                if let Some(op) = op {
                    apply_stick(ctx, &op);
                    edits.push_stick(op);
                }
            }
        }
        Flow::Next
    }
}

/// The answer to a request whose target a strict normalizer refuses: the proxy's 400 page.
fn bad_request() -> Reply {
    Reply {
        status: 400,
        reason: reason_phrase(400).to_owned(),
        headers: Vec::new(),
        body: Vec::new(),
        delay: None,
        error_page: Some(crate::rule::ErrorPage::Default),
        refusal: false,
    }
}

/// The answer to a rule whose action cannot be carried out on what the client sent: HAProxy's
/// `SF_ERR_PRXCOND`, which the client sees as an internal error.
fn internal_error() -> Reply {
    Reply {
        status: 500,
        reason: reason_phrase(500).to_owned(),
        headers: Vec::new(),
        body: Vec::new(),
        delay: None,
        error_page: Some(crate::rule::ErrorPage::Default),
        refusal: false,
    }
}

/// A method is a token (RFC 9110, 5.6.2): one or more of the tchar bytes.
fn is_token(m: &[u8]) -> bool {
    !m.is_empty()
        && m.iter().all(|&b| {
            b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
        })
}

/// Renders a format to a fresh buffer, with the captures of a regular expression when given.
fn render(fmt: &LogFmt, ctx: &dyn Ctx, scratch: &mut Scratch, caps: Option<&Captures>) -> Vec<u8> {
    let mut out = Vec::new();
    fmt.render_with(ctx, &RuleInfo(ctx), scratch, caps, &mut out);
    out
}
