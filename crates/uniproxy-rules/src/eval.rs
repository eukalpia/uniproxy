//! Evaluation of a rule list against a request or response (configuration.txt 4.4 rule
//! semantics).
//!
//! Rules run in order. A rule whose condition holds runs its action. A final action ends the
//! evaluation: `allow` with [`Verdict::Continue`], `deny`, `return`, `tarpit`, `auth` and
//! `redirect` with [`Verdict::Respond`]. The others record their effect in [`Edits`] and the
//! next rule runs. Every condition and every format sees the original message with the edits
//! so far laid over it ([`EditedCtx`]), as HAProxy applies actions immediately.

use std::time::Duration;

use regex::bytes::{Captures, Regex};
use std::net::IpAddr;

use uniproxy_acl::cond::Tri;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::sample::Sample;

use crate::edits::{EditedCtx, Edits, StickOp};
use crate::logfmt::{LogFmt, RuleInfo, put_safe, put_sample};
use crate::rule::{
    Action, Cookie, ErrorPage, NameMatch, Payload, Redirect, RedirectKind, ReplyKind, ReplySpec,
    RuleSet, StickAction, UriPart, Value, VarCond,
};
use crate::uri;

/// The outcome of evaluating a rule list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// No rule answered: the message goes on (after `allow`, or when no rule matched).
    Continue,
    /// Stop and answer with this reply instead of forwarding.
    Respond(Reply),
}

/// The outcome of evaluating a TCP rule set (`tcp-request connection|session|content`,
/// `tcp-response content`), following tcp_rules.c.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpVerdict {
    /// No rule decided, and the default applies: the connection or content is accepted.
    Continue,
    /// `accept`: stop, and let the connection or the content through.
    Accept,
    /// `reject`: close the connection without a reply.
    Reject,
    /// `silent-drop [rst-ttl N]`: make the client-facing connection disappear. The caller
    /// decides how (TCP_REPAIR, or an RST with this TTL).
    SilentDrop { rst_ttl: Option<u8> },
    /// `close` (`tcp-response content`): close the server connection.
    Close,
    /// A rule's condition or action needs bytes that may still arrive. Call again with more
    /// bytes (same [`Edits`]), or with `final_call` once the inspect delay has expired.
    NeedMoreData,
    /// `switch-mode http [proto <name>]`: the connection continues as HTTP.
    SwitchHttp { proto: Option<String> },
    /// `use-service <name>`: the caller runs this service on the connection.
    UseService(String),
}

/// What one TCP action did, before it is folded into the verdict.
enum TcpFlow {
    Next,
    Stop(TcpVerdict),
    /// The action needs data that may still arrive: wait and run it again.
    Wait,
}

/// A reply built by `deny`, `return`, `tarpit`, `auth` or `redirect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    /// The default reason phrase for `status`, or empty for an unknown code.
    pub reason: String,
    /// Header fields in order. Values are safe for a header line (see [`crate::logfmt`]).
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub body: Vec<u8>,
    /// How long to hold the request before answering (`tarpit` only).
    pub delay: Option<Duration>,
    /// An error page the HTTP layer must render in place of `body` (`errorfile`,
    /// `errorfiles`, `default-errorfiles`). Headers are not used with an error page.
    pub error_page: Option<ErrorPage>,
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
        if self.phase.is_tcp() {
            return Verdict::Continue;
        }
        for rule in &self.rules {
            if let Some(cond) = &rule.condition {
                let matched = {
                    let view = EditedCtx::new(ctx, &*edits);
                    cond.eval(&view, scratch)
                };
                if !matched {
                    continue;
                }
            }
            match self.run(&rule.action, ctx, scratch, edits) {
                Flow::Next => {}
                Flow::Stop(verdict) => return verdict,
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
        match action {
            Action::Allow => return Flow::Stop(Verdict::Continue),
            Action::Reply(spec) => {
                let delay = (spec.kind == ReplyKind::Tarpit).then_some(self.tarpit_delay);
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
                let reply = Reply {
                    status: 401,
                    reason: reason_phrase(401).to_owned(),
                    headers: vec![(b"WWW-Authenticate".to_vec(), value)],
                    body: Vec::new(),
                    delay: None,
                    error_page: None,
                };
                return Flow::Stop(Verdict::Respond(reply));
            }
            Action::SetHeader { name, fmt } => {
                let value = render(fmt, &EditedCtx::new(ctx, &*edits), scratch, None);
                let list = edits.headers_mut(response, ctx);
                list.retain(|(n, _)| !n.eq_ignore_ascii_case(name.as_bytes()));
                list.push((name.as_bytes().to_vec(), value));
            }
            Action::AddHeader { name, fmt } => {
                let value = render(fmt, &EditedCtx::new(ctx, &*edits), scratch, None);
                edits
                    .headers_mut(response, ctx)
                    .push((name.as_bytes().to_vec(), value));
            }
            Action::DelHeader(matcher) => {
                edits
                    .headers_mut(response, ctx)
                    .retain(|(n, _)| !matcher.matches(n));
            }
            Action::ReplaceHeader {
                name,
                re,
                fmt,
                per_value,
            } => {
                let updates = {
                    let view = EditedCtx::new(ctx, &*edits);
                    header_updates(&view, response, name, re, fmt, *per_value, scratch)
                };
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
                edits.set_uri(new);
            }
            Action::SetMethod(fmt) => {
                let value = render(fmt, &EditedCtx::new(ctx, &*edits), scratch, None);
                edits.set_method(value);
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
                        Some(s) if var_conds_hold(conds, name, &s, &view, ctx, &*edits) => {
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
                    fmt.render(&view, &RuleInfo(&view), scratch, &mut out);
                    let s = Sample::Str(std::borrow::Cow::Owned(out));
                    var_conds_hold(conds, name, &s, &view, ctx, &*edits).then_some(s)
                };
                if let Some(s) = stored {
                    edits.set_var(name, Some(s));
                }
            }
            Action::UnsetVar(name) => edits.set_var(name, None),
            Action::SetLogLevel(level) => edits.set_log_level(*level),
            Action::SetStatus { code, reason } => edits.set_status(*code, reason.clone()),
            Action::CaptureSlot { expr, id, len } => {
                let value = {
                    let view = EditedCtx::new(ctx, &*edits);
                    expr.eval(&view, scratch).map(|s| {
                        let mut out = Vec::new();
                        put_sample(&mut out, s, false);
                        out
                    })
                };
                if let Some(mut value) = value {
                    value.truncate(*len);
                    edits.push_capture_slot(response, *id, value);
                }
            }
            Action::Capture { expr, len } => {
                let value = {
                    let view = EditedCtx::new(ctx, &*edits);
                    expr.eval(&view, scratch).map(|s| {
                        let mut out = Vec::new();
                        put_sample(&mut out, s, false);
                        out
                    })
                };
                if let Some(mut value) = value {
                    value.truncate(*len);
                    edits.push_capture(value);
                }
            }
            // TCP-only actions: the parser never puts them in an HTTP rule set.
            Action::TcpAccept
            | Action::TcpReject
            | Action::SilentDrop { .. }
            | Action::Close
            | Action::Expect(_)
            | Action::SwitchMode { .. }
            | Action::UseService(_)
            | Action::SetSrc(_)
            | Action::SetDst(_) => {}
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

/// Hands a stick action to the context at once, so later rules see its effect.
fn apply_stick(ctx: &dyn Ctx, op: &StickOp) {
    use uniproxy_acl::ctx::StickRequest as R;
    let req = match op {
        StickOp::Track { counter, table, key } => R::Track { counter: *counter, table: table.as_deref(), key },
        StickOp::IncGpc { counter, index } => R::IncGpc { counter: *counter, index: *index },
        StickOp::IncGpcLegacy { counter, gpc } => R::IncGpc { counter: *counter, index: *gpc },
        StickOp::AddGpc { counter, index, value } => R::AddGpc { counter: *counter, index: *index, value: *value },
        StickOp::SetGpt { counter, index, value } => R::SetGpt { counter: *counter, index: *index, value: *value },
    };
    ctx.stick(req);
}

impl RuleSet {
    /// Evaluates a TCP rule set (configuration.txt 4.4 `tcp-request ...` and `tcp-response
    /// content`), following tcp_rules.c.
    ///
    /// `ctx` gives the bytes buffered so far (`req_payload`, `res_payload`). A rule whose
    /// condition or action needs bytes that may still arrive returns [`TcpVerdict::NeedMoreData`]
    /// with the position kept in `edits`. The caller calls again with the same `edits` when more
    /// bytes arrive, and with `final_call = true` once the inspect delay has expired (or the
    /// buffer is full or closed). With `final_call = true`, or with no `inspect-delay`, the
    /// buffered bytes are taken as complete and no rule waits. The connection and session phases
    /// never wait.
    ///
    /// A final verdict, or [`TcpVerdict::Continue`], clears the position, so the same [`Edits`]
    /// can run the phase again. The actions that record requests (`track-sc*`, `sc-*`, `set-src`,
    /// `set-dst`, `expect-*`, `capture`, `set-var`) are written to `edits` for the caller to apply.
    ///
    /// For an HTTP rule set this returns [`TcpVerdict::Continue`] and does nothing.
    pub fn eval_tcp(
        &self,
        ctx: &dyn Ctx,
        scratch: &mut Scratch,
        edits: &mut Edits,
        final_call: bool,
    ) -> TcpVerdict {
        if !self.phase.is_tcp() {
            return TcpVerdict::Continue;
        }
        let final_call =
            final_call || !self.phase.inspects_content() || self.inspect_delay.is_none();
        let may_change = !final_call;
        for (i, rule) in self.rules.iter().enumerate().skip(edits.resume) {
            edits.resume = i;
            if let Some(cond) = &rule.condition {
                let tri = {
                    let view = EditedCtx::new(ctx, &*edits).with_may_change(may_change);
                    cond.eval_tri(&view, scratch)
                };
                match tri {
                    Tri::Pass => {}
                    Tri::Fail => continue,
                    Tri::Miss => return TcpVerdict::NeedMoreData,
                }
            }
            match self.run_tcp(&rule.action, ctx, scratch, edits, may_change) {
                TcpFlow::Next => {}
                TcpFlow::Stop(verdict) => {
                    edits.resume = 0;
                    return verdict;
                }
                TcpFlow::Wait => return TcpVerdict::NeedMoreData,
            }
        }
        edits.resume = 0;
        TcpVerdict::Continue
    }

    fn run_tcp(
        &self,
        action: &Action,
        ctx: &dyn Ctx,
        scratch: &mut Scratch,
        edits: &mut Edits,
        may_change: bool,
    ) -> TcpFlow {
        match action {
            Action::TcpAccept => TcpFlow::Stop(TcpVerdict::Accept),
            Action::TcpReject => TcpFlow::Stop(TcpVerdict::Reject),
            Action::SilentDrop { rst_ttl } => {
                TcpFlow::Stop(TcpVerdict::SilentDrop { rst_ttl: *rst_ttl })
            }
            Action::Close => TcpFlow::Stop(TcpVerdict::Close),
            Action::SwitchMode { proto } => TcpFlow::Stop(TcpVerdict::SwitchHttp {
                proto: proto.clone(),
            }),
            Action::UseService(name) => TcpFlow::Stop(TcpVerdict::UseService(name.clone())),
            Action::Expect(kind) => {
                edits.set_expect(*kind);
                TcpFlow::Next
            }
            Action::Track {
                counter,
                table,
                expr,
            } => {
                let (key, changing) = {
                    let view = EditedCtx::new(ctx, &*edits).with_may_change(may_change);
                    let (s, changing) = expr.eval_with_change(&view, scratch);
                    (s.map(Sample::into_owned), changing)
                };
                if changing {
                    return TcpFlow::Wait;
                }
                if let Some(key) = key {
                    apply_stick(ctx, &StickOp::Track { counter: *counter, table: table.clone(), key: key.clone() });
                    edits.push_stick(StickOp::Track {
                        counter: *counter,
                        table: table.clone(),
                        key,
                    });
                }
                TcpFlow::Next
            }
            Action::Stick { counter, op } => {
                let op = match op {
                    StickAction::IncGpc { index } => StickOp::IncGpc {
                        counter: *counter,
                        index: *index,
                    },
                    StickAction::IncGpcLegacy { gpc } => StickOp::IncGpcLegacy {
                        counter: *counter,
                        gpc: *gpc,
                    },
                    StickAction::AddGpc { index, value } => {
                        match stick_value(value, &tcp_view(ctx, edits, may_change), scratch) {
                            Ok(Some(value)) => StickOp::AddGpc {
                                counter: *counter,
                                index: *index,
                                value,
                            },
                            Ok(None) => return TcpFlow::Next,
                            Err(()) => return TcpFlow::Wait,
                        }
                    }
                    StickAction::SetGpt { index, value } => {
                        match stick_value(value, &tcp_view(ctx, edits, may_change), scratch) {
                            Ok(Some(value)) => StickOp::SetGpt {
                                counter: *counter,
                                index: *index,
                                value,
                            },
                            Ok(None) => return TcpFlow::Next,
                            Err(()) => return TcpFlow::Wait,
                        }
                    }
                };
                apply_stick(ctx, &op);
                edits.push_stick(op);
                TcpFlow::Next
            }
            Action::CaptureSlot { .. } => TcpFlow::Next,
            Action::Capture { expr, len } => {
                let (value, changing) = {
                    let view = EditedCtx::new(ctx, &*edits).with_may_change(may_change);
                    let (s, changing) = expr.eval_with_change(&view, scratch);
                    let value = s.map(|s| {
                        let mut out = Vec::new();
                        put_sample(&mut out, s, false);
                        out
                    });
                    (value, changing)
                };
                if changing {
                    return TcpFlow::Wait;
                }
                if let Some(mut value) = value {
                    value.truncate(*len);
                    edits.push_capture(value);
                }
                TcpFlow::Next
            }
            Action::SetSrc(expr) | Action::SetDst(expr) => {
                let (addr, changing) = {
                    let view = EditedCtx::new(ctx, &*edits).with_may_change(may_change);
                    let (s, changing) = expr.eval_with_change(&view, scratch);
                    (s.and_then(|s| as_ip(&s)), changing)
                };
                if changing {
                    return TcpFlow::Wait;
                }
                if let Some(addr) = addr {
                    match action {
                        Action::SetSrc(_) => edits.set_src(addr),
                        _ => edits.set_dst(addr),
                    }
                }
                TcpFlow::Next
            }
            // Everything else is an HTTP-capable action (`set-var`, `unset-var`, `set-var-fmt`,
            // `set-log-level`) that the shared evaluator runs. A TCP rule set cannot contain the
            // HTTP-only actions, since the parser refuses them.
            other => match self.run(other, ctx, scratch, edits) {
                Flow::Next | Flow::Stop(_) => TcpFlow::Next,
            },
        }
    }
}

/// The context the TCP actions see: the buffered bytes, with the edits laid over them.
fn tcp_view<'a>(ctx: &'a dyn Ctx, edits: &'a Edits, may_change: bool) -> EditedCtx<'a> {
    EditedCtx::new(ctx, edits).with_may_change(may_change)
}

/// A `sc-add-gpc` / `sc-set-gpt` value: `Ok(Some)` for a value in `u32`, `Ok(None)` when the
/// sample is missing or out of range (the action then does nothing, as HAProxy's does), and
/// `Err` when the sample may still change.
fn stick_value(value: &Value, view: &dyn Ctx, scratch: &mut Scratch) -> Result<Option<u32>, ()> {
    match value {
        Value::Const(v) => Ok(Some(*v)),
        Value::Expr(expr) => {
            let (s, changing) = expr.eval_with_change(view, scratch);
            if changing {
                return Err(());
            }
            Ok(match s {
                Some(Sample::Int(i)) => u32::try_from(i).ok(),
                Some(Sample::Bool(b)) => Some(u32::from(b)),
                _ => None,
            })
        }
    }
}

/// An address from a sample: an IP sample, or a string holding one.
fn as_ip(s: &Sample<'_>) -> Option<IpAddr> {
    match s {
        Sample::Ip(ip) => Some(*ip),
        Sample::Str(b) => std::str::from_utf8(b).ok()?.parse().ok(),
        _ => None,
    }
}

impl NameMatch {
    /// Whether a header name matches. Exact, prefix, suffix and substring tests ignore ASCII
    /// case; `reg` is applied as written.
    fn matches(&self, name: &[u8]) -> bool {
        match self {
            NameMatch::Str(s) => name.eq_ignore_ascii_case(s.as_bytes()),
            NameMatch::Beg(s) => {
                name.len() >= s.len() && name[..s.len()].eq_ignore_ascii_case(s.as_bytes())
            }
            NameMatch::End(s) => {
                name.len() >= s.len()
                    && name[name.len() - s.len()..].eq_ignore_ascii_case(s.as_bytes())
            }
            NameMatch::Sub(s) => {
                s.is_empty()
                    || name
                        .windows(s.len())
                        .any(|w| w.eq_ignore_ascii_case(s.as_bytes()))
            }
            NameMatch::Reg(re) => re.is_match(name),
        }
    }
}

/// Renders a format to a fresh buffer, with the captures of a regular expression when given.
fn render(fmt: &LogFmt, ctx: &dyn Ctx, scratch: &mut Scratch, caps: Option<&Captures>) -> Vec<u8> {
    let mut out = Vec::new();
    fmt.render_with(ctx, &RuleInfo(ctx), scratch, caps, &mut out);
    out
}

/// The new `(index, value)` pairs for `replace-header` / `replace-value`, computed against the
/// current view so the format sees the state before this action.
fn header_updates(
    view: &dyn Ctx,
    response: bool,
    name: &str,
    re: &Regex,
    fmt: &LogFmt,
    per_value: bool,
    scratch: &mut Scratch,
) -> Vec<(usize, Vec<u8>)> {
    let count = if response {
        view.res_header_count()
    } else {
        view.req_header_count()
    };
    let mut updates = Vec::new();
    for i in 0..count {
        let header = if response {
            view.res_header(i)
        } else {
            view.req_header(i)
        };
        let Some((n, v)) = header else { continue };
        if !n.eq_ignore_ascii_case(name.as_bytes()) {
            continue;
        }
        if per_value {
            if let Some(new) = replace_each_value(v, re, fmt, view, scratch) {
                updates.push((i, new));
            }
        } else if let Some(caps) = re.captures(v) {
            updates.push((i, render(fmt, view, scratch, Some(&caps))));
        }
    }
    updates
}

/// `replace-value`: each comma-separated value is matched on its text without surrounding
/// blanks, and only that text is replaced. Returns `None` when nothing matched.
fn replace_each_value(
    value: &[u8],
    re: &Regex,
    fmt: &LogFmt,
    view: &dyn Ctx,
    scratch: &mut Scratch,
) -> Option<Vec<u8>> {
    let mut changed = false;
    let mut out = Vec::with_capacity(value.len());
    for (k, part) in value.split(|&b| b == b',').enumerate() {
        if k > 0 {
            out.push(b',');
        }
        let lead = part
            .iter()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        let trail = part[lead..]
            .iter()
            .rev()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        let core = &part[lead..part.len() - trail];
        match re.captures(core) {
            Some(caps) => {
                changed = true;
                out.extend_from_slice(&part[..lead]);
                fmt.render_with(view, &RuleInfo(view), scratch, Some(&caps), &mut out);
                out.extend_from_slice(&part[part.len() - trail..]);
            }
            None => out.extend_from_slice(part),
        }
    }
    changed.then_some(out)
}

/// The request target with one part replaced by `value`.
fn set_uri_part(view: &dyn Ctx, part: UriPart, value: Vec<u8>) -> Vec<u8> {
    let url = view.url().unwrap_or(b"");
    let parts = uri::split(url);
    let no_path = parts.path.is_empty() || parts.path == b"*";
    match part {
        UriPart::Uri => value,
        UriPart::Path if no_path => value,
        UriPart::Path => uri::join(parts.prefix, &value, parts.query),
        UriPart::PathQ if no_path => value,
        UriPart::PathQ => uri::join(parts.prefix, &value, None),
        UriPart::Query => {
            if parts.query.is_none() && value.is_empty() {
                uri::join(parts.prefix, parts.path, None)
            } else {
                uri::join(parts.prefix, parts.path, Some(&value))
            }
        }
    }
}

/// `replace-path`, `replace-pathq`, `replace-uri`: the regex is matched against the part, and a
/// match replaces the whole part with the format. `None` when there is no match.
fn replace_uri_part(
    view: &dyn Ctx,
    part: UriPart,
    re: &Regex,
    fmt: &LogFmt,
    scratch: &mut Scratch,
) -> Option<Vec<u8>> {
    let url = view.url().unwrap_or(b"");
    let parts = uri::split(url);
    match part {
        UriPart::Uri => re
            .captures(url)
            .map(|caps| render(fmt, view, scratch, Some(&caps))),
        UriPart::Path => {
            let caps = re.captures(parts.path)?;
            let new_path = render(fmt, view, scratch, Some(&caps));
            Some(uri::join(parts.prefix, &new_path, parts.query))
        }
        UriPart::PathQ => {
            let subject = uri::join(b"", parts.path, parts.query);
            let caps = re.captures(&subject)?;
            let new = render(fmt, view, scratch, Some(&caps));
            Some(uri::join(parts.prefix, &new, None))
        }
        UriPart::Query => None,
    }
}

/// Whether a `set-var` value passes its `<cond>` list (configuration.txt 7.3.1 `set-var`).
fn var_conds_hold(
    conds: &[VarCond],
    name: &str,
    new: &Sample<'_>,
    view: &dyn Ctx,
    base: &dyn Ctx,
    edits: &Edits,
) -> bool {
    let existed = edits.has_var_entry(name) || base.var(name).is_some();
    let current = view.var(name);
    conds.iter().all(|c| match c {
        VarCond::Exists => existed,
        VarCond::NotExists => !existed,
        VarCond::Set => current.is_some(),
        VarCond::NotSet => current.is_none(),
        VarCond::Empty => is_empty(new),
        VarCond::NotEmpty => !is_empty(new),
        VarCond::Gt => match (current.as_ref(), new) {
            (Some(Sample::Int(cur)), Sample::Int(input)) => cur > input,
            _ => true,
        },
        VarCond::Lt => match (current.as_ref(), new) {
            (Some(Sample::Int(cur)), Sample::Int(input)) => cur < input,
            _ => true,
        },
    })
}

/// Scalars are never empty (7.3.1).
fn is_empty(s: &Sample<'_>) -> bool {
    match s {
        Sample::Str(b) | Sample::Bin(b) => b.is_empty(),
        _ => false,
    }
}

fn build_reply(
    spec: &ReplySpec,
    delay: Option<Duration>,
    view: &dyn Ctx,
    scratch: &mut Scratch,
) -> Reply {
    let mut headers = Vec::new();
    let mut body = Vec::new();
    let mut error_page = None;
    match &spec.payload {
        Payload::None => {}
        Payload::Raw(bytes) => {
            body.extend_from_slice(bytes);
            push_content_type(&mut headers, spec);
        }
        Payload::Fmt(fmt) => {
            fmt.render(view, &RuleInfo(view), scratch, &mut body);
            push_content_type(&mut headers, spec);
        }
        Payload::Error(page) => error_page = Some(page.clone()),
    }
    if error_page.is_none() {
        for (name, fmt) in &spec.headers {
            headers.push((name.as_bytes().to_vec(), render(fmt, view, scratch, None)));
        }
    }
    Reply {
        status: spec.status,
        reason: reason_phrase(spec.status).to_owned(),
        headers,
        body,
        delay,
        error_page,
    }
}

fn push_content_type(headers: &mut Vec<(Vec<u8>, Vec<u8>)>, spec: &ReplySpec) {
    if let Some(ct) = &spec.content_type {
        headers.push((b"Content-Type".to_vec(), ct.as_bytes().to_vec()));
    }
}

/// The redirect reply, or `None` when `ignore-empty` skips an empty target.
fn build_redirect(r: &Redirect, view: &dyn Ctx, scratch: &mut Scratch) -> Option<Reply> {
    let target = render(&r.target, view, scratch, None);
    if r.ignore_empty && target.is_empty() {
        return None;
    }
    let url = view.url().unwrap_or(b"");
    let parts = uri::split(url);
    let mut location = match r.kind {
        RedirectKind::Location => {
            let mut loc = target;
            if let Some(q) = parts.query.filter(|q| r.keep_query && !q.is_empty()) {
                loc.push(if loc.contains(&b'?') { b'&' } else { b'?' });
                loc.extend_from_slice(q);
            }
            loc
        }
        RedirectKind::Prefix => {
            let path_part = uri::join(
                b"",
                parts.path,
                if r.drop_query { None } else { parts.query },
            );
            if target == b"/" {
                path_part
            } else {
                let mut loc = target;
                loc.extend_from_slice(&path_part);
                loc
            }
        }
        RedirectKind::Scheme => {
            let host = header_value(view, b"host").unwrap_or(b"");
            let path = if parts.path.is_empty() || parts.path == b"*" {
                &b"/"[..]
            } else {
                parts.path
            };
            let path_part = uri::join(b"", path, if r.drop_query { None } else { parts.query });
            let mut loc = target;
            loc.extend_from_slice(b"://");
            loc.extend_from_slice(host);
            loc.extend_from_slice(&path_part);
            loc
        }
    };
    if r.drop_query
        && r.append_slash
        && r.kind != RedirectKind::Location
        && !parts.path.ends_with(b"/")
    {
        location.push(b'/');
    }

    let mut headers = Vec::with_capacity(1 + r.cookies.len());
    let mut safe = Vec::with_capacity(location.len());
    put_safe(&mut safe, &location);
    headers.push((b"Location".to_vec(), safe));
    for cookie in &r.cookies {
        let mut value = Vec::new();
        match cookie {
            Cookie::Raw(text) => put_safe(&mut value, text),
            Cookie::Fmt(fmt) => fmt.render(view, &RuleInfo(view), scratch, &mut value),
            Cookie::Clear(text) => {
                put_safe(&mut value, text);
                value.extend_from_slice(b"; Max-Age=0");
            }
        }
        headers.push((b"Set-Cookie".to_vec(), value));
    }
    Some(Reply {
        status: r.code,
        reason: reason_phrase(r.code).to_owned(),
        headers,
        body: Vec::new(),
        delay: None,
        error_page: None,
    })
}

fn header_value<'c>(view: &'c dyn Ctx, name: &[u8]) -> Option<&'c [u8]> {
    (0..view.req_header_count())
        .filter_map(|i| view.req_header(i))
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

/// A quoted-string as RFC 9110 allows it: `"` and `\` are escaped, control bytes encoded.
fn put_quoted_string(out: &mut Vec<u8>, s: &[u8]) {
    out.push(b'"');
    for &b in s {
        if b == b'"' || b == b'\\' {
            out.push(b'\\');
            out.push(b);
        } else {
            put_safe(out, &[b]);
        }
    }
    out.push(b'"');
}

/// The default reason phrase of a status code (RFC 9110 and the codes HAProxy uses).
pub fn reason_phrase(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        410 => "Gone",
        411 => "Length Required",
        413 => "Content Too Large",
        414 => "URI Too Long",
        425 => "Too Early",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}
