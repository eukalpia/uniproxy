//! The TCP rule set (`tcp-request connection|session|content`, `tcp-response content`), following
//! tcp_rules.c: its verdict, its flow, and the rule loop over the TCP actions.

use std::borrow::Cow;

use uniproxy_acl::cond::Tri;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::sample::Sample;
use super::{Flow, resolve};
use crate::logfmt::{RuleInfo, put_sample};
use crate::vars::VarCond;
use crate::edits::{EditedCtx, Edits, StickOp};
use crate::rule::{Action, RuleSet, StickAction};
use super::bandwidth::bandwidth_of;
use super::client::change_client;
use super::value::{Unsettled, number};
use super::stick::{apply_stick, stick_value};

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
    /// `send-retry` (`quic-initial`): the client has to show first that its address is its own.
    SendRetry,
    /// `close` (`tcp-response content`): close the server connection.
    Close,
    /// A rule's condition or action needs bytes that may still arrive. Call again with more
    /// bytes (same [`Edits`]), or with `final_call` once the inspect delay has expired.
    NeedMoreData,
}

/// What one TCP action did, before it is folded into the verdict.
enum TcpFlow {
    Next,
    Stop(TcpVerdict),
    /// The action needs data that may still arrive: wait and run it again.
    Wait,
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
    /// `set-dst`, `expect-proxy`, `capture`, `set-var`) are written to `edits` for the caller to apply.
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
        edits.clear_suspend();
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
                // A rule that misses is run again, and its converters with it.
                edits.settle(tri != Tri::Miss);
                match tri {
                    Tri::Pass => {}
                    Tri::Fail => continue,
                    Tri::Miss => return TcpVerdict::NeedMoreData,
                }
            }
            if let Action::DoLog(profile, to) = &rule.action {
                edits.push_do_log_of_rule(i, profile.clone(), self.phase, to.clone());
                edits.settle(true);
                continue;
            }
            match resolve::ask(&rule.action, i, ctx, scratch, edits, crate::spoe::SpoeMode::Tcp { may_change }) {
                Some(true) => return TcpVerdict::NeedMoreData,
                Some(false) => continue,
                None => {}
            }
            let flow = self.run_tcp(&rule.action, ctx, scratch, edits, may_change);
            edits.settle(!matches!(flow, TcpFlow::Wait));
            match flow {
                TcpFlow::Next => {}
                TcpFlow::Stop(verdict) => {
                    edits.resume = 0;
                    edits.ended_by(&rule.pos);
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
            Action::Reject => TcpFlow::Stop(TcpVerdict::Reject),
            Action::SilentDrop { rst_ttl } => {
                TcpFlow::Stop(TcpVerdict::SilentDrop { rst_ttl: *rst_ttl })
            }
            Action::SendRetry => TcpFlow::Stop(TcpVerdict::SendRetry),
            Action::Close => TcpFlow::Stop(TcpVerdict::Close),
            Action::DoLog(profile, to) => {
                edits.push_do_log(profile.clone(), self.phase, to.clone());
                TcpFlow::Next
            }
            Action::ExpectProxy => {
                edits.expect_proxy();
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
            Action::Capture { expr, id, len } => {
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
                if let (Some(id), Some(mut value)) = (*id, value) {
                    value.truncate(len.unwrap_or(usize::MAX));
                    edits.capture(false, id, value);
                }
                TcpFlow::Next
            }
            Action::SetBandwidth(arg) => {
                let asked = bandwidth_of(arg, &tcp_view(ctx, edits, may_change), scratch);
                match asked {
                    Ok(Some(limit)) => edits.set_bandwidth(limit),
                    Ok(None) => {}
                    Err(Unsettled) => return TcpFlow::Wait,
                }
                TcpFlow::Next
            }
            Action::SetPriority { part, value } => {
                let asked = number(value, &tcp_view(ctx, edits, may_change), scratch);
                match asked {
                    Ok(Some(n)) => edits.set_priority(*part, n),
                    Ok(None) => {}
                    Err(Unsettled) => return TcpFlow::Wait,
                }
                TcpFlow::Next
            }
            // As a capture: a value from bytes that may still grow is not stored yet.
            Action::SetVar { name, conds, expr } => {
                let stored = {
                    let view = tcp_view(ctx, edits, may_change);
                    let (sample, changing) = expr.eval_with_change(&view, scratch);
                    if changing {
                        return TcpFlow::Wait;
                    }
                    match sample {
                        Some(s) if VarCond::all_hold(conds, name, &s, &view) => Some(s.into_owned()),
                        _ => None,
                    }
                };
                if let Some(s) = stored {
                    edits.set_var(name, Some(s));
                }
                TcpFlow::Next
            }
            Action::SetVarFmt { name, conds, fmt } => {
                let stored = {
                    let view = tcp_view(ctx, edits, may_change);
                    if fmt.reads_changing(&view, scratch) {
                        return TcpFlow::Wait;
                    }
                    let mut out = Vec::new();
                    fmt.render_raw(&view, &RuleInfo(&view), scratch, &mut out);
                    let s = Sample::Str(Cow::Owned(out));
                    VarCond::all_hold(conds, name, &s, &view).then_some(s)
                };
                if let Some(s) = stored {
                    edits.set_var(name, Some(s));
                }
                TcpFlow::Next
            }
            Action::Client(action) => match change_client(action, ctx, may_change, scratch, edits) {
                Ok(()) => TcpFlow::Next,
                Err(Unsettled) => TcpFlow::Wait,
            },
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
