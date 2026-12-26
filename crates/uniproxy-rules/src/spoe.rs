//! Compiled SPOE engines, messages, groups, variable permission checks, and evaluation.
//!
//! `uniproxy-rules` stays decoupled from `uniproxy-config`: callers compile config engines into
//! [`CompiledSpoeEngine`] and put them in a [`SpoeRegistry`], then bind `send-spoe-group` rules
//! via [`RuleSet::bind_spoe`] and attach implicit event rules via [`RuleSet::prepend_spoe_events`].

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use uniproxy_acl::cond::{Condition, Expr, Tri};
use uniproxy_acl::conv::{Scratch, is_var_name};
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::sample::Sample;
use uniproxy_spoe::{Action as SpoeAction, Arg, Data, Message, is_valid_var_name, notify_payload};

use crate::edits::{AgentCall, AgentOutcome, Answer, EditedCtx, Edits, Question, Suspend};

/// HAProxy `SPOE_CTX_ERR_TOO_BIG` (SPOE.txt 2.2 `option set-on-error`).
const ERR_TOO_BIG: u32 = 3;
/// HAProxy `SPOE_CTX_ERR_UNKNOWN`.
const ERR_UNKNOWN: u32 = 255;
/// Minimum SPOP NOTIFY frame header bytes (1 type + 4 flags + 1 stream_id + 1 frame_id).
const MIN_NOTIFY_HEADER: usize = 7;
/// Maximum full variable name length (`char varname[64]` in HAProxy `flt_spoe.c`).
const MAX_VAR_NAME_LEN: usize = 63;
/// Hard ceiling on actions applied from a single ACK frame.
const MAX_ACTIONS_PER_ANSWER: usize = 256;

/// All compiled SPOE engines of a configuration, indexed by engine name.
#[derive(Clone, Default)]
pub struct SpoeRegistry {
    engines: HashMap<String, Arc<CompiledSpoeEngine>>,
}

impl SpoeRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, engine: Arc<CompiledSpoeEngine>) {
        self.engines.insert(engine.name.clone(), engine);
    }

    pub fn get(&self, name: &str) -> Option<&Arc<CompiledSpoeEngine>> {
        self.engines.get(name)
    }

    pub fn is_empty(&self) -> bool {
        self.engines.is_empty()
    }
}

/// One compiled SPOE engine: its variable policy, messages, and groups.
pub struct CompiledSpoeEngine {
    pub name: String,
    pub var_prefix: String,
    pub max_frame_size: u32,
    pub continue_on_error: bool,
    pub force_set_var: bool,
    pub set_on_error: Option<String>,
    pub set_process_time: Option<String>,
    pub set_total_time: Option<String>,
    /// Unscoped variable names explicitly allowed by `register_var_names`.
    pub register_var_names: HashSet<String>,
    /// Full `<scope>.<var_prefix>.<name>` names referenced anywhere in the configuration.
    pub known_vars: HashSet<String>,
    pub messages: Vec<CompiledSpoeMessage>,
    pub groups: Vec<CompiledSpoeGroup>,
}

impl CompiledSpoeEngine {
    /// Indices of messages attached to `event`, in declaration order.
    pub fn event_messages(&self, event: &str) -> Vec<usize> {
        self.messages
            .iter()
            .enumerate()
            .filter_map(|(i, m)| (m.event.as_deref() == Some(event)).then_some(i))
            .collect()
    }

    /// Whether any message of this engine fires on `event`.
    pub fn has_event(&self, event: &str) -> bool {
        self.messages.iter().any(|m| m.event.as_deref() == Some(event))
    }

    /// Index of the named group inside `self.groups`.
    pub fn group_index(&self, name: &str) -> Option<usize> {
        self.groups.iter().position(|g| g.name == name)
    }
}

/// One compiled `spoe-message`.
pub struct CompiledSpoeMessage {
    pub name: String,
    pub event: Option<String>,
    pub cond: Option<Condition>,
    pub args: Vec<(String, Expr)>,
}

/// One compiled `spoe-group`: message indices into `CompiledSpoeEngine::messages`.
pub struct CompiledSpoeGroup {
    pub name: String,
    pub messages: Vec<usize>,
}

/// Scans `text` for references to `<scope>.<var_prefix>.<name>` (for `proc`, `sess`, `txn`,
/// `req`, `res`) and adds valid variable names (up to 63 bytes) into `out`.
///
/// Matches HAProxy's behaviour where any variable referenced anywhere in the configuration is
/// writable by the agent without requiring `force_set_var` or `register_var_names`.
pub fn scan_var_refs(text: &str, var_prefix: &str, out: &mut HashSet<String>) {
    if var_prefix.is_empty() || text.is_empty() {
        return;
    }
    let bytes = text.as_bytes();
    for scope in ["proc.", "sess.", "txn.", "req.", "res."] {
        let needle = format!("{scope}{var_prefix}.");
        let mut from = 0;
        while let Some(rel) = text[from..].find(&needle) {
            let start = from + rel;
            from = start + 1;
            if start > 0 && is_ident_byte(bytes[start - 1]) {
                continue;
            }
            let after = start + needle.len();
            let mut end = after;
            while end < bytes.len() && is_ident_byte(bytes[end]) {
                end += 1;
            }
            if end == after {
                continue;
            }
            let candidate = &text[start..end];
            if candidate.len() <= MAX_VAR_NAME_LEN && is_var_name(candidate) {
                out.insert(candidate.to_owned());
            }
        }
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'.'
}

/// Converts a rule sample to its SPOP wire representation. Missing samples become `Data::Null`.
pub fn sample_to_data(sample: Option<Sample<'_>>) -> Data {
    match sample {
        None => Data::Null,
        Some(Sample::Bool(b)) => Data::Bool(b),
        Some(Sample::Int(v)) => Data::Int64(v),
        Some(Sample::Ip(IpAddr::V4(v4))) => Data::Ipv4(v4),
        Some(Sample::Ip(IpAddr::V6(v6))) => Data::Ipv6(v6),
        Some(Sample::Str(s)) => Data::String(s.into_owned()),
        Some(Sample::Bin(b)) => Data::Binary(b.into_owned()),
    }
}

/// Converts a SPOP typed value to a rule [`Sample`], returning `None` for `Data::Null`
/// (which HAProxy treats as unset). Strings and binary values are capped at `vars::LONGEST`.
pub fn data_to_sample(data: Data) -> Option<Sample<'static>> {
    match data {
        Data::Null => None,
        Data::Bool(b) => Some(Sample::Bool(b)),
        Data::Int32(v) => Some(Sample::Int(i64::from(v))),
        Data::Uint32(v) => Some(Sample::Int(i64::from(v))),
        Data::Int64(v) => Some(Sample::Int(v)),
        Data::Uint64(v) => Some(Sample::Int(v.min(i64::MAX as u64) as i64)),
        Data::Ipv4(v4) => Some(Sample::Ip(IpAddr::V4(v4))),
        Data::Ipv6(v6) => Some(Sample::Ip(IpAddr::V6(v6))),
        Data::String(mut bytes) => {
            if bytes.len() > crate::vars::LONGEST {
                bytes.truncate(crate::vars::LONGEST);
            }
            Some(Sample::Str(Cow::Owned(bytes)))
        }
        Data::Binary(mut bytes) => {
            if bytes.len() > crate::vars::LONGEST {
                bytes.truncate(crate::vars::LONGEST);
            }
            Some(Sample::Bin(Cow::Owned(bytes)))
        }
    }
}

/// Evaluation mode for a SPOE call: HTTP rules resume by index across stages sharing one
/// `Edits`, while TCP rules may re-run a single `RuleSet` from index 0 across chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpoeMode {
    Http,
    Tcp { may_change: bool },
}

/// Evaluates a single SPOE event or group call at rule `index`.
///
/// Returns `true` if evaluation must suspend (waiting for a lookup answer, an async auth check,
/// or more TCP payload bytes), or `false` if this rule finished and evaluation moves on.
#[allow(clippy::too_many_arguments)]
pub(crate) fn eval_call(
    engine: &CompiledSpoeEngine,
    call: AgentCall,
    message_indices: &[usize],
    once_per_session: bool,
    index: usize,
    ctx: &dyn Ctx,
    scratch: &mut Scratch,
    edits: &mut Edits,
    mode: SpoeMode,
) -> bool {
    let is_tcp = matches!(mode, SpoeMode::Tcp { .. });
    let may_change = matches!(mode, SpoeMode::Tcp { may_change: true });
    if is_tcp && edits.is_spoe_rule_applied(index) {
        return false;
    }

    // It has waited for this answer, whatever its arguments have become meanwhile.
    let waited = edits.take_answered(|q| matches!(q, Question::Agent { engine: of, call: what, .. } if *of == engine.name && *what == call));
    if let Some(answer) = waited {
        let prev_total_ms = EditedCtx::new(ctx, &*edits).spoe_total_ms(&engine.name);
        if is_tcp {
            edits.mark_spoe_rule_applied(index);
        }
        let (outcome, process_ms) = match answer {
            Answer::Agent { outcome, process_ms } => (outcome, process_ms),
            _ => (AgentOutcome::Error(ERR_UNKNOWN), 0),
        };
        apply_outcome(engine, outcome, process_ms, prev_total_ms, once_per_session, ctx, edits);
        return false;
    }

    enum BuildOutcome {
        Ready { built: Vec<Message>, prev_total_ms: u64 },
        Skip,
        SuspendAnswer,
        NeedMore,
    }

    let outcome = {
        let view = EditedCtx::new(ctx, &*edits).with_may_change(may_change);
        if view.spoe_disabled(&engine.name) || (once_per_session && view.spoe_session_done(&engine.name)) {
            BuildOutcome::Skip
        } else {
            let mut built: Vec<Message> = Vec::with_capacity(message_indices.len());
            let mut stop: Option<BuildOutcome> = None;
            'msgs: for &msg_idx in message_indices {
                let Some(msg) = engine.messages.get(msg_idx) else {
                    continue;
                };
                if let Some(cond) = &msg.cond {
                    if may_change {
                        let tri = cond.eval_tri(&view, scratch);
                        if ctx.undecided() {
                            stop = Some(BuildOutcome::SuspendAnswer);
                            break 'msgs;
                        }
                        match tri {
                            Tri::Pass => {}
                            Tri::Fail => continue,
                            Tri::Miss => {
                                stop = Some(BuildOutcome::NeedMore);
                                break 'msgs;
                            }
                        }
                    } else {
                        let matched = cond.eval(&view, scratch);
                        if ctx.undecided() {
                            stop = Some(BuildOutcome::SuspendAnswer);
                            break 'msgs;
                        }
                        if !matched {
                            continue;
                        }
                    }
                }
                let mut args = Vec::with_capacity(msg.args.len());
                for (arg_name, expr) in &msg.args {
                    let sample = if may_change {
                        let (s, changing) = expr.eval_with_change(&view, scratch);
                        if ctx.undecided() {
                            stop = Some(BuildOutcome::SuspendAnswer);
                            break 'msgs;
                        }
                        if changing {
                            stop = Some(BuildOutcome::NeedMore);
                            break 'msgs;
                        }
                        s
                    } else {
                        let s = expr.eval(&view, scratch);
                        if ctx.undecided() {
                            stop = Some(BuildOutcome::SuspendAnswer);
                            break 'msgs;
                        }
                        s
                    };
                    args.push(Arg {
                        name: arg_name.clone(),
                        value: sample_to_data(sample),
                    });
                }
                built.push(Message {
                    name: msg.name.clone(),
                    args,
                });
            }
            match stop {
                Some(early) => early,
                None => BuildOutcome::Ready {
                    built,
                    prev_total_ms: view.spoe_total_ms(&engine.name),
                },
            }
        }
    };

    let (built, prev_total_ms) = match outcome {
        BuildOutcome::Ready { built, prev_total_ms } => (built, prev_total_ms),
        BuildOutcome::Skip => return false,
        BuildOutcome::SuspendAnswer => {
            edits.suspend(Suspend::Answer, index);
            return true;
        }
        BuildOutcome::NeedMore => return true,
    };

    // HAProxy skips sending NOTIFY when no message in the event/group matched its condition.
    if built.is_empty() {
        if once_per_session {
            edits.mark_spoe_session_done(&engine.name);
        }
        return false;
    }

    // Reject frames that already exceed the configured `max_frame_size` before allocating a lookup.
    let too_big = match notify_payload(&built) {
        Ok(payload) => payload.len().saturating_add(MIN_NOTIFY_HEADER) > engine.max_frame_size as usize,
        Err(_) => true,
    };
    if too_big {
        if is_tcp {
            edits.mark_spoe_rule_applied(index);
        }
        apply_outcome(
            engine,
            AgentOutcome::Error(ERR_TOO_BIG),
            0,
            prev_total_ms,
            once_per_session,
            ctx,
            edits,
        );
        return false;
    }

    let question = Question::Agent {
        engine: engine.name.clone(),
        call,
        messages: built,
    };
    let answer = edits.answer_to(&question).cloned();
    match answer {
        None => {
            edits.want(question);
            edits.suspend(Suspend::Lookup, index);
            true
        }
        Some(Answer::Agent { outcome, process_ms }) => {
            if is_tcp {
                edits.mark_spoe_rule_applied(index);
            }
            apply_outcome(engine, outcome, process_ms, prev_total_ms, once_per_session, ctx, edits);
            false
        }
        Some(_) => {
            if is_tcp {
                edits.mark_spoe_rule_applied(index);
            }
            apply_outcome(
                engine,
                AgentOutcome::Error(ERR_UNKNOWN),
                0,
                prev_total_ms,
                once_per_session,
                ctx,
                edits,
            );
            false
        }
    }
}

fn apply_outcome(
    engine: &CompiledSpoeEngine,
    outcome: AgentOutcome,
    process_ms: u64,
    prev_total_ms: u64,
    once_per_session: bool,
    ctx: &dyn Ctx,
    edits: &mut Edits,
) {
    if once_per_session {
        edits.mark_spoe_session_done(&engine.name);
    }
    let new_total = prev_total_ms.saturating_add(process_ms);
    edits.set_spoe_total_ms(&engine.name, new_total);

    if let Some(var) = &engine.set_process_time {
        set_engine_txn_var(engine, var, Sample::Int(process_ms.min(i64::MAX as u64) as i64), edits);
    }
    if let Some(var) = &engine.set_total_time {
        set_engine_txn_var(engine, var, Sample::Int(new_total.min(i64::MAX as u64) as i64), edits);
    }

    match outcome {
        AgentOutcome::Actions(actions) => {
            for action in actions.into_iter().take(MAX_ACTIONS_PER_ANSWER) {
                apply_action(engine, action, ctx, edits);
            }
        }
        AgentOutcome::Error(code) => {
            if let Some(var) = &engine.set_on_error {
                set_engine_txn_var(engine, var, Sample::Int(i64::from(code)), edits);
            }
            if !engine.continue_on_error {
                edits.disable_spoe(&engine.name);
            }
        }
    }
}

fn set_engine_txn_var(engine: &CompiledSpoeEngine, var: &str, value: Sample<'static>, edits: &mut Edits) {
    let full = format!("txn.{}.{var}", engine.var_prefix);
    if full.len() <= MAX_VAR_NAME_LEN && is_var_name(&full) {
        edits.set_var(&full, Some(value));
    }
}

fn apply_action(engine: &CompiledSpoeEngine, action: SpoeAction, ctx: &dyn Ctx, edits: &mut Edits) {
    match action {
        SpoeAction::SetVar { scope, name, value } => {
            if !is_valid_var_name(name.as_bytes()) {
                return;
            }
            let full = format!("{}.{}.{}", scope.as_str(), engine.var_prefix, name);
            if full.len() > MAX_VAR_NAME_LEN || !is_var_name(&full) {
                return;
            }
            let existed = {
                let view = EditedCtx::new(ctx, &*edits);
                view.var_existed(&full)
            };
            let allowed = engine.force_set_var
                || engine.register_var_names.contains(&name)
                || engine.known_vars.contains(&full)
                || existed;
            if !allowed {
                return;
            }
            // In HAProxy, Data::Null in SET-VAR acts as UNSET-VAR.
            let sample = data_to_sample(value);
            edits.set_var(&full, sample);
        }
        SpoeAction::UnsetVar { scope, name } => {
            if !is_valid_var_name(name.as_bytes()) {
                return;
            }
            let full = format!("{}.{}.{}", scope.as_str(), engine.var_prefix, name);
            if full.len() > MAX_VAR_NAME_LEN || !is_var_name(&full) {
                return;
            }
            let existed = {
                let view = EditedCtx::new(ctx, &*edits);
                view.var_existed(&full)
            };
            if engine.force_set_var
                || engine.register_var_names.contains(&name)
                || engine.known_vars.contains(&full)
                || existed
            {
                edits.set_var(&full, None);
            }
        }
    }
}
