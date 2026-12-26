//! Rule data: phases, positions, errors, and the compiled form of each action.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use regex::bytes::Regex;
use uniproxy_acl::lists::{List, Wanted};
use uniproxy_acl::cond::{Condition, Expr};
use uniproxy_pace::Limit;

use crate::edits::{Edits, End, LogLevel, Peer, PriorityPart, Suspend, TimeoutKind};
use crate::logfmt::LogFmt;
use crate::parse::Effects;
use crate::spoe::{CompiledSpoeEngine, SpoeRegistry};
use crate::uri::normalize::Normalizer;
use crate::vars::VarCond;

/// Which rule list a rule belongs to. Each has its own column of the action matrix (4.3): the
/// HTTP phases have three, the TCP phases have four, and QUIC has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Phase {
    /// `http-request`.
    Request,
    /// `http-response`.
    Response,
    /// `http-after-response`.
    AfterResponse,
    /// `quic-initial`: evaluated on the first datagram of a client, before there is a connection.
    QuicInitial,
    /// `tcp-request connection`: evaluated on the new connection, before any data is read.
    TcpRequestConnection,
    /// `tcp-request session`: evaluated once the session is validated (after the handshakes).
    TcpRequestSession,
    /// `tcp-request content`: evaluated as the request bytes arrive, until a verdict or the
    /// inspect delay.
    TcpRequestContent,
    /// `tcp-response content`: evaluated as the response bytes arrive.
    TcpResponseContent,
}

impl Phase {
    /// The configuration keyword, for messages.
    pub fn keyword(self) -> &'static str {
        match self {
            Phase::Request => "http-request",
            Phase::Response => "http-response",
            Phase::AfterResponse => "http-after-response",
            Phase::QuicInitial => "quic-initial",
            Phase::TcpRequestConnection => "tcp-request connection",
            Phase::TcpRequestSession => "tcp-request session",
            Phase::TcpRequestContent => "tcp-request content",
            Phase::TcpResponseContent => "tcp-response content",
        }
    }

    /// Index into the three-flag rows of the HTTP action matrix; `None` for TCP phases.
    pub(crate) fn http_column(self) -> Option<usize> {
        match self {
            Phase::Request => Some(0),
            Phase::Response => Some(1),
            Phase::AfterResponse => Some(2),
            _ => None,
        }
    }

    /// Index into the four-flag rows of the TCP action matrix (RqCon, RqSes, RqCnt, RsCnt).
    pub(crate) fn tcp_column(self) -> Option<usize> {
        match self {
            Phase::TcpRequestConnection => Some(0),
            Phase::TcpRequestSession => Some(1),
            Phase::TcpRequestContent => Some(2),
            Phase::TcpResponseContent => Some(3),
            _ => None,
        }
    }

    /// Whether this is a rule set about connections, not about the messages of HTTP.
    pub fn is_tcp(self) -> bool {
        self.http_column().is_none()
    }

    /// Whether this phase can wait for more data: the content phases, with an inspect delay.
    pub(crate) fn inspects_content(self) -> bool {
        matches!(self, Phase::TcpRequestContent | Phase::TcpResponseContent)
    }

    /// Whether header and status actions edit the response (`http-response`, `http-after-response`,
    /// and the response content rules).
    pub(crate) fn is_response(self) -> bool {
        !matches!(
            self,
            Phase::Request
                | Phase::QuicInitial
                | Phase::TcpRequestConnection
                | Phase::TcpRequestSession
                | Phase::TcpRequestContent
        )
    }
}

/// Where a rule line came from. The HTTP layer owns the configuration reader and supplies these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pos {
    pub file: String,
    pub line: u32,
}

impl fmt::Display for Pos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.file, self.line)
    }
}

/// A rule error: where the line is, the byte offset inside that line, and the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    pub pos: Pos,
    pub offset: usize,
    pub message: String,
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}, byte {}: {}", self.pos, self.offset, self.message)
    }
}

impl std::error::Error for RuleError {}

/// A compiled rule list for one phase.
pub struct RuleSet {
    pub(crate) phase: Phase,
    pub(crate) rules: Vec<Rule>,
    pub(crate) tarpit_delay: Duration,
    pub(crate) inspect_delay: Option<Duration>,
}

impl RuleSet {
    /// An empty rule set for `phase`.
    pub fn empty(phase: Phase) -> Self {
        Self {
            phase,
            rules: Vec::new(),
            tarpit_delay: Duration::from_secs(5),
            inspect_delay: None,
        }
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// The `tcp-request inspect-delay` (or `tcp-response inspect-delay`) of a content phase: how
    /// long the rules may wait for data before the final call. `None` when not set, and then the
    /// rules are final at once (tcp_rules.c: `!inspect_delay` means no waiting).
    pub fn inspect_delay(&self) -> Option<Duration> {
        self.inspect_delay
    }

    /// The number of rules (blank and comment lines are not rules).
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Whether a rule normalizes the target (`normalize-uri`).
    pub fn normalizes_uri(&self) -> bool {
        self.rules.iter().any(|r| matches!(r.action, Action::Normalize(_)))
    }

    /// The longest time a `wait-for-body` rule waits (zero when there is none), and whether one of
    /// them goes on without the body (`no-fail`).
    pub fn body_wait(&self) -> (Duration, bool) {
        let waits = self.rules.iter().filter_map(|r| match r.action {
            Action::WaitForBody { time, no_fail, .. } => Some((time, no_fail)),
            _ => None,
        });
        waits.fold((Duration::ZERO, false), |(longest, any), (time, no_fail)| (longest.max(time), any || no_fail))
    }

    /// The rules that refuse a request for what its path or query says, which the same request in another
    /// form gets around: where they are, and the fetch.
    pub fn easy_to_bypass(&self) -> impl Iterator<Item = (&Pos, &'static str)> {
        self.rules.iter().filter_map(|rule| {
            let refuses = match &rule.action {
                // (A page may be one that says no.)
                Action::Reply(spec) => spec.kind != ReplyKind::Return || matches!(spec.status, 401 | 403),
                Action::Reject | Action::SilentDrop { .. } | Action::Auth { .. } => true,
                _ => false,
            };
            let fetch = rule.condition.as_ref().filter(|_| refuses && !rule.no_warn)?.met_by_many_forms()?;
            Some((&*rule.pos, fetch))
        })
    }

    /// The rule that an evaluation of this list waits for now, if it does.
    pub fn waiting(&self, edits: &Edits) -> Option<&Arc<Pos>> {
        let at = match edits.suspended()? {
            // These go on with the rule after them, the others are asked again.
            Suspend::Pause(_) | Suspend::Body { .. } | Suspend::Handshake => edits.resume_at().checked_sub(1)?,
            Suspend::Answer | Suspend::Lookup => edits.resume_at(),
        };
        self.rules.get(at).map(|rule| &rule.pos)
    }

    /// Whether a rule leaves something for later: a variable, or the level of the log line.
    pub fn leaves_state(&self) -> bool {
        self.rules.iter().any(|r| {
            r.effects.vars
                || !r.effects.captures.is_empty()
                || matches!(
                    r.action,
                    Action::SetVar { .. }
                        | Action::SetVarFmt { .. }
                        | Action::SetVarsFromMap { .. }
                        | Action::UnsetVar(_)
                        | Action::SetLogLevel(_)
                        | Action::Resolve(_)
                        | Action::CheckCert { .. }
                        | Action::SpoeEvent { .. }
                        | Action::SpoeGroup { .. }
                        | Action::DoLog(..)
                )
        })
    }

    /// Binds every `send-spoe-group` rule in this set to its compiled engine and group.
    /// Returns positioned errors for unknown engines or groups.
    pub fn bind_spoe(&mut self, registry: &SpoeRegistry) -> Result<(), Vec<RuleError>> {
        let mut errors = Vec::new();
        for rule in &mut self.rules {
            if let Action::SpoeGroup { engine, group, bound } = &mut rule.action {
                let Some(compiled) = registry.get(engine) else {
                    errors.push(RuleError {
                        pos: (*rule.pos).clone(),
                        offset: 0,
                        message: format!("send-spoe-group: unknown SPOE engine '{engine}'"),
                    });
                    continue;
                };
                let Some(group_idx) = compiled.group_index(group) else {
                    errors.push(RuleError {
                        pos: (*rule.pos).clone(),
                        offset: 0,
                        message: format!(
                            "send-spoe-group: unknown SPOE group '{group}' in engine '{engine}'"
                        ),
                    });
                    continue;
                };
                *bound = Some((Arc::clone(compiled), group_idx));
            }
        }
        if errors.is_empty() { Ok(()) } else { Err(errors) }
    }

    /// Prepends implicit SPOE event rules in front of this rule set, preserving the order of
    /// `events`. Engines with no messages attached to an event are skipped.
    pub fn prepend_spoe_events(&mut self, events: Vec<(Arc<CompiledSpoeEngine>, &'static str, bool)>) {
        let mut implicit = Vec::new();
        for (engine, event, once_per_session) in events {
            let messages = engine.event_messages(event);
            if messages.is_empty() {
                continue;
            }
            let pos = Arc::new(Pos {
                file: format!("spoe:{}:{event}", engine.name),
                line: 0,
            });
            implicit.push(Rule {
                no_warn: true,
                condition: None,
                action: Action::SpoeEvent {
                    engine,
                    event,
                    messages,
                    once_per_session,
                },
                pos,
                asks: false,
                effects: Effects::default(),
            });
        }
        if !implicit.is_empty() {
            self.rules.splice(0..0, implicit);
        }
    }

    /// The `(engine, group, pos)` pairs named by `send-spoe-group` rules in this set.
    pub fn spoe_groups_used(&self) -> impl Iterator<Item = (&str, &str, &Pos)> {
        self.rules.iter().filter_map(|r| match &r.action {
            Action::SpoeGroup { engine, group, .. } => Some((engine.as_str(), group.as_str(), &*r.pos)),
            _ => None,
        })
    }

    /// The time `tarpit` holds a request before answering. HAProxy takes it from `timeout
    /// tarpit`, or `timeout connect` when that is unset. Defaults to 5 seconds.
    pub fn with_tarpit_delay(mut self, delay: Duration) -> Self {
        self.tarpit_delay = delay;
        self
    }

    pub fn tarpit_delay(&self) -> Duration {
        self.tarpit_delay
    }

    /// Binds the rules to the capture slots, of which `lens` has the lengths: what `capture ...
    /// id n` stores is cut to that of slot `n`, and every `capture ... len` gets a new slot at
    /// the end.
    pub fn bind_captures(mut self, lens: &mut Vec<usize>) -> Self {
        for rule in &mut self.rules {
            match &mut rule.action {
                Action::Capture { id: Some(id), len, .. } if len.is_none() => *len = lens.get(*id).copied(),
                Action::Capture { id: id @ None, len: Some(len), .. } => {
                    *id = Some(lens.len());
                    lens.push(*len);
                }
                _ => {}
            }
        }
        self
    }

    /// The capture slots that the rules fill: before [`bind_captures`](Self::bind_captures),
    /// those that `capture <sample> id <n>` names.
    pub fn capture_ids(&self) -> Vec<usize> {
        self.rules
            .iter()
            .filter_map(|r| match &r.action {
                Action::Capture { id, .. } => *id,
                _ => None,
            })
            .collect()
    }

    /// The slots that `capture-req` and `capture-res` converters of this set store: (response?,
    /// slot). Each is checked against the declared slots of its direction at load.
    pub fn converter_captures(&self) -> Vec<(bool, usize)> {
        self.rules.iter().flat_map(|r| r.effects.captures.iter().copied()).collect()
    }

    /// The `log_profiles` that the `do-log` rules of this set name, with their places.
    pub fn log_profiles_used(&self) -> impl Iterator<Item = (&str, &Pos)> {
        self.rules.iter().filter_map(|r| match &r.action {
            Action::DoLog(Some(name), _) => Some((name.as_str(), &*r.pos)),
            _ => None,
        })
    }

    /// The `loggers` lists that the `do-log to` rules of this set name, with their places.
    pub fn loggers_used(&self) -> impl Iterator<Item = (&str, &Pos)> {
        self.rules.iter().flat_map(|r| match &r.action {
            Action::DoLog(_, to) => to.iter().map(|name| (name.as_str(), &*r.pos)).collect::<Vec<_>>(),
            _ => Vec::new(),
        })
    }

    /// The `resolvers` sections that the `do-resolve` rules of this set name, with their places.
    pub fn resolvers_used(&self) -> impl Iterator<Item = (&str, &Pos)> {
        self.rules.iter().filter_map(|r| match &r.action {
            Action::Resolve(arg) => Some((arg.resolvers.as_str(), &*r.pos)),
            _ => None,
        })
    }

    /// Whether a rule asks for the standing of the client's certificate (`do-ocsp-request`).
    pub fn checks_certs(&self) -> bool {
        self.rules.iter().any(|r| matches!(r.action, Action::CheckCert { .. }))
    }

    /// Whether a rule marks packets (`set-fc-mark`, `set-bc-mark`).
    pub fn marks_packets(&self) -> bool {
        self.rules.iter().any(|r| matches!(r.action, Action::Client(ClientAction::Mark(..))))
    }

    /// Whether a rule of this set writes `debug` lines.
    pub fn uses_debug(&self) -> bool {
        self.rules.iter().any(|r| r.effects.debug)
    }

    /// The error pages this set's `deny` / `return` / `tarpit` rules name (`errorfile`,
    /// `errorfiles`), so the HTTP layer can load them before serving.
    pub fn error_pages(&self) -> Vec<ErrorPage> {
        self.rules
            .iter()
            .filter_map(|r| match &r.action {
                Action::Reply(ReplySpec { payload: Payload::Error(page), .. }) => Some(page.clone()),
                _ => None,
            })
            .collect()
    }
}

impl fmt::Debug for RuleSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleSet")
            .field("phase", &self.phase)
            .field("rules", &self.rules.len())
            .finish()
    }
}

/// One rule: an optional condition and the action to run when it holds.
pub(crate) struct Rule {
    pub(crate) condition: Option<Condition>,
    pub(crate) action: Action,
    /// Where it is written.
    pub(crate) pos: Arc<Pos>,
    /// The action itself (not its condition) may ask for what is not known yet.
    pub(crate) asks: bool,
    /// What the converters of the condition and of the action do.
    pub(crate) effects: Effects,
    /// `no-warn`: whoever wrote it knows that it is no protection by itself.
    pub(crate) no_warn: bool,
}

/// What a rule does. Final actions end evaluation; the others record into `Edits`.
pub(crate) enum Action {
    /// `allow`: final, no reply.
    Allow,
    /// `wait-for-handshake`: what a client has sent as early data goes on when its handshake is over.
    WaitForHandshake,
    /// `early-hint <name> <fmt>`: a field of the 103 response sent before the answer.
    EarlyHint {
        name: String,
        fmt: LogFmt,
    },
    /// `deny`, `return`, `tarpit`: final, a reply.
    Reply(ReplySpec),
    /// `redirect`: final, a reply (unless `ignore-empty` skips it).
    Redirect(Redirect),
    /// `auth`: final, a 401 challenge.
    Auth {
        realm: String,
    },
    SetHeader {
        name: String,
        fmt: LogFmt,
    },
    AddHeader {
        name: String,
        fmt: LogFmt,
    },
    DelHeader(NameMatch),
    /// `set-headers-bin` (`set`) and `add-headers-bin`: a varint block of fields, optionally only
    /// those whose name starts with `prefix`.
    BinHeaders {
        set: bool,
        expr: Expr,
        prefix: Option<String>,
    },
    /// `del-headers-bin`: a varint block of names, matched with `method`.
    DelBinHeaders {
        expr: Expr,
        method: NameKind,
    },
    /// `replace-header` (whole value) or `replace-value` (each comma-separated value).
    ReplaceHeader {
        name: String,
        re: Regex,
        fmt: LogFmt,
        per_value: bool,
    },
    /// `set-path`, `set-pathq`, `set-query`, `set-uri`.
    SetUri {
        part: UriPart,
        fmt: LogFmt,
    },
    SetMethod(LogFmt),
    /// `replace-path`, `replace-pathq`, `replace-uri`.
    ReplaceUri {
        part: UriPart,
        re: Regex,
        fmt: LogFmt,
    },
    SetVar {
        name: String,
        conds: Vec<VarCond>,
        expr: Expr,
    },
    SetVarFmt {
        name: String,
        conds: Vec<VarCond>,
        fmt: LogFmt,
    },
    /// `set-vars-from-map(<scope>,<map>[,<type>])`: a variable `<scope>.<key>` per entry of the
    /// two-column list, at most `max` entries (`tune.vars.from-map.max`, read when it is parsed).
    SetVarsFromMap {
        scope: &'static str,
        list: Arc<List>,
        kind: MapValue,
        max: usize,
    },
    UnsetVar(String),
    /// `add-acl`, `del-acl`, `set-map`, `del-map`.
    ChangeList(ListChange),
    SetLogLevel(LogLevel),
    SetStatus {
        code: u16,
        reason: Option<String>,
    },
    /// `capture <sample> id <n>` stores the sample in the declared slot `n` (HTTP only),
    /// `capture <sample> len <length>` in one of its own. [`RuleSet::bind_captures`] fills in what
    /// is not known here: the length of the one, and the number of the other.
    Capture {
        expr: Expr,
        id: Option<usize>,
        len: Option<usize>,
    },
    /// `reject`: final, the connection is broken off without a reply.
    Reject,
    /// `silent-drop [rst-ttl <ttl>]`: final.
    SilentDrop {
        rst_ttl: Option<u8>,
    },
    /// An action on the connection of the client.
    Client(ClientAction),
    // --- TCP actions. Only valid in the TCP phases; the HTTP evaluator never sees them. ---
    /// `send-retry` (`quic-initial`): final.
    SendRetry,
    /// `accept` (TCP): final.
    TcpAccept,
    /// `close` (`tcp-response content`): final.
    Close,
    /// `expect-proxy layer4`: a PROXY header comes first.
    ExpectProxy,
    /// `track-sc0`, `track-sc1`, `track-sc2 <key> [table <table>]`.
    Track {
        counter: u8,
        table: Option<String>,
        expr: Expr,
    },
    /// The sticky-counter updates `sc-inc-gpc*`, `sc-add-gpc`, `sc-set-gpt*`.
    Stick {
        counter: u8,
        op: StickAction,
    },
    /// `normalize-uri <normalizer>`: rewrites the request target (HTTP request rules).
    Normalize(Normalizer),
    /// `set-timeout <kind> <time or expr>`.
    SetTimeout { kind: TimeoutKind, time: TimeArg },
    /// `set-retries <int or expr>`.
    SetRetries(Value),
    /// `set-priority-class <expr>`, `set-priority-offset <expr>`.
    SetPriority { part: PriorityPart, value: Expr },
    /// `disable-l7-retry`: only connection failures are retried.
    DisableL7Retry,
    /// `pause <time or expr>`: the evaluation stops for the time, then the rules after it run.
    Pause(TimeArg),
    /// `wait-for-body time <time> [at-least <bytes>]`: the evaluation stops until the body is
    /// there (`enough` bytes, or all of it), or the time is over.
    WaitForBody { time: Duration, enough: usize, no_fail: bool },
    /// `set-bandwidth-limit <name> [limit <size or expr>] [period <time or expr>]`.
    SetBandwidth(Box<BandwidthArg>),
    /// `do-resolve(<var>,<resolvers>[,ipv4|ipv6]) <expr>`: the address of the name, into `var`.
    Resolve(Box<ResolveArg>),
    /// `do-ocsp-request status-var <var> [reason-var <var>]`: the standing of the client's certificate.
    CheckCert { status: String, reason: Option<String> },
    /// Implicit SPOE event rule inserted at the front of the phase's rule list.
    SpoeEvent {
        engine: Arc<CompiledSpoeEngine>,
        event: &'static str,
        messages: Vec<usize>,
        once_per_session: bool,
    },
    /// `send-spoe-group <engine> <group> [if|unless ...]`: bound via [`RuleSet::bind_spoe`].
    SpoeGroup {
        engine: String,
        group: String,
        bound: Option<(Arc<CompiledSpoeEngine>, usize)>,
    },
    /// `do-log [profile <name>]`: a line of the log, written when the request ends.
    /// `do-log`: the profile, and the `loggers` lists it goes to (none: the line of the log).
    DoLog(Option<String>, Vec<String>),
}

/// What `do-resolve` has: the variable, the `resolvers` section, the family that goes first, and
/// the expression that gives the name.
pub(crate) struct ResolveArg {
    pub(crate) var: String,
    pub(crate) resolvers: String,
    pub(crate) ipv4_first: bool,
    pub(crate) expr: Expr,
}

/// What an action changes about the connection of the client, or about the packets of the one to the
/// server.
pub(crate) enum ClientAction {
    /// `set-src <expr>`, `set-dst <expr>`.
    Address(End, Expr),
    /// `set-src-port <expr>`, `set-dst-port <expr>`.
    Port(End, Expr),
    /// `set-fc-mark <mark or expr>`, `set-bc-mark <mark or expr>`.
    Mark(Peer, Value),
    /// `set-fc-tos <tos or expr>`, `set-bc-tos <tos or expr>`.
    Tos(Peer, Value),
}

/// What `set-bandwidth-limit` has: a limit of the configuration, and what the rule changes in it.
pub(crate) struct BandwidthArg {
    pub(crate) limit: Arc<Limit>,
    pub(crate) bytes: Option<SizeArg>,
    pub(crate) period: Option<TimeArg>,
    /// Gives the key, where streams share the limit.
    pub(crate) per: Option<Expr>,
}

/// A size of a rule line: a constant, or an expression that gives bytes.
pub(crate) enum SizeArg {
    Const(u64),
    Expr(Expr),
}

/// A time of a rule line: a constant, or an expression that gives milliseconds.
pub(crate) enum TimeArg {
    Const(Duration),
    Expr(Expr),
}

/// The update of a general purpose counter or tag (configuration.txt 4.4 `sc-*`).
pub(crate) enum StickAction {
    /// `sc-inc-gpc(<idx>,<sc-id>)`: the array counter at `index` plus one.
    IncGpc { index: u8 },
    /// `sc-inc-gpc0(<sc-id>)`, `sc-inc-gpc1(<sc-id>)`: the legacy counter `gpc` (0 or 1).
    IncGpcLegacy { gpc: u8 },
    /// `sc-add-gpc(<idx>,<sc-id>) <value>`.
    AddGpc { index: u8, value: Value },
    /// `sc-set-gpt(<idx>,<sc-id>) <value>`, and `sc-set-gpt0(<sc-id>)` with index 0.
    SetGpt { index: u8, value: Value },
}

/// A number of a rule line: a constant, or an expression that gives one.
pub(crate) enum Value {
    Const(u32),
    Expr(Expr),
}

/// Which part of the request target a rewrite touches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UriPart {
    /// The path only.
    Path,
    /// The path and the query, without the `?`-separated scheme and authority.
    PathQ,
    /// The query only (`set-query`).
    Query,
    /// The whole target.
    Uri,
}

/// How the values of `set-vars-from-map` are read (its `<type>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MapValue {
    Str,
    Int,
    Bool,
}

/// The name test of `del-header -m`.
pub(crate) enum NameMatch {
    Str(String),
    Beg(String),
    End(String),
    Sub(String),
    Reg(Regex),
}

/// The matching method of `del-header -m` and `del-headers-bin -m`, without the pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NameKind {
    Str,
    Beg,
    End,
    Sub,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplyKind {
    Deny,
    Return,
    Tarpit,
}

/// The reply of `deny`, `return` and `tarpit`, before rendering.
pub(crate) struct ReplySpec {
    pub(crate) kind: ReplyKind,
    pub(crate) status: u16,
    pub(crate) content_type: Option<String>,
    pub(crate) payload: Payload,
    pub(crate) headers: Vec<(String, LogFmt)>,
}

pub(crate) enum Payload {
    /// `return` without a payload: an empty reply with the status only.
    None,
    /// `string` or `file`: bytes as they are.
    Raw(Vec<u8>),
    /// `lf-string` or `lf-file`: a log-format string.
    Fmt(LogFmt),
    /// `default-errorfiles`, `errorfile`, `errorfiles`: the HTTP layer's error pages.
    Error(ErrorPage),
}

/// An error page the HTTP layer resolves (the proxy's `errorfile`, or an `http-errors` section).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorPage {
    /// The proxy's default error files.
    Default,
    /// A named file, from `errorfile <file>`.
    File(String),
    /// A named `http-errors` section, from `errorfiles <name>`.
    Named(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RedirectKind {
    Location,
    Prefix,
    Scheme,
}

pub(crate) struct Redirect {
    pub(crate) kind: RedirectKind,
    pub(crate) target: LogFmt,
    pub(crate) code: u16,
    pub(crate) drop_query: bool,
    pub(crate) append_slash: bool,
    pub(crate) keep_query: bool,
    pub(crate) ignore_empty: bool,
    pub(crate) cookies: Vec<Cookie>,
}

/// A `Set-Cookie` added by a redirect.
pub(crate) enum Cookie {
    /// `set-cookie NAME[=value]`, as written.
    Raw(Vec<u8>),
    /// `set-cookie-fmt <fmt>`.
    Fmt(LogFmt),
    /// `clear-cookie NAME[=]`: the same text with `; Max-Age=0`.
    Clear(Vec<u8>),
}

/// A rule that changes a map or the file of an ACL.
pub(crate) struct ListChange {
    pub list: Wanted,
    pub key: LogFmt,
    pub what: ListWhat,
}

pub(crate) enum ListWhat {
    Add,
    Remove,
    /// The value.
    Set(LogFmt),
}
