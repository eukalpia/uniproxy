//! What the rules have changed so far, and the overlay that lets later conditions and formats
//! see those changes (HAProxy applies actions immediately, so a rule after `set-header` sees
//! the new header).
//!
//! [`Edits`] holds the state. Header lists are copied from the original message on the first
//! header action, after which they are the authority; before that the original message is
//! used. [`EditedCtx`] presents original plus edits as a [`Ctx`].

use std::borrow::Cow;
use std::cell::RefCell;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::fact::{Fact, Of, Stage};
use uniproxy_acl::sample::Sample;
use uniproxy_syslog::Level;

use crate::rule::Pos;

mod bandwidth;
mod client;
mod do_log;
pub use do_log::DoLog;
mod lookup;
mod priority;
mod spoe;
mod timing;

pub use bandwidth::Bandwidth;
pub(crate) use client::{End, Peer};
pub use client::{ClientEdits, Moved, Packets};
pub use lookup::{AgentCall, AgentOutcome, Answer, Lookup, Question};
use lookup::Lookups;
pub use priority::Priority;
pub(crate) use priority::PriorityPart;
pub use spoe::SpoeEdits;
pub use timing::{MOST_BODY, Suspend, TimeoutKind};

/// The `do-log` calls of an evaluation: the profile, and the rule set.
type DoLogs = Vec<do_log::DoLog>;

/// A header field as name and value bytes.
pub type Header = (Vec<u8>, Vec<u8>);

/// A request to update a stick table entry, recorded by a TCP rule for the caller to apply
/// (configuration.txt 4.4 `track-sc*`, `sc-*`). This crate never touches a stick table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StickOp {
    /// `track-sc<counter> <key> [table <table>]`: track the entry of `key` in `table` (the
    /// proxy's own table when `None`) for the rest of the connection.
    Track {
        counter: u8,
        table: Option<String>,
        key: Sample<'static>,
    },
    /// `sc-inc-gpc(<index>,<counter>)`.
    IncGpc { counter: u8, index: u8 },
    /// `sc-inc-gpc0(<counter>)` (`gpc` 0) and `sc-inc-gpc1(<counter>)` (`gpc` 1).
    IncGpcLegacy { counter: u8, gpc: u8 },
    /// `sc-add-gpc(<index>,<counter>) <value>`.
    AddGpc { counter: u8, index: u8, value: u32 },
    /// `sc-set-gpt(<index>,<counter>) <value>`.
    SetGpt { counter: u8, index: u8, value: u32 },
}

/// What `set-log-level` asks for (configuration.txt 4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    At(Level),
    /// No line at all.
    Silent,
}

impl LogLevel {
    pub fn from_name(name: &str) -> Option<LogLevel> {
        match name {
            "silent" => Some(LogLevel::Silent),
            _ => name.parse().ok().map(LogLevel::At),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            LogLevel::At(level) => level.name(),
            LogLevel::Silent => "silent",
        }
    }

    /// The level of a log line for which the rules asked for `wanted`; `None`: no line. If they
    /// did not ask, a line about something that went wrong (`anomaly`) is an error where
    /// `separate_errors` says so (HAProxy `option log-separate-errors`).
    pub fn of_line(wanted: Option<LogLevel>, anomaly: bool, separate_errors: bool) -> Option<Level> {
        match wanted {
            Some(LogLevel::Silent) => None,
            Some(LogLevel::At(level)) => Some(level),
            None if anomaly && separate_errors => Some(Level::Err),
            None => Some(Level::Info),
        }
    }
}

/// The changes made by a rule set, in the order they were made.
///
/// For the TCP phases the same value also carries the position of an evaluation that is waiting
/// for data (see [`RuleSet::eval_tcp`](crate::RuleSet::eval_tcp)): keep one `Edits` per
/// connection and phase while it waits.
#[derive(Clone, Default)]
pub struct Edits {
    /// Whether the rules that run now are http-response rules (see [`Ctx::in_response`]).
    response: bool,
    req_headers: Option<Vec<Header>>,
    res_headers: Option<Vec<Header>>,
    /// The fields of the request that rules have written.
    wrote: Vec<Vec<u8>>,
    /// `early-hint`: the 103 responses, one per run of consecutive early-hint rules.
    early_hints: Vec<Vec<Header>>,
    /// Whether the last rule that ran was an `early-hint`, so the next one adds to its response.
    hint_open: bool,
    uri: Option<Vec<u8>>,
    method: Option<Vec<u8>>,
    status: Option<u16>,
    reason: Option<String>,
    /// Variables set or unset by this evaluation. `None` is an unset variable.
    vars: Vec<(String, Option<Sample<'static>>)>,
    log_level: Option<LogLevel>,
    captures: Vec<(bool, usize, Vec<u8>)>,
    /// TCP: sticky-counter requests, in rule order. A counter is tracked at most once.
    stick_ops: Vec<StickOp>,
    /// The addresses and the marks of the client's connection.
    client: ClientEdits,
    /// `set-bc-mark`, `set-bc-tos`.
    to_server: Packets,
    /// `expect-proxy`.
    expects_proxy: bool,
    /// TCP: the index of the rule to run next when the evaluation resumes after `NeedMoreData`.
    /// HTTP: the same after a wait, which is in `suspend`.
    pub(crate) resume: usize,
    /// `set-timeout` values, by [`TimeoutKind`].
    timeouts: [Option<Duration>; TimeoutKind::COUNT],
    /// `set-retries`.
    retries: Option<u32>,
    /// `disable-l7-retry`.
    l7_retry_off: bool,
    /// `set-priority-class`, `set-priority-offset`.
    priority: Option<Priority>,
    /// `set-bandwidth-limit`: each limit at most once.
    bandwidth: Vec<Bandwidth>,
    /// The wait that stopped the evaluation, if one did.
    suspend: Option<Suspend>,
    /// `do-resolve` / SPOE: the lookups of the rules. Boxed: most evaluations have none.
    lookups: Option<Box<Lookups>>,
    /// SPOE per-stream state changes. Boxed: `None` when no SPOE rule runs.
    spoe: Option<Box<SpoeEdits>>,
    /// `do-log` calls, in rule order. Boxed: most evaluations make none.
    do_logs: Option<Box<DoLogs>>,
    /// The rules of a TCP set whose `do-log` is already in `do_logs`: a set that is evaluated again
    /// for more bytes runs its rules again, and each `do-log` is asked once.
    do_log_rules: Vec<usize>,
    /// The last rule that ended a list (`last_rule_line`).
    last_rule: Option<Arc<Pos>>,
    /// What the converters of the rule that runs now have written, see [`Edits::settle`].
    written: RefCell<Written>,
}

/// The variables and captures that converters write while a rule is evaluated. Only a view of the
/// edits is at hand then; [`EditedCtx`] shows them at once.
#[derive(Clone, Default)]
struct Written {
    vars: Vec<(String, Option<Sample<'static>>)>,
    captures: Vec<(bool, usize, Vec<u8>)>,
}

impl fmt::Debug for Edits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Edits")
            .field("req_headers", &self.req_headers)
            .field("res_headers", &self.res_headers)
            .field("uri", &self.uri)
            .field("method", &self.method)
            .field("status", &self.status)
            .field("reason", &self.reason)
            .field("vars", &self.vars)
            .field("log_level", &self.log_level)
            .field("captures", &self.captures)
            .field("stick_ops", &self.stick_ops)
            .field("client", &self.client)
            .field("to_server", &self.to_server)
            .field("expects_proxy", &self.expects_proxy)
            .field("resume", &self.resume)
            .finish()
    }
}

/// Whether an application may take both names for the same field: many read `Remote_User` as `Remote-User`.
pub fn same_field(a: &[u8], b: &[u8]) -> bool {
    let plain = |c: &u8| if *c == b'_' { b'-' } else { c.to_ascii_lowercase() };
    a.len() == b.len() && a.iter().map(plain).eq(b.iter().map(plain))
}

impl Edits {
    /// The request header list after the edits, or `None` when no header action changed it.
    pub fn request_headers(&self) -> Option<&[Header]> {
        self.req_headers.as_deref()
    }

    /// Whether a rule has written a field `name` of the request (`set-header`, `add-header`,
    /// `replace-header`), so that it says what the operator wants and not only the client.
    pub fn wrote(&self, name: &[u8]) -> bool {
        self.wrote.iter().any(|n| n.eq_ignore_ascii_case(name))
    }

    pub(crate) fn note_written(&mut self, name: &[u8]) {
        if !self.wrote(name) {
            self.wrote.push(name.to_vec());
        }
    }

    /// Makes the header list of the request one of its own, so that [`Self::replace_fields`] can change
    /// it when `base` is not at hand any more.
    pub fn own_request_headers(&mut self, base: &dyn Ctx) {
        self.headers_mut(false, base);
    }

    /// Puts `fields` in the place of all fields of the request called `names`, however these are spelled:
    /// many an application takes `Remote_User` for `Remote-User`. They count as written by a rule.
    pub fn replace_fields(&mut self, names: &[String], fields: Vec<Header>) {
        let list = self.req_headers.get_or_insert_with(Vec::new);
        list.retain(|(name, _)| !names.iter().any(|n| same_field(name, n.as_bytes())));
        list.extend(fields);
        names.iter().for_each(|n| self.note_written(n.as_bytes()));
    }

    /// The `early-hint` fields, one list per 103 response, in order.
    pub fn early_hints(&self) -> &[Vec<Header>] {
        &self.early_hints
    }

    /// Adds a field to the 103 response that the rules are building, or starts one.
    pub(crate) fn push_early_hint(&mut self, name: &[u8], value: Vec<u8>) {
        if !self.hint_open {
            self.early_hints.push(Vec::new());
            self.hint_open = true;
        }
        if let Some(group) = self.early_hints.last_mut() {
            group.push((name.to_vec(), value));
        }
    }

    /// A rule that is not an `early-hint` ends the 103 response that is being built.
    pub(crate) fn end_early_hints(&mut self) {
        self.hint_open = false;
    }

    /// The response header list after the edits, or `None` when unchanged.
    pub fn response_headers(&self) -> Option<&[Header]> {
        self.res_headers.as_deref()
    }

    /// The request target after `set-path`, `set-query`, `set-uri`, `replace-*`, or `None`.
    pub fn uri(&self) -> Option<&[u8]> {
        self.uri.as_deref()
    }

    /// The method after `set-method`, or `None`.
    pub fn method(&self) -> Option<&[u8]> {
        self.method.as_deref()
    }

    /// The status code after `set-status`, or `None`.
    pub fn status(&self) -> Option<u16> {
        self.status
    }

    /// The reason text given with `set-status ... reason`, or `None` for the default.
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    pub fn log_level(&self) -> Option<LogLevel> {
        self.log_level
    }

    /// Stick-table updates requested by the TCP rules, in order. The caller applies them.
    pub fn stick_ops(&self) -> &[StickOp] {
        &self.stick_ops
    }

    /// What the rules make of the connection of the client. The caller carries it out.
    pub fn client(&self) -> &ClientEdits {
        &self.client
    }

    pub(crate) fn client_mut(&mut self) -> &mut ClientEdits {
        &mut self.client
    }

    /// What the rules want of the packets to the server. The caller connects accordingly.
    pub fn to_server(&self) -> Packets {
        self.to_server
    }

    pub(crate) fn packets_mut(&mut self, to: Peer) -> &mut Packets {
        match to {
            Peer::Client => &mut self.client.packets,
            Peer::Server => &mut self.to_server,
        }
    }

    /// The client sends a PROXY header before anything else (`expect-proxy layer4`).
    pub fn expects_proxy(&self) -> bool {
        self.expects_proxy
    }

    /// Records a sticky-counter update. A `track-sc<N>` for a counter already tracked is ignored,
    /// as HAProxy does: the first track of each counter is the one that counts.
    pub(crate) fn push_stick(&mut self, op: StickOp) {
        if let StickOp::Track { counter, .. } = &op
            && self
                .stick_ops
                .iter()
                .any(|o| matches!(o, StickOp::Track { counter: c, .. } if c == counter))
        {
            return;
        }
        self.stick_ops.push(op);
    }

    pub(crate) fn expect_proxy(&mut self) {
        self.expects_proxy = true;
    }

    /// A variable as set by this evaluation. `None` if it was not set here or was unset.
    pub fn var(&self, name: &str) -> Option<&Sample<'static>> {
        self.vars
            .iter()
            .find(|(n, _)| n == name)
            .and_then(|(_, v)| v.as_ref())
    }

    /// Every variable this evaluation touched: `Some` for a set value, `None` for an unset one.
    pub fn vars(&self) -> impl Iterator<Item = (&str, Option<&Sample<'static>>)> {
        self.vars.iter().map(|(n, v)| (n.as_str(), v.as_ref()))
    }

    /// Whether the variable has an entry here, set or unset.
    pub(crate) fn has_var_entry(&self, name: &str) -> bool {
        self.vars.iter().any(|(n, _)| n == name)
    }

    /// The header list of the message the phase edits, copied from `base` on first use.
    pub(crate) fn headers_mut(&mut self, response: bool, base: &dyn Ctx) -> &mut Vec<Header> {
        let slot = if response {
            &mut self.res_headers
        } else {
            &mut self.req_headers
        };
        slot.get_or_insert_with(|| {
            if response {
                collect(base.res_header_count(), |i| base.res_header(i))
            } else {
                collect(base.req_header_count(), |i| base.req_header(i))
            }
        })
    }

    /// Whether the rules that run now are http-response rules.
    pub(crate) fn set_response(&mut self, response: bool) {
        self.response = response;
    }

    /// The request goes on with this target.
    pub fn set_uri(&mut self, uri: Vec<u8>) {
        self.uri = Some(uri);
    }

    pub(crate) fn set_method(&mut self, method: Vec<u8>) {
        self.method = Some(method);
    }

    pub(crate) fn set_status(&mut self, status: u16, reason: Option<String>) {
        self.status = Some(status);
        self.reason = reason;
    }

    pub(crate) fn set_log_level(&mut self, level: LogLevel) {
        self.log_level = Some(level);
    }

    pub(crate) fn set_var(&mut self, name: &str, value: Option<Sample<'static>>) {
        // The action of a rule is done after its converters: what they wrote is the older value.
        self.written.get_mut().vars.retain(|(n, _)| n != name);
        match self.vars.iter_mut().find(|(n, _)| n == name) {
            Some(entry) => entry.1 = value,
            None => self.vars.push((name.to_owned(), value)),
        }
    }

    /// Forgets the variables of a stream: these edits are of a session that has none.
    pub fn drop_stream_vars(&mut self) {
        self.vars.retain(|(name, _)| matches!(name.split('.').next(), Some("proc" | "sess")));
    }

    /// Keeps what converters have written since the last call, or drops it when their rule is to
    /// run again (`keep` is false).
    pub(crate) fn settle(&mut self, keep: bool) {
        let written = self.written.get_mut();
        if written.vars.is_empty() && written.captures.is_empty() {
            return;
        }
        let Written { vars, captures } = std::mem::take(written);
        if keep {
            vars.into_iter().for_each(|(name, value)| self.set_var(&name, value));
            captures.into_iter().for_each(|(response, id, text)| self.capture(response, id, text));
        }
    }

    /// Stores `value` in capture slot `id` of the request (or response) phase.
    pub(crate) fn capture(&mut self, response: bool, id: usize, value: Vec<u8>) {
        self.written.get_mut().captures.retain(|s| !(s.0 == response && s.1 == id));
        self.captures.retain(|s| !(s.0 == response && s.1 == id));
        self.captures.push((response, id, value));
    }

    /// What `capture` has stored: (response phase?, slot, value).
    pub fn captures(&self) -> &[(bool, usize, Vec<u8>)] {
        &self.captures
    }

    /// A rule ended its list.
    pub(crate) fn ended_by(&mut self, rule: &Arc<Pos>) {
        self.last_rule = Some(Arc::clone(rule));
    }

    /// The last rule that ended a list: `allow`, `deny`, `redirect` and the like.
    pub fn last_rule(&self) -> Option<&Arc<Pos>> {
        self.last_rule.as_ref()
    }

    /// The limits that the rules have changed, and the last rule of an earlier list.
    fn fact(&self, which: Fact) -> Option<Sample<'static>> {
        let kind = match which {
            Fact::LastRuleFile => return Some(Sample::Str(self.last_rule()?.file.clone().into_bytes().into())),
            Fact::LastRuleLine => return Some(Sample::Int(i64::from(self.last_rule()?.line))),
            Fact::LastEntity => return self.last_rule().map(|r| Sample::Str(format!("{}:{}", r.file, r.line).into_bytes().into())),
            Fact::MaxRetries(Of::Request) => return self.retries.map(|n| Sample::Int(i64::from(n))),
            Fact::PriorityClass => return self.priority.map(|p| Sample::Int(p.class().into())),
            Fact::PriorityOffset => return self.priority.map(|p| Sample::Int(p.offset_ms().into())),
            Fact::Timeout(Stage::Connect, Of::Request) => TimeoutKind::Connect,
            Fact::Timeout(Stage::Queue, Of::Request) => TimeoutKind::Queue,
            Fact::Timeout(Stage::Server, Of::Request) => TimeoutKind::Server,
            Fact::Timeout(Stage::Tarpit, Of::Request) => TimeoutKind::Tarpit,
            Fact::Timeout(Stage::Tunnel, Of::Request) => TimeoutKind::Tunnel,
            Fact::Timeout(Stage::Client, Of::Request) => TimeoutKind::Client,
            _ => return None,
        };
        self.timeout(kind).map(|t| Sample::Int(i64::try_from(t.as_millis()).unwrap_or(i64::MAX)))
    }

    /// The value of declared slot `id` set in this direction, if a rule set it.
    fn slot(&self, response: bool, id: usize) -> Option<&[u8]> {
        self.captures.iter().find(|s| s.0 == response && s.1 == id).map(|s| s.2.as_slice())
    }
}

fn collect<'c>(count: usize, get: impl Fn(usize) -> Option<(&'c [u8], &'c [u8])>) -> Vec<Header> {
    (0..count)
        .filter_map(|i| get(i).map(|(n, v)| (n.to_vec(), v.to_vec())))
        .collect()
}

/// The original context with the edits laid over it.
pub struct EditedCtx<'a> {
    base: &'a dyn Ctx,
    edits: &'a Edits,
    /// Whether the buffered bytes may still grow. Set by the TCP evaluator from its final-call
    /// flag; otherwise the base context's answer.
    may_change: bool,
}

impl<'a> EditedCtx<'a> {
    pub fn new(base: &'a dyn Ctx, edits: &'a Edits) -> Self {
        EditedCtx {
            base,
            edits,
            may_change: base.payload_may_change(),
        }
    }

    /// The same view with the buffer's changeability set (the TCP evaluator's final-call flag).
    pub(crate) fn with_may_change(mut self, may_change: bool) -> Self {
        self.may_change = may_change;
        self
    }

    /// What a converter of the same rule has put into the slot.
    fn just_captured(&self, response: bool, idx: usize) -> Option<Cow<'_, [u8]>> {
        let written = self.edits.written.borrow();
        written.captures.iter().rfind(|s| s.0 == response && s.1 == idx).map(|s| Cow::Owned(s.2.clone()))
    }
}

impl Ctx for EditedCtx<'_> {
    fn src(&self) -> Option<SocketAddr> {
        self.edits.client.src.over(self.base.src())
    }
    fn write_var(&self, name: &str, value: Option<Sample<'static>>) {
        self.edits.written.borrow_mut().vars.push((name.to_owned(), value));
    }
    fn var_existed(&self, name: &str) -> bool {
        self.edits.written.borrow().vars.iter().any(|(n, _)| n == name) || self.edits.has_var_entry(name) || self.base.var_existed(name)
    }
    fn write_capture(&self, response: bool, id: usize, text: Vec<u8>) {
        self.edits.written.borrow_mut().captures.push((response, id, text));
    }
    fn debug_event(&self, prefix: &str, sample: &[u8]) {
        self.base.debug_event(prefix, sample);
    }
    fn dst(&self) -> Option<SocketAddr> {
        self.edits.client.dst.over(self.base.dst())
    }
    fn http_auth(&self, userlist: &str) -> Option<&str> {
        self.base.http_auth(userlist)
    }
    fn ssl_client_cert(&self) -> Option<&[u8]> {
        self.base.ssl_client_cert()
    }
    fn ssl_front_cert(&self) -> Option<&[u8]> {
        self.base.ssl_front_cert()
    }
    fn stick_tables(&self) -> Option<&dyn uniproxy_acl::ctx::StickTables> {
        self.base.stick_tables()
    }
    fn http_auth_groups(&self, userlist: &str, f: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        self.base.http_auth_groups(userlist, f)
    }
    fn counter(&self, name: &str, arg: Option<&str>) -> Option<i64> {
        self.base.counter(name, arg)
    }
    fn fact(&self, which: Fact) -> Option<Sample<'_>> {
        self.edits.fact(which).or_else(|| self.base.fact(which))
    }
    fn ssl_fc(&self) -> bool {
        self.base.ssl_fc()
    }
    fn ssl_sni(&self) -> Option<&[u8]> {
        self.base.ssl_sni()
    }
    fn front_addrs(&self) -> Option<(std::net::SocketAddr, std::net::SocketAddr)> {
        self.base.front_addrs()
    }
    fn front_conn(&self) -> Option<uniproxy_acl::ctx::FrontConn> {
        self.base.front_conn()
    }
    fn request_number(&self) -> Option<u64> {
        self.base.request_number()
    }
    fn timers(&self) -> Option<uniproxy_acl::ctx::Timers> {
        self.base.timers()
    }
    fn tls_session(&self) -> Option<uniproxy_acl::ctx::TlsSession> {
        self.base.tls_session()
    }
    fn backend_conn(&self) -> Option<uniproxy_acl::ctx::BackConn> {
        self.base.backend_conn()
    }
    fn backend_alpn(&self) -> Option<&[u8]> {
        self.base.backend_alpn()
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.base.alpn()
    }
    fn method(&self) -> Option<&[u8]> {
        match &self.edits.method {
            Some(m) => Some(m.as_slice()),
            None => self.base.method(),
        }
    }
    fn url(&self) -> Option<&[u8]> {
        match &self.edits.uri {
            Some(u) => Some(u.as_slice()),
            None => self.base.url(),
        }
    }
    fn http_version(&self) -> Option<&[u8]> {
        self.base.http_version()
    }
    fn req_header_count(&self) -> usize {
        match &self.edits.req_headers {
            Some(h) => h.len(),
            None => self.base.req_header_count(),
        }
    }
    fn req_header(&self, i: usize) -> Option<(&[u8], &[u8])> {
        match &self.edits.req_headers {
            Some(h) => h.get(i).map(|(n, v)| (n.as_slice(), v.as_slice())),
            None => self.base.req_header(i),
        }
    }
    fn req_body(&self) -> Option<&[u8]> {
        self.base.req_body()
    }
    fn res_body(&self) -> Option<&[u8]> {
        self.base.res_body()
    }
    fn status(&self) -> Option<u16> {
        self.edits.status.or_else(|| self.base.status())
    }
    fn unique_id(&self) -> Option<&[u8]> {
        self.base.unique_id()
    }
    fn trace_id(&self) -> Option<&[u8]> {
        self.base.trace_id()
    }
    fn span_id(&self) -> Option<&[u8]> {
        self.base.span_id()
    }
    fn capture_req(&self, idx: usize) -> Option<Cow<'_, [u8]>> {
        self.just_captured(false, idx).or_else(|| self.edits.slot(false, idx).map(Cow::Borrowed)).or_else(|| self.base.capture_req(idx))
    }
    fn capture_res(&self, idx: usize) -> Option<Cow<'_, [u8]>> {
        self.just_captured(true, idx).or_else(|| self.edits.slot(true, idx).map(Cow::Borrowed)).or_else(|| self.base.capture_res(idx))
    }
    fn res_header_count(&self) -> usize {
        match &self.edits.res_headers {
            Some(h) => h.len(),
            None => self.base.res_header_count(),
        }
    }
    fn res_header(&self, i: usize) -> Option<(&[u8], &[u8])> {
        match &self.edits.res_headers {
            Some(h) => h.get(i).map(|(n, v)| (n.as_slice(), v.as_slice())),
            None => self.base.res_header(i),
        }
    }
    fn in_response(&self) -> bool {
        self.edits.response
    }
    fn var(&self, name: &str) -> Option<Sample<'_>> {
        if let Some((_, value)) = self.edits.written.borrow().vars.iter().rfind(|(n, _)| n == name) {
            return value.clone();
        }
        match self.edits.vars.iter().find(|(n, _)| n == name) {
            Some((_, Some(v))) => Some(v.clone()),
            Some((_, None)) => None,
            None => self.base.var(name),
        }
    }
    fn spoe_disabled(&self, engine: &str) -> bool {
        self.edits.is_spoe_disabled(engine) || self.base.spoe_disabled(engine)
    }
    fn spoe_total_ms(&self, engine: &str) -> u64 {
        self.edits.spoe_total_ms(engine).unwrap_or_else(|| self.base.spoe_total_ms(engine))
    }
    fn spoe_session_done(&self, engine: &str) -> bool {
        self.edits.is_spoe_session_done(engine) || self.base.spoe_session_done(engine)
    }
    fn req_payload(&self) -> Option<&[u8]> {
        self.base.req_payload()
    }
    fn res_payload(&self) -> Option<&[u8]> {
        self.base.res_payload()
    }
    fn payload_may_change(&self) -> bool {
        self.may_change
    }
    fn undecided(&self) -> bool {
        self.base.undecided()
    }
}
