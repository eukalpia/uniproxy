//! `tcp-request` rules on a TCP listener: those that every listener has ([`FrontRules`]), and
//! `content` with `inspect-delay`, on the first bytes, before any server is contacted:
//! `"content reject if { req.ssl_sni -m end .internal }"`, `"inspect-delay 5s"`.

use std::sync::Arc;
use std::time::Duration;

use uniproxy_acl::cond::{AclSet, Condition};
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::fact::Fact;
use uniproxy_acl::sample::Sample;
use uniproxy_buf::Buf;
use uniproxy_config::model::{NamedText, RuleText};
use uniproxy_rt::{self as rt, AsyncStream, Parting};
use uniproxy_rules::logfmt::LogInfo;
use uniproxy_rules::spoe::SpoeRegistry;
use uniproxy_rules::{Edits, LogFmt, Phase, Pos, RuleSet, Suspend, TcpVerdict};

use crate::client_ctx::{Around, ClientCtx, Wire};
use crate::lb::Server;
use crate::stick::Tables;
use crate::stick::rules::{Reads, RouteSticks};
use crate::tcp_pins::TcpPins;
use crate::front_rules::{Compiler, FrontRules, carry_out, parting};
use crate::gate::Gate;
use crate::lb::Pool;
use crate::meter::Meter;
use crate::names::lookup::LookupSet;
use crate::pace::Pace;
use crate::pipe::Patience;
use crate::visit::Visit;

/// Compiled rules of one listener.
#[derive(Debug)]
pub struct TcpRules {
    pub(crate) front: FrontRules,
    content: RuleSet,
    /// Implicit SPOE `on-switching-rules` event rules, evaluated after `content` and before pool selection.
    pub(crate) switching: RuleSet,
    /// Implicit SPOE `on-server-session` event rules, evaluated after connecting to a server.
    pub(crate) on_server: RuleSet,
    /// How many of them are `capture`.
    captures: usize,
    /// The pools of the listener: the default one first, then the routes that have one.
    pub(crate) pools: Vec<PoolRules>,
    /// The routes in their order: a condition, and the pool it gives (directly, or by the name that
    /// a format gives). Empty: every client takes the default pool.
    pub(crate) entries: Vec<Entry>,
    /// Where `do-resolve` / SPOE find their answers.
    pub(crate) lookups: Arc<LookupSet>,
    /// `tcp-response content` rules, and their `inspect-delay`.
    pub(crate) response: RuleSet,
}

/// What a route sets for its own pool and takes from the listener otherwise. The default pool
/// has none: its values are the listener's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tuning {
    pub connect_timeout: Duration,
    /// Wait for a free server when all are at `max_connections`.
    pub queue_timeout: Duration,
    /// Extra attempts on other servers after a failed connect.
    pub retries: u32,
    /// Give up a client that ends its side before it has a server.
    pub abort_on_close: bool,
    /// How long the client and the server may be silent.
    pub patience: Patience,
}

/// One pool of a listener: the default one, or a route with its condition and its own rules: the
/// `stick` lines (which choose a server and keep the client in a table), and the pins (`use_server`,
/// `force_persist`, `option persist` and `option redispatch`).
pub struct PoolRules {
    /// The route's name; `None` for the default pool and for a route without one.
    pub name: Option<Arc<str>>,
    /// `by_name`: a format of `use_route` may name this pool.
    pub(crate) by_name: bool,
    pub(crate) sticks: Option<Box<RouteSticks>>,
    pub(crate) pins: Option<TcpPins>,
    /// `None` for the default pool, which uses the listener's [`Tuning`].
    pub(crate) tuning: Option<Tuning>,
    /// The pool has no servers: this becomes of its clients.
    pub(crate) instead: Option<Then>,
}

/// What becomes of a client without a server.
pub(crate) enum Then {
    /// It gets this text, and the connection ends.
    Return(Box<LogFmt>),
    /// An HTTP address of the process has it from here on: the caller knows its number.
    Pass(usize),
}

/// One route of the listener, as a client meets it: when its condition holds, the pool it gives.
pub(crate) struct Entry {
    pub(crate) cond: Option<Condition>,
    pub(crate) target: Target,
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry").field("target", &self.target).finish_non_exhaustive()
    }
}

/// The pool that an entry gives: by its index among the pools, or by the name that a format gives
/// for the client; a name that no route has, or that no `by_name` route has, gives the default pool.
pub(crate) enum Target {
    Pool(usize),
    Format(Box<LogFmt>, Vec<(String, usize)>),
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Target::Pool(i) => write!(f, "Pool({i})"),
            Target::Format(_, names) => write!(f, "Format({names:?})"),
        }
    }
}

impl std::fmt::Debug for PoolRules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolRules").field("name", &self.name).field("tuning", &self.tuning).finish_non_exhaustive()
    }
}

/// What a route gives, as the configuration says it.
pub enum EntryTarget<'a> {
    /// The pool with this index among the pools (see [`PoolInput`]).
    Pool(usize),
    /// `use_route: <name>`: the route of that name; its place for errors.
    Name(&'a RuleText),
    /// `use_route: "<format>"`: the name that the format gives for the client.
    Format(&'a RuleText),
}

/// One route as the configuration says it: its condition and what it gives.
pub struct EntryInput<'a> {
    /// The `if` or `unless` line, with its place for errors.
    pub cond: Option<&'a RuleText>,
    pub target: EntryTarget<'a>,
}

/// One pool as the configuration says it, to be compiled with the listener's rules.
pub struct PoolInput<'a> {
    pub name: Option<&'a str>,
    /// `by_name` of the route: a format may name it.
    pub by_name: bool,
    pub tuning: Option<Tuning>,
    pub sticks: Option<StickLines<'a>>,
    pub pins: Option<PinLines<'a>>,
    pub instead: Option<ThenInput<'a>>,
}

/// What a pool without servers does with its clients, as the configuration says it.
pub enum ThenInput<'a> {
    Return(&'a RuleText),
    /// The number of the address.
    Pass(usize),
}

/// The `stick` lines of a listener, with what they are compiled against.
pub struct StickLines<'a> {
    pub lines: &'a [RuleText],
    pub tables: &'a Tables,
    pub servers: &'a [Arc<Server>],
}

/// The pins of a listener, with the servers they name (see [`crate::tcp_pins::PinInput`]).
pub type PinLines<'a> = crate::tcp_pins::PinInput<'a>;

/// The `tcp-response` lines, as rule sets take them: `content <rule>` without the word, and
/// `inspect-delay`. Any other word is an error.
fn response_lines(c: &mut Compiler, lines: &[RuleText]) -> Vec<(String, Pos)> {
    let mut out = Vec::new();
    for l in lines {
        let pos = crate::front_rules::place_of(l);
        let text = l.text.trim();
        let (word, rest) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
        match word {
            "content" => out.push((rest.trim().to_string(), pos)),
            "inspect-delay" => out.push((text.to_string(), pos)),
            other => c.error(format!("{pos}: tcp_response: expected content or inspect-delay, got \"{other}\"")),
        }
    }
    out
}

/// Nothing is known to a name that a format gives for a client: its fields read as absent.
pub(crate) struct NoInfo;

impl LogInfo for NoInfo {}

/// The most bytes `content` rules may wait for (HAProxy: the request buffer).
const MAX_INSPECT: usize = 16 * 1024;

impl TcpRules {
    /// Whether the listener has routes. Without them, a connection always takes the default pool.
    pub fn routed(&self) -> bool {
        !self.entries.is_empty()
    }

    /// The index of the pool that takes a client: the first route whose condition holds gives its
    /// pool (a name that a format gives gives the pool of that route, or the default one), else the
    /// default pool (0). `ctx` is what the rules see of the client.
    pub fn choose(&self, ctx: &ClientCtx<'_>, scratch: &mut Scratch) -> usize {
        for e in &self.entries {
            if e.cond.as_ref().is_none_or(|c| c.eval(ctx, scratch)) {
                return match &e.target {
                    Target::Pool(i) => *i,
                    Target::Format(format, names) => {
                        let mut name = Vec::new();
                        format.render_raw(ctx, &NoInfo, scratch, &mut name);
                        names.iter().find(|(n, _)| n.as_bytes() == name.as_slice()).map_or(0, |(_, i)| *i)
                    }
                };
            }
        }
        0
    }

    /// Where `do-resolve` asks for the addresses of its names.
    pub fn with_lookups(mut self, lookups: Arc<LookupSet>) -> Self {
        self.lookups = lookups;
        self
    }

    /// The `resolvers` sections that the `do-resolve` rules of the content name, with their places.
    pub fn resolvers_used(&self) -> impl Iterator<Item = (&str, &Pos)> {
        self.content.resolvers_used()
    }

    /// Whether a rule asks for the standing of the client's certificate (`do-ocsp-request`).
    pub fn checks_certs(&self) -> bool {
        self.content.checks_certs()
    }

    /// Whether a rule marks packets (`set-fc-mark`, `set-bc-mark`), which takes a right that few processes have.
    pub fn marks_packets(&self) -> bool {
        self.front.marks_packets() || self.content.marks_packets()
    }

    /// Compiles `acls` (`name: body`) and the rule lines; every error with file:line. `set` has
    /// what all listeners share: the directory of the configuration, and the lists.
    pub fn compile(acls: &[NamedText], lines: &[RuleText], set: AclSet) -> Result<Option<TcpRules>, String> {
        Self::compile_with(acls, lines, set, None, None)
    }

    /// As [`TcpRules::compile`], and with the `stick` lines and the pins of the listener, if it has
    /// any.
    pub fn compile_with(acls: &[NamedText], lines: &[RuleText], set: AclSet, sticks: Option<StickLines<'_>>, pins: Option<PinLines<'_>>) -> Result<Option<TcpRules>, String> {
        Self::compile_full(acls, lines, &[], set, sticks, pins)
    }

    /// As [`TcpRules::compile_with`], and with the `tcp-response` lines of the listener: `content
    /// ...` and `inspect-delay`.
    pub fn compile_full(acls: &[NamedText], lines: &[RuleText], response: &[RuleText], set: AclSet, sticks: Option<StickLines<'_>>, pins: Option<PinLines<'_>>) -> Result<Option<TcpRules>, String> {
        let pool = PoolInput { name: None, by_name: false, tuning: None, sticks, pins, instead: None };
        Self::compile_pools(acls, lines, response, set, vec![pool], Vec::new())
    }

    /// The listener's rules with its pools: the first is the default one, the others are routes
    /// in their order, each with its condition. Every error with its place.
    pub fn compile_pools(acls: &[NamedText], lines: &[RuleText], response: &[RuleText], set: AclSet, pools: Vec<PoolInput<'_>>, entries: Vec<EntryInput<'_>>) -> Result<Option<TcpRules>, String> {
        Self::compile_pools_with_spoe(acls, lines, response, set, pools, entries, None)
    }

    /// As [`TcpRules::compile_pools`], also binding `send-spoe-group` and attaching implicit SPOE
    /// events from `attached` engines in `registry`.
    pub fn compile_pools_with_spoe(
        acls: &[NamedText],
        lines: &[RuleText],
        response: &[RuleText],
        set: AclSet,
        pools: Vec<PoolInput<'_>>,
        entries: Vec<EntryInput<'_>>,
        spoe: Option<(&SpoeRegistry, &[&str])>,
    ) -> Result<Option<TcpRules>, String> {
        let mut errors = Vec::new();
        let mut compiled = Vec::with_capacity(pools.len());
        // The lines of the pools may name the ACLs of the listener as well.
        let mut c = Compiler::new(acls, set);
        let set = c.set().clone();
        for p in pools {
            let sticks = p.sticks.and_then(|s| crate::stick::rules::compile(s.lines, &set, s.tables, s.servers, Reads::Connection, &mut errors));
            let pins = p.pins.and_then(|x| crate::tcp_pins::compile(x, &set, &mut errors));
            let instead = p.instead.and_then(|then| match then {
                ThenInput::Pass(to) => Some(Then::Pass(to)),
                ThenInput::Return(text) => match LogFmt::compile(&text.text, &set, false) {
                    Ok(format) => Some(Then::Return(Box::new(format))),
                    Err(e) => {
                        errors.push(format!("{}:{}:{}: return: {e}", text.file, text.line, text.col));
                        None
                    }
                },
            });
            compiled.push(PoolRules { name: p.name.map(Arc::from), by_name: p.by_name, sticks, pins, tuning: p.tuning, instead });
        }
        let mut routes = Vec::with_capacity(entries.len());
        for e in entries {
            let cond = match e.cond {
                Some(c) => match set.condition(&c.text) {
                    Ok(cond) => Some(cond),
                    Err(err) => {
                        errors.push(format!("{}:{}:{}: условие \"{}\": {}", c.file, c.line, c.col, c.text, err.message));
                        continue;
                    }
                },
                None => None,
            };
            let target = match e.target {
                EntryTarget::Pool(i) => Target::Pool(i),
                EntryTarget::Name(n) => match compiled.iter().position(|p| p.name.as_deref() == Some(n.text.as_str())) {
                    Some(i) if i > 0 => Target::Pool(i),
                    _ => {
                        errors.push(format!("{}:{}:{}: use_route: нет маршрута с именем \"{}\"", n.file, n.line, n.col, n.text));
                        continue;
                    }
                },
                EntryTarget::Format(f) => match LogFmt::compile(&f.text, &set, false) {
                    Ok(format) => {
                        let names = compiled.iter().enumerate().filter(|(_, p)| p.by_name).filter_map(|(i, p)| Some((p.name.as_deref()?.to_string(), i))).collect();
                        Target::Format(Box::new(format), names)
                    }
                    Err(err) => {
                        errors.push(format!("{}:{}:{}: use_route: {err}", f.file, f.line, f.col));
                        continue;
                    }
                },
            };
            routes.push(Entry { cond, target });
        }
        let has_spoe = spoe.is_some_and(|(_, attached)| !attached.is_empty());
        if !has_spoe && lines.is_empty() && response.is_empty() && routes.is_empty() && compiled[0].sticks.is_none() && compiled[0].pins.is_none() && compiled[0].instead.is_none() {
            return finish(c.done(None), errors);
        }
        let lines = c.sort(lines);
        let response = response_lines(&mut c, response);
        let mut slots = Vec::new();
        let mut front = FrontRules::of(&lines, &mut c);
        let mut content = c.rules(&lines.content, Phase::TcpRequestContent).bind_captures(&mut slots);
        let mut switching = RuleSet::empty(Phase::TcpRequestContent);
        let mut on_server = RuleSet::empty(Phase::TcpRequestContent);
        let mut response_set = c.rules(&response, Phase::TcpResponseContent);

        let empty_reg = SpoeRegistry::new();
        let (registry, attached) = spoe.unwrap_or((&empty_reg, &[]));
        if let Err(e) = front.bind_spoe(registry) {
            errors.push(e);
        }
        for set in [&mut content, &mut response_set] {
            if let Err(es) = set.bind_spoe(registry) {
                errors.extend(es.iter().map(|e| format!("{}: {}", e.pos, e.message)));
            }
        }
        if !attached.is_empty() {
            let engines: Vec<_> = attached.iter().filter_map(|name| registry.get(name).cloned()).collect();
            front.prepend_session_spoe(
                engines.iter().map(|e| (Arc::clone(e), "on-client-session", false)).collect(),
            );
            let mut req_events = Vec::new();
            for e in &engines {
                req_events.push((Arc::clone(e), "on-frontend-tcp-request", false));
            }
            for e in &engines {
                req_events.push((Arc::clone(e), "on-backend-tcp-request", false));
            }
            content.prepend_spoe_events(req_events);
            switching.prepend_spoe_events(
                engines.iter().map(|e| (Arc::clone(e), "on-switching-rules", false)).collect(),
            );
            on_server.prepend_spoe_events(
                engines.iter().map(|e| (Arc::clone(e), "on-server-session", false)).collect(),
            );
            response_set.prepend_spoe_events(
                engines.iter().map(|e| (Arc::clone(e), "on-tcp-response", false)).collect(),
            );
        }

        let rules = TcpRules {
            front,
            content,
            switching,
            on_server,
            captures: slots.len(),
            pools: compiled,
            entries: routes,
            lookups: Arc::default(),
            response: response_set,
        };
        finish(c.done(Some(rules)), errors)
    }
}

/// What has been compiled, if neither that nor anything else has `errors`.
fn finish<T>(done: Result<T, String>, errors: Vec<String>) -> Result<T, String> {
    match (done, errors.is_empty()) {
        (Ok(done), true) => Ok(done),
        (Ok(_), false) => Err(errors.join("\n")),
        (Err(e), _) => Err(std::iter::once(e).chain(errors).collect::<Vec<_>>().join("\n")),
    }
}

/// Where a client is: the counters and names that the rules and the log read.
#[derive(Clone, Copy)]
pub struct Place<'a> {
    pub gate: &'a Gate,
    pub pool: &'a Pool,
    pub meter: &'a Meter,
}

impl<'a> Place<'a> {
    /// The listener is the frontend and the backend, and there is no other: only servers are named.
    pub fn counter(&self, name: &str, arg: Option<&str>) -> Option<i64> {
        let known = |rate: Option<u64>| rate.map(|n| i64::try_from(n).unwrap_or(i64::MAX));
        if name.starts_with("srv_") {
            let server = self.pool.server_named(arg?)?;
            return match name {
                "srv_sess_rate" => known(self.meter.session_rate(Some(&server))),
                _ => server.counter(name),
            };
        }
        match name {
            "fe_conn" | "dst_conn" => Some(self.gate.open() as i64),
            "act_conn" => Some(self.gate.global().open() as i64),
            "fe_sess_rate" => known(self.meter.connection_rate()),
            "be_sess_rate" => known(self.meter.session_rate(None)),
            _ => self.pool.counter(name),
        }
    }

    pub fn fact(&self, which: Fact) -> Option<Sample<'a>> {
        match which {
            Fact::FrontendName | Fact::BackendName => Some(Sample::Str(self.gate.name().as_bytes().into())),
            // Plain bytes come without streams, which is number 0 in HAProxy.
            Fact::ClientStream => Some(Sample::Int(0)),
            Fact::Aborted(_) => Some(Sample::Bool(false)),
            Fact::Cost(what) => crate::task_cost::sample(what),
            _ => None,
        }
    }
}

impl Around for Place<'_> {
    fn counter(&self, name: &str, arg: Option<&str>) -> Option<i64> {
        Place::counter(self, name, arg)
    }
    fn fact(&self, which: Fact) -> Option<Sample<'_>> {
        Place::fact(self, which)
    }
}

/// What the rules see of a client that has been greeted.
pub(crate) fn seen<'a>(at: &'a Place<'a>, visit: &'a Visit) -> ClientCtx<'a> {
    ClientCtx {
        around: at,
        ends: visit.ends,
        wire: Wire::Session(&visit.session),
        tls: visit.tls.as_ref(),
        announced: visit.announced.as_ref(),
        vars: &visit.vars,
        stick: visit.stick.as_deref(),
        payload: None,
        response: None,
        may_change: false,
        spoe: visit.spoe.as_deref(),
        priority: visit.priority,
    }
}

/// `session` and `content` rules. Reads the first bytes while `content` rules wait for them
/// (up to `inspect-delay`) and appends them to `head`. `Err`: how the client is turned away.
pub(crate) async fn on_session_and_content(
    r: &TcpRules,
    at: &Place<'_>,
    client: &impl AsyncStream,
    visit: &mut Visit,
    pace: &Pace,
    head: &mut Vec<u8>,
) -> Result<(), Parting> {
    let session_res = {
        let ctx = seen(at, visit);
        let mut work = std::pin::pin!(r.front.on_session_async(&ctx, &r.lookups));
        client.leaving().unless(work.as_mut()).await
    };
    let Some((verdict, edits)) = session_res else {
        return Err(Parting::Reset);
    };
    visit.follow(&edits);
    verdict?;
    if r.content.is_empty() {
        return Ok(());
    }
    let delay = r.content.inspect_delay().unwrap_or(Duration::ZERO);
    let deadline = rt::now() + delay;
    let mut edits = Edits::default();
    let mut scratch = Scratch::default();
    let mut eof = false;
    loop {
        let final_call = delay.is_zero() || eof || head.len() >= MAX_INSPECT || rt::now() >= deadline;
        let ctx = ClientCtx { payload: Some(head), may_change: !final_call, ..seen(at, visit) };
        let verdict = r.content.eval_tcp(&ctx, &mut scratch, &mut edits, final_call);
        // Somebody else is asked (`do-resolve`, `do-ocsp-request`): the rules run again with the answer.
        if let (TcpVerdict::NeedMoreData, Some(Suspend::Lookup), Some(question)) = (&verdict, edits.suspended(), edits.wanted().cloned()) {
            let answer = {
                let mut work = std::pin::pin!(r.lookups.answer_for(&question, visit.ends.client.ip()));
                client.leaving().unless(work.as_mut()).await
            };
            let Some(answer) = answer else { return Err(Parting::Reset) };
            edits.learn(question, answer);
            continue;
        }
        match verdict {
            TcpVerdict::NeedMoreData if !final_call => {}
            verdict => {
                visit.follow(&edits);
                visit.packets = edits.to_server();
                visit.priority = edits.priority().unwrap_or_default();
                pace.follow(edits.bandwidth());
                let said = &mut visit.said;
                said.level = edits.log_level();
                said.captures.resize(r.captures, None);
                for (_, slot, value) in edits.captures() {
                    said.captures[*slot] = Some(value.clone());
                }
                return parting(&verdict).map_or(Ok(()), Err);
            }
        }
        let left = deadline.saturating_duration_since(rt::now());
        let buf = rt::buf_pool().get();
        match rt::timeout(left, client.recv(buf)).await {
            Ok((Ok(n), b)) if n > 0 => head.extend_from_slice(b.as_slice()),
            Ok(_) => eof = true,
            Err(_) => {} // delay expired: the next round is final (nothing was being read)
        }
    }
}

/// Implicit SPOE `on-switching-rules` event, evaluated after `tcp-request content` and before
/// selecting the pool.
pub(crate) async fn on_switching(
    r: &TcpRules,
    at: &Place<'_>,
    client: &impl AsyncStream,
    visit: &mut Visit,
    head: &[u8],
) -> Result<(), Parting> {
    run_spoe_stage(&r.switching, &r.lookups, at, client, visit, head).await
}

/// Implicit SPOE `on-server-session` event, evaluated once a backend connection is open.
pub(crate) async fn on_server_session(
    r: &TcpRules,
    at: &Place<'_>,
    client: &impl AsyncStream,
    visit: &mut Visit,
    head: &[u8],
) {
    let _ = run_spoe_stage(&r.on_server, &r.lookups, at, client, visit, head).await;
}

async fn run_spoe_stage(
    set: &RuleSet,
    lookups: &LookupSet,
    at: &Place<'_>,
    client: &impl AsyncStream,
    visit: &mut Visit,
    head: &[u8],
) -> Result<(), Parting> {
    if set.is_empty() {
        return Ok(());
    }
    let mut edits = Edits::default();
    let mut scratch = Scratch::default();
    loop {
        let ctx = ClientCtx { payload: Some(head), may_change: false, ..seen(at, visit) };
        let verdict = set.eval_tcp(&ctx, &mut scratch, &mut edits, true);
        if let (TcpVerdict::NeedMoreData, Some(Suspend::Lookup), Some(question)) =
            (&verdict, edits.suspended(), edits.wanted().cloned())
        {
            let answer = {
                let mut work = std::pin::pin!(lookups.answer_for(&question, visit.ends.client.ip()));
                client.leaving().unless(work.as_mut()).await
            };
            let Some(answer) = answer else {
                return Err(Parting::Reset);
            };
            edits.learn(question, answer);
            continue;
        }
        visit.follow(&edits);
        return parting(&verdict).map_or(Ok(()), Err);
    }
}

impl Visit {
    /// Does what rules want done to the client.
    pub(crate) fn follow(&mut self, edits: &Edits) {
        carry_out(edits, Wire::Session(&self.session), &mut self.ends, &mut self.vars);
        if !edits.do_logs().is_empty() {
            self.asked.extend(edits.do_logs().iter().cloned());
        }
        if let Some(spoe) = edits.spoe()
            && (!spoe.disabled.is_empty() || !spoe.total_ms.is_empty())
        {
            self.spoe.get_or_insert_with(Default::default).merge(spoe);
        }
    }
}

/// Sends what the client sent during inspection, then the PROXY header bytes are already in
/// front of it.
pub(crate) async fn send_head<S: AsyncStream>(server: &S, head: Vec<u8>) -> bool {
    head.is_empty() || server.send_all(Buf::from_vec(head)).await.0.is_ok()
}
