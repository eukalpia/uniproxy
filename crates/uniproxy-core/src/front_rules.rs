//! The rules that every listener has, of TCP and of HTTP: `tcp-request connection`, on a client that
//! has just come, and `tcp-request session`, on one that has introduced itself with its PROXY header
//! and its TLS handshake. They are there to turn clients away cheaply, to say who a client is, and
//! to count it in the stick tables. For the clients of QUIC there is `quic-initial` before them, on
//! the first datagram, when there is no connection yet.
//!
//! The lines are those of HAProxy without `tcp-request`: `"connection reject if { src -f bad.lst }"`,
//! and without `quic-initial`: `"send-retry if { src_conn_rate(per_src) gt 10 }"`.

use std::rc::Rc;
use std::sync::Arc;

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_config::model::{NamedText, RuleText};
use uniproxy_rt::Parting;
use uniproxy_rules::spoe::{CompiledSpoeEngine, SpoeRegistry};
use uniproxy_rules::{Edits, Phase, Pos, Priority, RuleSet, Suspend, TcpVerdict, Vars};

use crate::client_ctx::{Around, ClientCtx, Wire};
use crate::greeting::Ends;
use crate::names::lookup::LookupSet;
use crate::stick::{Shared, StickState};

/// The compiled rules of one listener.
#[derive(Debug)]
pub struct FrontRules {
    initial: RuleSet,
    connection: RuleSet,
    session: RuleSet,
}

/// A client that has just come, and what the rules make of it.
pub struct Guest {
    pub ends: Ends,
    pub vars: Vars,
    pub stick: Option<Rc<StickState>>,
    /// It sends a PROXY header before anything else (`expect-proxy layer4`).
    pub expects_proxy: bool,
    /// The `do-log` calls of the connection rules, which the visit takes over.
    pub asked: Vec<crate::visit::Asked>,
}

impl Guest {
    /// `stick`: the tables of the process, if rules or logs may ask for them.
    pub fn new(ends: Ends, stick: Option<&Shared>) -> Guest {
        let stick = stick.map(|s| Rc::new(StickState::tcp(s.tables.clone(), s.epoch)));
        Guest { ends, vars: Vars::default(), stick, expects_proxy: false, asked: Vec::new() }
    }

    /// What the rules see of it.
    fn seen<'a>(&'a self, around: &'a dyn Around, wire: Wire<'a>) -> ClientCtx<'a> {
        ClientCtx {
            around,
            ends: self.ends,
            wire,
            tls: None,
            announced: None,
            vars: &self.vars,
            stick: self.stick.as_deref(),
            payload: None,
            response: None,
            may_change: false,
            spoe: None,
            priority: Priority::default(),
        }
    }
}

impl FrontRules {
    /// Compiles the lines of the sites' listeners, whose requests have rules of their own: those
    /// of `tcp-request`, and those of `quic-initial`. Every error with file:line. `None`: there
    /// are no rules.
    pub fn compile(acls: &[NamedText], lines: &[RuleText], initial: &[RuleText], set: AclSet) -> Result<Option<FrontRules>, String> {
        if lines.is_empty() && initial.is_empty() {
            return Ok(None);
        }
        let mut c = Compiler::new(acls, set);
        let initial: Vec<_> = initial.iter().map(|l| (l.text.trim().to_owned(), place_of(l))).collect();
        let lines = c.sort(lines);
        for (_, pos) in &lines.content {
            c.errors.push(format!("{pos}: tcp_request: \"content\" is for `tcp` listeners; for sites there is http_request"));
        }
        let rules = FrontRules { initial: c.rules(&initial, Phase::QuicInitial), ..FrontRules::of(&lines, &mut c) };
        c.done(Some(rules))
    }

    pub(crate) fn of(lines: &Lines, c: &mut Compiler) -> FrontRules {
        FrontRules {
            initial: c.rules(&[], Phase::QuicInitial),
            connection: c.rules(&lines.connection, Phase::TcpRequestConnection),
            session: c.rules(&lines.session, Phase::TcpRequestSession),
        }
    }

    /// Whether a rule leaves something for the requests.
    pub fn leaves_state(&self) -> bool {
        self.connection.leaves_state() || self.session.leaves_state()
    }

    /// Binds `send-spoe-group` rules in `tcp-request session` against `registry`.
    pub fn bind_spoe(&mut self, registry: &SpoeRegistry) -> Result<(), String> {
        self.session
            .bind_spoe(registry)
            .map_err(|es| es.iter().map(|e| format!("{}: {}", e.pos, e.message)).collect::<Vec<_>>().join("\n"))
    }

    /// Prepends implicit SPOE `on-client-session` event rules in front of `tcp-request session`.
    pub fn prepend_session_spoe(&mut self, events: Vec<(Arc<CompiledSpoeEngine>, &'static str, bool)>) {
        self.session.prepend_spoe_events(events);
    }

    /// Whether a rule marks packets (`set-fc-mark`, `set-bc-mark`), which takes a right that few processes have.
    pub fn marks_packets(&self) -> bool {
        self.connection.marks_packets() || self.session.marks_packets()
    }

    /// The `quic-initial` rules, on the first datagram of a client between `ends`. Nothing of them
    /// stays: if the client may come, it begins like any other.
    pub fn on_first_datagram(&self, around: &dyn Around, ends: Ends, stick: Option<&Shared>) -> TcpVerdict {
        if self.initial.is_empty() {
            return TcpVerdict::Continue;
        }
        let guest = Guest::new(ends, stick);
        self.initial.eval_tcp(&guest.seen(around, Wire::Datagram), &mut Scratch::default(), &mut Edits::default(), true)
    }

    /// The `connection` rules, on a client that has just come over `wire`. `Err`: how it is turned
    /// away.
    pub fn on_connection(&self, around: &dyn Around, wire: Wire<'_>, guest: &mut Guest) -> Result<(), Parting> {
        let (verdict, edits) = run(&self.connection, &guest.seen(around, wire));
        guest.expects_proxy = edits.expects_proxy();
        if !edits.do_logs().is_empty() {
            guest.asked.extend(edits.do_logs().iter().cloned());
        }
        carry_out(&edits, wire, &mut guest.ends, &mut guest.vars);
        verdict
    }

    /// The `session` rules, on a client that has introduced itself. What they want done to the
    /// client is left to [`carry_out`].
    pub fn on_session(&self, ctx: &ClientCtx<'_>) -> (Result<(), Parting>, Edits) {
        let (verdict, edits) = run(&self.session, ctx);
        // As in HAProxy, a session counts for the entries that are tracked by now.
        if let (Ok(()), Some(stick)) = (&verdict, ctx.stick) {
            stick.session_started();
        }
        (verdict, edits)
    }

    /// Runs one step of `session` rules with `edits`, returning `Err(parting)` when a rule
    /// refuses the client. When `edits.suspended() == Some(Suspend::Lookup)`, the caller answers
    /// `edits.wanted()`, calls `edits.learn(...)`, and calls `step_session` again.
    ///
    /// For clients whose requests are streams of their own: what an agent has said of a transaction
    /// is for the rules after it here, and for nobody later.
    pub fn step_session(&self, ctx: &ClientCtx<'_>, edits: &mut Edits) -> Result<(), Parting> {
        let verdict = self.session.eval_tcp(ctx, &mut Scratch::default(), edits, true);
        if edits.suspended() != Some(Suspend::Lookup) {
            edits.drop_stream_vars();
        }
        parting(&verdict).map_or(Ok(()), Err)
    }

    /// Runs `session` rules to completion, answering any SPOE lookups asynchronously.
    pub async fn on_session_async(&self, ctx: &ClientCtx<'_>, lookups: &LookupSet) -> (Result<(), Parting>, Edits) {
        let mut edits = Edits::default();
        let mut scratch = Scratch::default();
        let verdict = loop {
            let v = self.session.eval_tcp(ctx, &mut scratch, &mut edits, true);
            if edits.suspended() == Some(Suspend::Lookup)
                && let Some(q) = edits.wanted().cloned()
            {
                let answer = lookups.answer_for(&q, ctx.ends.client.ip()).await;
                edits.learn(q, answer);
                continue;
            }
            break parting(&v).map_or(Ok(()), Err);
        };
        if let (Ok(()), Some(stick)) = (&verdict, ctx.stick) {
            stick.session_started();
        }
        (verdict, edits)
    }
}

fn run(rules: &RuleSet, ctx: &ClientCtx<'_>) -> (Result<(), Parting>, Edits) {
    let mut edits = Edits::default();
    let verdict = rules.eval_tcp(ctx, &mut Scratch::default(), &mut edits, true);
    (parting(&verdict).map_or(Ok(()), Err), edits)
}

/// How the client is turned away, if it is.
pub(crate) fn parting(verdict: &TcpVerdict) -> Option<Parting> {
    match verdict {
        TcpVerdict::Reject | TcpVerdict::Close => Some(Parting::Reset),
        TcpVerdict::SilentDrop { rst_ttl } => Some(Parting::Vanish { hops: *rst_ttl }),
        TcpVerdict::Continue | TcpVerdict::Accept | TcpVerdict::NeedMoreData | TcpVerdict::SendRetry => None,
    }
}

/// Does what rules want done to a client: from now on it has these `ends` and `vars`.
pub fn carry_out(edits: &Edits, wire: Wire<'_>, ends: &mut Ends, vars: &mut Vars) {
    vars.keep(edits);
    let client = edits.client();
    ends.moved(client);
    if let Wire::Session(session) = wire {
        session.is_of(ends.client);
    }
    wire.follow(client);
}

/// The lines of `tcp_request` by what they are about, each without its first word.
#[derive(Default)]
pub(crate) struct Lines {
    connection: Vec<(String, Pos)>,
    session: Vec<(String, Pos)>,
    /// With `inspect-delay`, which belongs to them.
    pub content: Vec<(String, Pos)>,
}

pub(crate) fn place_of(line: &RuleText) -> Pos {
    Pos { file: line.file.clone(), line: line.line as u32 }
}

/// Compiles rules, and gathers all errors.
pub(crate) struct Compiler {
    set: AclSet,
    errors: Vec<String>,
}

impl Compiler {
    /// `set` has what all listeners share: the directory of the configuration, and the lists. The
    /// `acls` are those of this one.
    pub fn new(acls: &[NamedText], mut set: AclSet) -> Compiler {
        let mut errors = Vec::new();
        for a in acls {
            if let Err(e) = set.add_line(&format!("acl {} {}", a.name, a.body.text)) {
                errors.push(format!("{}:{}: acl {}: {}", a.body.file, a.body.line, a.name, e.message));
            }
        }
        Compiler { set, errors }
    }

    /// All that conditions may name.
    pub fn set(&self) -> &AclSet {
        &self.set
    }

    pub fn sort(&mut self, lines: &[RuleText]) -> Lines {
        let mut sorted = Lines::default();
        for l in lines {
            let pos = place_of(l);
            let text = l.text.trim();
            let (word, rest) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
            match word {
                "connection" => sorted.connection.push((rest.trim().to_string(), pos)),
                "session" => sorted.session.push((rest.trim().to_string(), pos)),
                "content" => sorted.content.push((rest.trim().to_string(), pos)),
                "inspect-delay" => sorted.content.push((text.to_string(), pos)),
                other => self.errors.push(format!("{pos}: tcp_request: expected connection, session, content or inspect-delay, got \"{other}\"")),
            }
        }
        sorted
    }

    pub fn rules(&mut self, lines: &[(String, Pos)], phase: Phase) -> RuleSet {
        let refs: Vec<(&str, Pos)> = lines.iter().map(|(text, pos)| (text.as_str(), pos.clone())).collect();
        RuleSet::parse(&refs, &self.set, phase).unwrap_or_else(|errors| {
            self.errors.extend(errors.iter().map(|e| format!("{}: {}", e.pos, e.message)));
            RuleSet::parse(&[], &self.set, phase).expect("no rules, no errors")
        })
    }

    /// Records an error of the lines that the compiler does not take.
    pub fn error(&mut self, message: String) {
        self.errors.push(message);
    }

    pub fn done<T>(self, compiled: T) -> Result<T, String> {
        if self.errors.is_empty() { Ok(compiled) } else { Err(self.errors.join("\n")) }
    }
}
