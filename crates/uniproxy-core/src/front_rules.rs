//! The rules that every listener has, of TCP and of HTTP: `tcp-request connection`, on a client that
//! has just come, and `tcp-request session`, on one that has introduced itself with its PROXY header
//! and its TLS handshake. They are there to turn clients away cheaply, to say who a client is, and
//! to count it in the stick tables.
//!
//! The lines are those of HAProxy without `tcp-request`: `"connection reject if { src -f bad.lst }"`.

use std::rc::Rc;

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_config::model::{NamedText, RuleText};
use uniproxy_rt::Parting;
use uniproxy_rules::{Edits, Phase, Pos, RuleSet, TcpVerdict, Vars};

use crate::client_ctx::{Around, ClientCtx, Wire};
use crate::greeting::Ends;
use crate::stick::{Shared, StickState};

/// The compiled rules of one listener.
#[derive(Debug)]
pub struct FrontRules {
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
}

impl Guest {
    /// `stick`: the tables of the process, if rules or logs may ask for them.
    pub fn new(ends: Ends, stick: Option<&Shared>) -> Guest {
        let stick = stick.map(|s| Rc::new(StickState::tcp(s.tables.clone(), s.epoch)));
        Guest { ends, vars: Vars::default(), stick, expects_proxy: false }
    }
}

impl FrontRules {
    /// Compiles the lines of a site's listener, whose requests have rules of their own; every
    /// error with file:line. `None`: there are no rules.
    pub fn compile(acls: &[NamedText], lines: &[RuleText], set: AclSet) -> Result<Option<FrontRules>, String> {
        if lines.is_empty() {
            return Ok(None);
        }
        let mut c = Compiler::new(acls, set);
        let lines = c.sort(lines);
        for (_, pos) in &lines.content {
            c.errors.push(format!("{pos}: tcp_request: \"content\" is for `tcp` listeners; for sites there is http_request"));
        }
        let rules = FrontRules::of(&lines, &mut c);
        c.done(Some(rules))
    }

    pub(crate) fn of(lines: &Lines, c: &mut Compiler) -> FrontRules {
        FrontRules {
            connection: c.rules(&lines.connection, Phase::TcpRequestConnection),
            session: c.rules(&lines.session, Phase::TcpRequestSession),
        }
    }

    /// Whether a rule leaves something for the requests.
    pub fn leaves_state(&self) -> bool {
        self.connection.leaves_state() || self.session.leaves_state()
    }

    /// Whether a rule marks packets (`set-fc-mark`), which takes a right that few processes have.
    pub fn marks_packets(&self) -> bool {
        self.connection.marks_packets() || self.session.marks_packets()
    }

    /// The `connection` rules, on a client that has just come over `wire`. `Err`: how it is turned
    /// away.
    pub fn on_connection(&self, around: &dyn Around, wire: Wire<'_>, guest: &mut Guest) -> Result<(), Parting> {
        let ctx = ClientCtx {
            around,
            ends: guest.ends,
            wire,
            tls: None,
            announced: None,
            vars: &guest.vars,
            stick: guest.stick.as_deref(),
            payload: None,
            may_change: false,
        };
        let (verdict, edits) = run(&self.connection, &ctx);
        guest.expects_proxy = edits.expects_proxy();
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
        TcpVerdict::Continue | TcpVerdict::Accept | TcpVerdict::NeedMoreData => None,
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

    pub fn sort(&mut self, lines: &[RuleText]) -> Lines {
        let mut sorted = Lines::default();
        for l in lines {
            let pos = Pos { file: l.file.clone(), line: l.line as u32 };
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

    pub fn done<T>(self, compiled: T) -> Result<T, String> {
        if self.errors.is_empty() { Ok(compiled) } else { Err(self.errors.join("\n")) }
    }
}
