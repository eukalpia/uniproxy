//! `tcp-request` rules on a TCP listener: `connection` (at accept), `session` (after the PROXY
//! header), and `content` with `inspect-delay` (on the first bytes, before any server is
//! contacted). Config lines are HAProxy's without the `tcp-request` keyword:
//! `"content reject if { req.ssl_sni -m end .internal }"`, `"inspect-delay 5s"`.

use std::net::SocketAddr;
use std::time::Duration;

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::{Ctx, FrontConn, StickTables, TlsSession};
use uniproxy_acl::fact::Fact;
use uniproxy_acl::sample::Sample;
use uniproxy_buf::Buf;
use uniproxy_rt::{self as rt, AsyncStream, TcpStream};
use uniproxy_rules::{Edits, Phase, Pos, RuleSet, TcpVerdict, Vars};

use crate::gate::Gate;
use crate::lb::Pool;
use crate::meter::Meter;
use crate::pace::Pace;
use crate::greeting::{ClientTls, Ends};
use crate::proxy_protocol::Tlvs;
use crate::sessions::Session;
use crate::stick::StickState;
use crate::visit::Visit;

/// Compiled rules of one listener.
pub struct TcpRules {
    connection: RuleSet,
    session: RuleSet,
    content: RuleSet,
    /// How many of them are `capture`.
    captures: usize,
}

/// The most bytes `content` rules may wait for (HAProxy: the request buffer).
const MAX_INSPECT: usize = 16 * 1024;

impl std::fmt::Debug for TcpRules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TcpRules({} connection, {} session, {} content)", self.connection.len(), self.session.len(), self.content.len())
    }
}

impl TcpRules {
    /// Compiles `acls` (`name: body`) and the rule lines; every error with file:line. `set` has
    /// what all listeners share: the directory of the configuration, and the lists.
    pub fn compile(
        acls: &[uniproxy_config::model::NamedText],
        lines: &[uniproxy_config::model::RuleText],
        mut set: AclSet,
    ) -> Result<Option<TcpRules>, String> {
        if lines.is_empty() {
            return Ok(None);
        }
        let mut errors = Vec::new();
        for a in acls {
            if let Err(e) = set.add_line(&format!("acl {} {}", a.name, a.body.text)) {
                errors.push(format!("{}:{}: acl {}: {}", a.body.file, a.body.line, a.name, e.message));
            }
        }
        let (mut conn, mut sess, mut cont) = (Vec::new(), Vec::new(), Vec::new());
        for l in lines {
            let pos = Pos { file: l.file.clone(), line: l.line as u32 };
            let text = l.text.trim();
            let (word, rest) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
            match word {
                "connection" => conn.push((rest.trim().to_string(), pos)),
                "session" => sess.push((rest.trim().to_string(), pos)),
                "content" => cont.push((rest.trim().to_string(), pos)),
                "inspect-delay" => cont.push((text.to_string(), pos)),
                other => errors.push(format!(
                    "{}:{}: tcp_request: expected connection, session, content or inspect-delay, got \"{other}\"",
                    l.file, l.line
                )),
            }
        }
        let mut compile = |lines: &[(String, Pos)], phase| {
            let refs: Vec<(&str, Pos)> = lines.iter().map(|(t, p)| (t.as_str(), p.clone())).collect();
            match RuleSet::parse(&refs, &set, phase) {
                Ok(r) => r,
                Err(es) => {
                    errors.extend(es.iter().map(|e| format!("{}: {}", e.pos, e.message)));
                    RuleSet::parse(&[], &set, phase).expect("empty rule set")
                }
            }
        };
        let mut slots = Vec::new();
        let rules = TcpRules {
            connection: compile(&conn, Phase::TcpRequestConnection),
            session: compile(&sess, Phase::TcpRequestSession),
            content: compile(&cont, Phase::TcpRequestContent).bind_captures(&mut slots),
            captures: slots.len(),
        };
        if errors.is_empty() { Ok(Some(rules)) } else { Err(errors.join("\n")) }
    }
}

/// Where a client is: the counters and names that the rules and the log read.
#[derive(Clone, Copy)]
pub struct Place<'a> {
    pub gate: &'a Gate,
    pub pool: &'a Pool,
    pub meter: &'a Meter,
    /// What the connection has in the stick tables, when the process has any.
    pub stick: Option<&'a StickState>,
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
        matches!(which, Fact::FrontendName | Fact::BackendName).then(|| Sample::Str(self.gate.name().as_bytes().into()))
    }
}

/// What tells of the way to the client.
#[derive(Clone, Copy)]
enum Wire<'a> {
    /// It has just come, and may not stay.
    New(&'a TcpStream),
    Session(&'a Session),
}

/// What the rules see of a TCP connection.
#[derive(Clone, Copy)]
pub(crate) struct TcpCtx<'a> {
    at: Place<'a>,
    ends: Ends,
    wire: Wire<'a>,
    tls: Option<&'a ClientTls>,
    announced: Option<&'a Tlvs>,
    vars: Option<&'a Vars>,
    payload: Option<&'a [u8]>,
    may_change: bool,
}

impl<'a> TcpCtx<'a> {
    /// A client that has been greeted.
    pub(crate) fn of(at: Place<'a>, visit: &'a Visit) -> TcpCtx<'a> {
        TcpCtx { tls: visit.tls.as_ref(), announced: visit.announced.as_ref(), vars: Some(&visit.vars), ..TcpCtx::accepted(at, visit.ends, Wire::Session(&visit.session)) }
    }

    /// One of which nothing is known but where it is from.
    fn accepted(at: Place<'a>, ends: Ends, wire: Wire<'a>) -> TcpCtx<'a> {
        TcpCtx { at, ends, wire, tls: None, announced: None, vars: None, payload: None, may_change: false }
    }
}

impl Ctx for TcpCtx<'_> {
    fn ssl_fc(&self) -> bool {
        self.tls.is_some()
    }
    fn ssl_sni(&self) -> Option<&[u8]> {
        self.tls?.sni.as_deref().map(str::as_bytes)
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.tls?.alpn.as_deref()
    }
    fn ssl_client_cert(&self) -> Option<&[u8]> {
        self.tls?.cert.as_deref()
    }
    fn ssl_front_cert(&self) -> Option<&[u8]> {
        self.tls?.own_cert()
    }
    fn tls_session(&self) -> Option<TlsSession> {
        self.tls?.session
    }
    fn front_conn(&self) -> Option<FrontConn> {
        Some(front_conn(self.announced))
    }
    fn src(&self) -> Option<SocketAddr> {
        self.ends.client.inet()
    }
    fn dst(&self) -> Option<SocketAddr> {
        self.ends.local?.inet()
    }
    fn counter(&self, name: &str, arg: Option<&str>) -> Option<i64> {
        self.at.counter(name, arg)
    }
    fn fact(&self, which: Fact) -> Option<Sample<'_>> {
        match which {
            Fact::Announced(kind) => Some(Sample::Str(self.announced?.get(kind)?.into())),
            Fact::ClientHello | Fact::ClientChain | Fact::CrtName => self.tls?.fact(which),
            Fact::ClientPath(what) if let Wire::New(client) = self.wire => crate::path::sample(&client.path(), what),
            Fact::ClientSyn if let Wire::New(client) = self.wire => Some(Sample::Bin(client.handle().saved_syn()?.into())),
            Fact::ClientPath(_) | Fact::ClientSyn | Fact::ClientGlitches | Fact::ClientStreams if let Wire::Session(session) = self.wire => {
                session.fact(which)
            }
            _ => self.at.fact(which),
        }
    }
    fn stick_tables(&self) -> Option<&dyn StickTables> {
        self.at.stick.map(|s| s as &dyn StickTables)
    }
    fn var(&self, name: &str) -> Option<Sample<'_>> {
        match self.vars {
            Some(vars) => vars.get(name),
            None => Vars::default().get(name),
        }
    }
    fn req_payload(&self) -> Option<&[u8]> {
        self.payload
    }
    fn payload_may_change(&self) -> bool {
        self.may_change
    }
}

/// What the fetches on the client's connection see of one that carries no HTTP.
pub fn front_conn(announced: Option<&Tlvs>) -> FrontConn {
    FrontConn { http_major: 1, received_proxy: announced.is_some(), streams_limit: Some(1) }
}

fn refused(v: &TcpVerdict) -> bool {
    matches!(v, TcpVerdict::Reject | TcpVerdict::SilentDrop { .. } | TcpVerdict::Close)
}

/// `connection` rules, at accept, and what they set. `false`: drop the connection.
pub(crate) fn on_connection(r: &TcpRules, at: Place<'_>, client: &TcpStream, ends: Ends, vars: &mut Vars) -> bool {
    let mut edits = Edits::default();
    let verdict = r.connection.eval_tcp(&TcpCtx::accepted(at, ends, Wire::New(client)), &mut Scratch::default(), &mut edits, true);
    vars.keep(&edits);
    !refused(&verdict)
}

/// `session` and `content` rules. Reads the first bytes while `content` rules wait for them
/// (up to `inspect-delay`) and appends them to `head`. `false`: drop the connection.
pub(crate) async fn on_session_and_content(
    r: &TcpRules,
    at: Place<'_>,
    client: &impl AsyncStream,
    visit: &mut Visit,
    pace: &Pace,
    head: &mut Vec<u8>,
) -> bool {
    let mut edits = Edits::default();
    let verdict = r.session.eval_tcp(&TcpCtx::of(at, visit), &mut Scratch::default(), &mut edits, true);
    visit.vars.keep(&edits);
    if refused(&verdict) {
        return false;
    }
    // HAProxy counts the session after its `session` rules, for the entries tracked so far.
    if let Some(stick) = at.stick {
        stick.session_started();
    }
    if r.content.is_empty() {
        return true;
    }
    let delay = r.content.inspect_delay().unwrap_or(Duration::ZERO);
    let deadline = rt::now() + delay;
    let mut edits = Edits::default();
    let mut scratch = Scratch::default();
    let mut eof = false;
    loop {
        let final_call = delay.is_zero() || eof || head.len() >= MAX_INSPECT || rt::now() >= deadline;
        let ctx = TcpCtx { payload: Some(head), may_change: !final_call, ..TcpCtx::of(at, visit) };
        match r.content.eval_tcp(&ctx, &mut scratch, &mut edits, final_call) {
            TcpVerdict::NeedMoreData if !final_call => {}
            v => {
                visit.vars.keep(&edits);
                pace.follow(edits.bandwidth());
                let said = &mut visit.said;
                said.level = edits.log_level();
                said.captures.resize(r.captures, None);
                for (_, slot, value) in edits.captures() {
                    said.captures[*slot] = Some(value.clone());
                }
                return !refused(&v);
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

/// Sends what the client sent during inspection, then the PROXY header bytes are already in
/// front of it.
pub(crate) async fn send_head<S: AsyncStream>(server: &S, head: Vec<u8>) -> bool {
    head.is_empty() || server.send_all(Buf::from_vec(head)).await.0.is_ok()
}
