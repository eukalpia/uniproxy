//! `tcp-request` rules on a TCP listener: those that every listener has ([`FrontRules`]), and
//! `content` with `inspect-delay`, on the first bytes, before any server is contacted:
//! `"content reject if { req.ssl_sni -m end .internal }"`, `"inspect-delay 5s"`.

use std::time::Duration;

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::fact::Fact;
use uniproxy_acl::sample::Sample;
use uniproxy_buf::Buf;
use uniproxy_config::model::{NamedText, RuleText};
use uniproxy_rt::{self as rt, AsyncStream, Parting};
use uniproxy_rules::{Edits, Phase, RuleSet, TcpVerdict};

use crate::client_ctx::{Around, ClientCtx, Wire};
use crate::front_rules::{Compiler, FrontRules, carry_out, parting};
use crate::gate::Gate;
use crate::lb::Pool;
use crate::meter::Meter;
use crate::pace::Pace;
use crate::visit::Visit;

/// Compiled rules of one listener.
#[derive(Debug)]
pub struct TcpRules {
    pub(crate) front: FrontRules,
    content: RuleSet,
    /// How many of them are `capture`.
    captures: usize,
}

/// The most bytes `content` rules may wait for (HAProxy: the request buffer).
const MAX_INSPECT: usize = 16 * 1024;

impl TcpRules {
    /// Whether a rule marks packets (`set-fc-mark`, `set-bc-mark`), which takes a right that few processes have.
    pub fn marks_packets(&self) -> bool {
        self.front.marks_packets() || self.content.marks_packets()
    }

    /// Compiles `acls` (`name: body`) and the rule lines; every error with file:line. `set` has
    /// what all listeners share: the directory of the configuration, and the lists.
    pub fn compile(acls: &[NamedText], lines: &[RuleText], set: AclSet) -> Result<Option<TcpRules>, String> {
        if lines.is_empty() {
            return Ok(None);
        }
        let mut c = Compiler::new(acls, set);
        let lines = c.sort(lines);
        let mut slots = Vec::new();
        let rules = TcpRules {
            front: FrontRules::of(&lines, &mut c),
            content: c.rules(&lines.content, Phase::TcpRequestContent).bind_captures(&mut slots),
            captures: slots.len(),
        };
        c.done(Some(rules))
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
        matches!(which, Fact::FrontendName | Fact::BackendName).then(|| Sample::Str(self.gate.name().as_bytes().into()))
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
        may_change: false,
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
    let (verdict, edits) = r.front.on_session(&seen(at, visit));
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
        match r.content.eval_tcp(&ctx, &mut scratch, &mut edits, final_call) {
            TcpVerdict::NeedMoreData if !final_call => {}
            verdict => {
                visit.follow(&edits);
                visit.packets = edits.to_server();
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

impl Visit {
    /// Does what rules want done to the client.
    fn follow(&mut self, edits: &Edits) {
        carry_out(edits, Wire::Session(&self.session), &mut self.ends, &mut self.vars);
    }
}

/// Sends what the client sent during inspection, then the PROXY header bytes are already in
/// front of it.
pub(crate) async fn send_head<S: AsyncStream>(server: &S, head: Vec<u8>) -> bool {
    head.is_empty() || server.send_all(Buf::from_vec(head)).await.0.is_ok()
}
