//! The rules on a client before its first request (`listen.tcp_request`): they turn away who is not
//! wanted, say who a client is, and count it in the stick tables, whatever version of HTTP it speaks.
//! Each of `listen.more` has its own. Those of `listen.quic_initial` do so before a client of HTTP/3 has a
//! connection.

use uniproxy_core::client_ctx::{Around, ClientCtx, Wire};
use uniproxy_core::front_rules::{FrontRules, Guest, carry_out};
use uniproxy_core::gate::Open;
use uniproxy_core::greeting::Ends;
use uniproxy_core::stick::Shared;
use uniproxy_acl::fact::Fact;
use uniproxy_acl::sample::Sample;
use uniproxy_quic::{Attempt, Verdict};
use uniproxy_config::model::AcceptProxy;
use uniproxy_rt::Parting;
use uniproxy_rules::TcpVerdict;

use crate::client_conn::{ClientConn, canonical_ends};
use crate::frontend::FrontId;
use crate::place::Place;
use crate::service::Worker;

/// The rules, and the tables that they read. `None` of them: there are none.
pub(crate) struct Front {
    pub rules: FrontRules,
    pub stick: Option<Shared>,
}

impl Around for Place<'_> {
    fn counter(&self, name: &str, arg: Option<&str>) -> Option<i64> {
        Place::counter(self, name, arg)
    }
    fn fact(&self, which: Fact) -> Option<Sample<'_>> {
        Place::fact(self, which)
    }
}

impl Worker {
    /// The `quic-initial` rules on a client whose first datagram has come.
    pub(crate) fn judge(&self, attempt: &Attempt) -> Verdict {
        let Some(front) = &self.svc.frontend(FrontId::HTTPS).rules else { return Verdict::Accept };
        let ends = canonical_ends(Ends { client: attempt.from.into(), local: Some(attempt.to.into()) });
        let verdict = match front.rules.on_first_datagram(&self.outside(FrontId::HTTPS), ends, front.stick.as_ref()) {
            TcpVerdict::Reject => Verdict::Refuse,
            TcpVerdict::SilentDrop { .. } => Verdict::Ignore,
            TcpVerdict::SendRetry => return Verdict::Retry,
            _ => return Verdict::Accept,
        };
        self.turned_away(FrontId::HTTPS);
        verdict
    }

    /// The `connection` rules on a client that has just come over `wire`, and then its place among
    /// the open connections, for which it may have to wait. `Err`: how it is turned away.
    /// `from`: whom this listener takes at all.
    pub(crate) async fn admit(&self, id: FrontId, wire: Wire<'_>, ends: Ends, from: &AcceptProxy) -> Result<(Open, Guest), Parting> {
        let ends = canonical_ends(ends);
        let front = self.svc.frontend(id).rules.as_deref();
        let mut guest = Guest::new(ends, front.and_then(|f| f.stick.as_ref()));
        let welcome = || match front {
            _ if !from.takes(ends.client) => Err(Parting::Close),
            Some(f) => f.rules.on_connection(&self.outside(id), wire, &mut guest),
            None => Ok(()),
        };
        match self.svc.gate(id).enter_if(welcome).await {
            Ok(place) => Ok((place, guest)),
            Err(how) => {
                self.turned_away(id);
                Err(how)
            }
        }
    }

    /// The `session` rules, on a client that has introduced itself. False: they have broken off its
    /// connection. Supports async SPOE lookups without holding any `RefCell` borrow across `.await`.
    pub(crate) async fn welcomes(&self, client: &mut ClientConn) -> bool {
        let id = client.front;
        let Some(front) = &self.svc.frontend(id).rules else { return true };
        let mut ends = Ends { client: client.peer, local: client.local };
        let mut edits = uniproxy_rules::Edits::default();
        let verdict = loop {
            let verdict = {
                let sess = client.vars.borrow();
                let ctx = ClientCtx {
                    around: &self.outside(id),
                    ends,
                    wire: Wire::Session(&client.session),
                    tls: client.tls.as_deref(),
                    announced: client.announced.as_ref(),
                    vars: &sess.vars,
                    stick: client.stick.as_deref(),
                    payload: None,
                    response: None,
                    may_change: false,
                    spoe: None,
                    priority: uniproxy_rules::Priority::default(),
                };
                front.rules.step_session(&ctx, &mut edits)
            };
            if edits.suspended() == Some(uniproxy_rules::Suspend::Lookup)
                && let Some(q) = edits.wanted().cloned()
            {
                let answer = self.svc.lookups.answer_for(&q, ends.client.ip()).await;
                edits.learn(q, answer);
                continue;
            }
            break verdict;
        };
        if let (Ok(()), Some(stick)) = (&verdict, client.stick.as_deref()) {
            stick.session_started();
        }
        {
            let mut sess = client.vars.borrow_mut();
            carry_out(&edits, Wire::Session(&client.session), &mut ends, &mut sess.vars);
        }
        let ends = canonical_ends(ends);
        (client.peer, client.local) = (ends.client, ends.local);
        if let Err(how) = verdict {
            client.session.part(how);
            self.turned_away(id);
        }
        verdict.is_ok()
    }

    /// Where a client is before it has asked for a site.
    fn outside(&self, front: FrontId) -> Place<'_> {
        Place { w: self, front, site: None, route: None }
    }

    fn turned_away(&self, front: FrontId) {
        self.counters(front).denied();
    }
}
