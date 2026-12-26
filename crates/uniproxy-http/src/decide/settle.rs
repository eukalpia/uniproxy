//! A request that has to wait before it can be decided: for its body, for a password check, or
//! because a rule says so (`pause`). The protocols differ only in how they wait ([`Waiting`]).

use std::future::Future;
use std::rc::Rc;
use std::time::Duration;

use super::{Memo, Plan, Vouched, own_error};
use crate::forward_auth::{self, Said};
use crate::reply::{Halt, Over, Wait};
use crate::service::Worker;
use crate::stats_page::Answer;

/// Why a wait has not ended as it should.
pub(crate) enum Broken {
    /// The client has gone: nobody waits for an answer.
    Gone,
    /// The request is refused with this status.
    Refused(u16),
}

/// A request of some protocol, between two rounds of [`super::decide`].
pub(crate) trait Waiting {
    fn decide(&self, memo: &mut Memo) -> Result<Plan, Halt>;
    /// Lets the time pass, unless the client goes away.
    async fn pause(&mut self, time: Duration) -> Result<(), Broken>;
    /// Waits for `work`, unless the client goes away first. A protocol that can tell that the client
    /// has left should drop `work` then; by default it is waited for.
    async fn unless_gone<T>(&mut self, work: impl Future<Output = T>) -> Result<T, Broken> {
        Ok(work.await)
    }
    /// What has arrived of the body, once that is `enough` bytes or all of it. It stays where
    /// it is, for the server. A body that is larger than `most` is refused.
    async fn body(&mut self, enough: usize, most: Option<u64>, time: Duration) -> Result<Vec<u8>, Broken>;
}

/// Goes on with a request that `halt` has stopped, until it is decided. `None`: the client has
/// gone meanwhile.
pub(crate) async fn settle(request: &mut impl Waiting, mut halt: Halt, memo: &mut Memo, w: &Rc<Worker>) -> Option<Result<Plan, Over>> {
    loop {
        let (why, resume) = match halt {
            Halt::Over(over) => return Some(Err(over)),
            Halt::Wait { why, resume } => (why, resume),
        };
        if resume.is_some() {
            memo.resume = resume;
        }
        // What the log calls it, if nothing comes of the wait and no rule has asked for it.
        let what = match &why {
            Wait::Body { .. } => "http-buffer-request",
            Wait::Vouch(_) => "forward_auth",
            Wait::Time(_) | Wait::Handshake | Wait::Password { .. } | Wait::Lookup(_) | Wait::Statistics(_) => "",
        };
        let waited = match why {
            Wait::Time(time) => request.pause(time).await,
            Wait::Handshake => {
                let pending = memo.pending();
                let is_over = async { if let Some(pending) = &pending { pending.finish().await } else { true } };
                request.unless_gone(is_over).await.and_then(|is_over| if is_over { Ok(()) } else { Err(Broken::Gone) })
            }
            Wait::Body { enough, time, no_fail } => {
                memo.sought = memo.sought.max(enough);
                // (What did not come in that time is not waited for again.)
                let known = no_fail && !memo.in_vain.is_zero() && time <= memo.in_vain;
                let route = memo.resume.as_ref().and_then(|r| r.route());
                let most = memo.site.and_then(|site| w.svc.body_most.most(site.index(), route));
                let mut body = request.body(if known { 0 } else { enough }, most, time).await;
                if no_fail && matches!(body, Err(Broken::Refused(408))) {
                    memo.in_vain = time;
                    // What is here has to do.
                    body = request.body(0, most, time).await;
                }
                if let Ok(b) = &body
                    && most.is_some_and(|max| b.len() as u64 > max)
                {
                    body = Err(Broken::Refused(413));
                }
                body.map(|b| memo.body = Some(b))
            }
            Wait::Password { list, header } => match request.unless_gone(memo.verify(w, list, header)).await {
                Ok(true) => Ok(()),
                Ok(false) => Err(Broken::Refused(503)),
                Err(gone) => Err(gone),
            },
            Wait::Lookup(question) => match request.unless_gone(w.svc.lookups.answer_for(&question, memo.client_ip())).await {
                Ok(answer) => {
                    if let Some(resume) = memo.resume.as_mut() {
                        resume.edits.learn(question, answer);
                    }
                    Ok(())
                }
                Err(gone) => Err(gone),
            },
            Wait::Vouch(question) => match request.unless_gone(Box::pin(forward_auth::ask(w, *question))).await {
                Ok(Ok(Said::Yes { names, fields })) => {
                    if let Some(resume) = memo.resume.as_mut() {
                        resume.edits.replace_fields(&names, fields);
                        if let Vouched::By(services) = &mut memo.vouched {
                            *services += 1;
                        }
                    }
                    Ok(())
                }
                Ok(Ok(Said::No(refusal))) => {
                    memo.vouched = Vouched::No(Box::new(refusal));
                    Ok(())
                }
                Ok(Err(status)) => Err(Broken::Refused(status)),
                Err(gone) => Err(gone),
            },
            Wait::Statistics(ask) => {
                let client = memo.client_ip();
                let made = async { if let Some(office) = &w.svc.stats_office { office.ask(ask, client).await } else { Answer::Busy } };
                request.unless_gone(Box::pin(made)).await.map(|answer| memo.statistics = Some(answer))
            }
        };
        match waited {
            Ok(()) => {}
            Err(Broken::Gone) => return None,
            Err(Broken::Refused(status)) => {
                memo.waited_in_vain(what);
                if memo.site.is_some() {
                    memo.refused = Some(status);
                    if let Err(Halt::Over(over)) = request.decide(memo) {
                        return Some(Err(over));
                    }
                }
                return Some(Err(Over::Reply(own_error(w, status))));
            }
        }
        match request.decide(memo) {
            Ok(plan) => return Some(Ok(plan)),
            Err(h) => halt = h,
        }
    }
}
