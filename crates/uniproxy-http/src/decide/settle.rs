//! A request that has to wait before it can be decided: for its body, for a password check, or
//! because a rule says so (`pause`). The protocols differ only in how they wait ([`Waiting`]).

use std::future::Future;
use std::time::Duration;

use super::{Memo, Plan, own_error};
use crate::reply::{Halt, Over, Wait};
use crate::service::Worker;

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
    /// it is, for the server.
    async fn body(&mut self, enough: usize, time: Duration) -> Result<Vec<u8>, Broken>;
}

/// Goes on with a request that `halt` has stopped, until it is decided. `None`: the client has
/// gone meanwhile.
pub(crate) async fn settle(request: &mut impl Waiting, mut halt: Halt, memo: &mut Memo, w: &Worker) -> Option<Result<Plan, Over>> {
    loop {
        let (why, resume) = match halt {
            Halt::Over(over) => return Some(Err(over)),
            Halt::Wait { why, resume } => (why, resume),
        };
        if resume.is_some() {
            memo.resume = resume;
        }
        let waited = match why {
            Wait::Time(time) => request.pause(time).await,
            Wait::Body { enough, time, no_fail } => {
                memo.sought = memo.sought.max(enough);
                // (What did not come in that time is not waited for again.)
                let known = no_fail && !memo.in_vain.is_zero() && time <= memo.in_vain;
                let mut body = request.body(if known { 0 } else { enough }, time).await;
                if no_fail && matches!(body, Err(Broken::Refused(408))) {
                    memo.in_vain = time;
                    // What is here has to do.
                    body = request.body(0, time).await;
                }
                body.map(|b| memo.body = Some(b))
            }
            Wait::Password { list, header } => {
                memo.verify(w, list, header).await;
                Ok(())
            }
            Wait::Lookup(key) => match request.unless_gone(w.svc.lookups.resolve(&key.resolvers, &key.name, key.ipv4_first)).await {
                Ok(ip) => {
                    if let Some(resume) = memo.resume.as_mut() {
                        resume.edits.learn_lookup(key, ip);
                    }
                    Ok(())
                }
                Err(gone) => Err(gone),
            },
        };
        match waited {
            Ok(()) => {}
            Err(Broken::Gone) => return None,
            Err(Broken::Refused(status)) => return Some(Err(Over::Reply(own_error(w, status)))),
        }
        match request.decide(memo) {
            Ok(plan) => return Some(Ok(plan)),
            Err(h) => halt = h,
        }
    }
}
