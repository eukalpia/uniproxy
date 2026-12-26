//! The time and retry values that rules set (`set-timeout`, `set-retries`,
//! `disable-l7-retry`) and the wait that stops an evaluation (`pause`, `wait-for-body`).

use std::time::Duration;

use super::Edits;

/// The timeouts of a route that `set-timeout` can change (configuration.txt 4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutKind {
    Connect,
    Queue,
    /// The server side: `timeouts.request` and `timeouts.idle`.
    Server,
    Tarpit,
    Tunnel,
    /// `timeouts.client`
    Client,
}

impl TimeoutKind {
    pub(crate) const COUNT: usize = 6;

    pub(crate) fn index(self) -> usize {
        self as usize
    }
}

/// The most of a body that `wait-for-body` waits for. It is all in memory meanwhile, for every
/// request that waits (HAProxy's limit is its buffer, 16 KiB by default).
pub const MOST_BODY: usize = 32 * 1024;

/// Why an evaluation stopped to wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suspend {
    /// `pause`: for a time. The rule after it is next.
    Pause(Duration),
    /// `wait-for-body`: until `enough` bytes of the body are here, or all of it, and for at most
    /// `time`. After that the message fails, unless `no_fail`. The rule after it is next.
    Body { time: Duration, enough: usize, no_fail: bool },
    /// `wait-for-handshake`: until the handshake of a client that has sent early data is over. The rule after it is next.
    Handshake,
    /// A fetch has asked for what is not known yet ([`uniproxy_acl::ctx::Ctx::undecided`]). The
    /// same rule is next.
    Answer,
    /// Somebody else is asked ([`Edits::wanted`]). The same rule is next.
    Lookup,
}

impl Edits {
    /// The `set-timeout` value of `kind` set by this evaluation, if any.
    pub fn timeout(&self, kind: TimeoutKind) -> Option<Duration> {
        self.timeouts[kind.index()]
    }

    /// The `set-retries` value, if a rule set one.
    pub fn retries(&self) -> Option<u32> {
        self.retries
    }

    /// Whether `disable-l7-retry` was run.
    pub fn l7_retry_off(&self) -> bool {
        self.l7_retry_off
    }

    /// The wait that stopped the evaluation, or `None` when it ran to its end (or to a final
    /// action). It goes on with the rule [`Edits::resume_at`].
    pub fn suspended(&self) -> Option<Suspend> {
        self.suspend
    }

    /// The index of the rule an evaluation stopped by [`Edits::suspended`] goes on with.
    pub fn resume_at(&self) -> usize {
        self.resume
    }

    pub(crate) fn set_timeout(&mut self, kind: TimeoutKind, time: Duration) {
        self.timeouts[kind.index()] = Some(time);
    }

    pub(crate) fn set_retries(&mut self, n: u32) {
        self.retries = Some(n);
    }

    pub(crate) fn disable_l7_retry(&mut self) {
        self.l7_retry_off = true;
    }

    pub(crate) fn clear_suspend(&mut self) {
        self.suspend = None;
    }

    /// Stops the evaluation: `next` is the rule that runs when it resumes.
    pub(crate) fn suspend(&mut self, how: Suspend, next: usize) {
        self.suspend = Some(how);
        self.resume = next;
    }
}
