//! When a request got past each of its stages, for the log, the rules and the statistics
//! (configuration.txt 8.4). The marks come from the clock of the event loop.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use uniproxy_acl::ctx::Timers;

use crate::client_conn::ClientConn;
use crate::service::Worker;

/// How a request came.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Arrival {
    /// The number of the request ([`Worker::number`]).
    pub number: u64,
    /// It is the first one of its connection.
    pub first: bool,
    /// The stream of an HTTP/2 or HTTP/3 client; for HTTP/1, which request of the connection it is.
    pub stream: u64,
    /// The connection was accepted, or the request before this one was over.
    pub since: Instant,
    /// The handshakes were over: the same moment for every request but the first.
    pub ready: Instant,
    /// Its first byte came.
    pub began: Instant,
    /// Its head was complete. `None`: it never was.
    pub read: Option<Instant>,
}

/// What became of it. An attempt after a failed one starts the marks again, so what the failed
/// one took is in the queue; but the retries of a connection to the same server are all in the
/// time to connect.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Stages {
    /// It had a server.
    pub queued: Option<Instant>,
    /// It had a connection to it.
    pub connected: Option<Instant>,
    /// The head of the answer was complete.
    pub answered: Option<Instant>,
}

impl Stages {
    pub fn connect_time(&self) -> Option<Duration> {
        Some(self.connected?.saturating_duration_since(self.queued?))
    }

    pub fn response_time(&self) -> Option<Duration> {
        Some(self.answered?.saturating_duration_since(self.connected?))
    }
}

impl Arrival {
    /// The request of `conn` that began at `began`; `last` is when the one before it was over.
    pub fn new(w: &Worker, conn: &ClientConn, stream: u64, last: Option<Instant>, began: Instant, read: Option<Instant>) -> Arrival {
        // (Its connection may have been at work for others before.)
        uniproxy_rt::restart_task_cost();
        let (since, ready) = last.map_or((conn.accepted, conn.ready), |t| (t, t));
        Arrival { number: w.number(), first: last.is_none(), stream, since, ready, began, read }
    }

    /// The time since its first byte.
    pub fn active(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.began)
    }

    /// The times as they are `now`. All are differences of the same whole milliseconds: the
    /// parts add up to the total.
    pub fn timers(&self, stages: &Stages, now: Instant) -> Timers {
        let at = |t: Instant| t.saturating_duration_since(self.since).as_millis() as i64;
        let span = |from: Option<Instant>, to: Option<Instant>| Some((at(to?) - at(from?)).max(0));
        let Stages { queued, connected, answered } = *stages;
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        Timers {
            accepted: wall.saturating_sub(now.saturating_duration_since(self.since)),
            handshake: Some(at(self.ready)),
            idle: span(Some(self.ready), Some(self.began)),
            header: span(Some(self.began), self.read),
            queue: span(self.read, queued),
            connect: span(queued, connected),
            response: span(connected, answered),
            data: span(answered, Some(now)),
            active: span(Some(self.began), Some(now)),
            total: Some(at(now)),
        }
    }
}

#[cfg(test)]
impl Arrival {
    /// A request that came just now.
    pub fn now() -> Arrival {
        let now = Instant::now();
        Arrival { number: 0, first: true, stream: 1, since: now, ready: now, began: now, read: Some(now) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_parts_add_up_to_the_total() {
        let since = Instant::now();
        let at = |us: u64| since + Duration::from_micros(us);
        let came = Arrival { number: 1, first: true, stream: 1, since, ready: at(1_900), began: at(3_800), read: Some(at(5_700)) };
        let stages = Stages { queued: Some(at(7_600)), connected: Some(at(9_500)), answered: Some(at(11_400)) };
        let t = came.timers(&stages, at(13_300));
        let parts = [t.handshake, t.idle, t.header, t.queue, t.connect, t.response, t.data].map(Option::unwrap);
        assert_eq!(parts.iter().sum::<i64>(), 13);
        assert_eq!((t.total, t.active), (Some(13), Some(10)));
        assert_eq!((t.request(), t.user()), (Some(5), Some(11)));
    }

    #[test]
    fn a_stage_that_was_not_reached_has_no_time() {
        let since = Instant::now();
        let later = since + Duration::from_millis(5);
        let came = Arrival { number: 1, first: true, stream: 1, since, ready: since, began: since, read: None };
        let t = came.timers(&Stages::default(), later);
        assert_eq!((t.idle, t.header, t.request(), t.queue, t.connect, t.response, t.data), (Some(0), None, None, None, None, None, None));
        // No connection to the server that was chosen.
        let came = Arrival { read: Some(since), ..came };
        let t = came.timers(&Stages { queued: Some(later), ..Stages::default() }, later);
        assert_eq!((t.queue, t.connect, t.response), (Some(5), None, None));
    }
}
