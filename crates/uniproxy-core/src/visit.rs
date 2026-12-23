//! What becomes of each client of a TCP listener, for the access log.

use std::cell::Cell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};

use uniproxy_rules::LogLevel;

/// Is told about every client when it has gone. Must be quick: it runs on the event loop.
pub type Journal = Rc<dyn Fn(&Visit)>;

/// One client, from its connection to the end.
#[derive(Debug)]
pub struct Visit {
    pub since: Instant,
    /// The client and the address it connected to: as its PROXY header says, if there is one.
    pub client: SocketAddr,
    pub local: Option<SocketAddr>,
    /// The last server that was tried, by its place in the pool.
    pub server: Option<usize>,
    /// How long the client waited for a free server, and then for a connection to one, with the
    /// retries. `None`: it did not get that far.
    pub queued: Option<Duration>,
    pub connect: Option<Duration>,
    pub retries: u32,
    /// Bytes from the client, and to it.
    pub up: Cell<u64>,
    pub down: Cell<u64>,
    /// What a rule has said of the log line (`set-log-level`).
    pub log_level: Option<LogLevel>,
    /// How it ended, in the two letters of HAProxy ("Session state at disconnection").
    pub end: &'static str,
}

/// A visit that is reported when it is dropped: also if the proxy stops before the client goes.
pub(crate) struct Reported {
    visit: Visit,
    journal: Option<Journal>,
}

impl Reported {
    pub fn new(client: SocketAddr, local: Option<SocketAddr>, journal: Option<Journal>) -> Reported {
        let visit = Visit {
            since: Instant::now(),
            client,
            local,
            server: None,
            queued: None,
            connect: None,
            retries: 0,
            up: Cell::new(0),
            down: Cell::new(0),
            log_level: None,
            end: "KR",
        };
        Reported { visit, journal }
    }

    /// Nobody is told about this one.
    pub fn forget(&mut self) {
        self.journal = None;
    }
}

impl std::ops::Deref for Reported {
    type Target = Visit;
    fn deref(&self) -> &Visit {
        &self.visit
    }
}

impl std::ops::DerefMut for Reported {
    fn deref_mut(&mut self) -> &mut Visit {
        &mut self.visit
    }
}

impl Drop for Reported {
    fn drop(&mut self) {
        if let Some(journal) = &self.journal {
            journal(&self.visit);
        }
    }
}
