//! What becomes of each client of a TCP listener, for the access log.

use std::cell::Cell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};

use uniproxy_rules::LogLevel;

/// Is told about every client when it has gone. Must be quick: it runs on the event loop.
pub type Journal = Rc<dyn Fn(&Visit)>;

/// What the rules have for the log line.
#[derive(Debug, Default)]
pub struct Said {
    /// `set-log-level`
    pub level: Option<LogLevel>,
    /// `capture <sample> len <n>`, in the order of the rules.
    pub captures: Vec<Option<Vec<u8>>>,
}

/// One client, from its connection to the end.
#[derive(Debug)]
pub struct Visit {
    pub since: Instant,
    /// The client and the address it connected to: as its PROXY header says, if there is one.
    pub client: SocketAddr,
    pub local: Option<SocketAddr>,
    /// How long its PROXY header took.
    pub greeted: Duration,
    /// The last server that was tried, by its place in the pool.
    pub server: Option<usize>,
    /// How long the client waited for the rules and a free server, and then for a connection to
    /// one, with the retries. `None`: it did not get that far.
    pub queued: Option<Duration>,
    pub connect: Option<Duration>,
    pub retries: u32,
    /// How many waited for a server when it began to.
    pub ahead: usize,
    /// Bytes from the client, and to it.
    pub up: Cell<u64>,
    pub down: Cell<u64>,
    pub said: Said,
    /// How it ended, in the two letters of HAProxy ("Session state at disconnection").
    pub end: &'static str,
}

impl Visit {
    /// Whether it got to a server.
    pub fn was_served(&self) -> bool {
        self.connect.is_some() && !matches!(self.end, "SC" | "sC" | "KC")
    }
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
            greeted: Duration::ZERO,
            server: None,
            queued: None,
            connect: None,
            retries: 0,
            ahead: 0,
            up: Cell::new(0),
            down: Cell::new(0),
            said: Said::default(),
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
