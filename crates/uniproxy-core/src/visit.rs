//! What becomes of each client of a TCP listener, for the access log.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::{Duration, Instant};

use uniproxy_acl::conn_error::ConnError;
use uniproxy_rt::Handle;
use uniproxy_rules::{DoLog, Edits, LogLevel, Packets, Priority, Vars};

use crate::agents::SpoeStreamState;
use crate::front_rules::Guest;
use crate::greeting::{ClientTls, Ends};
use crate::lb::Seat;
use crate::proxy_protocol::Tlvs;
use crate::sessions::Session;
use crate::stick::StickState;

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
    pub ends: Ends,
    /// Its place among the open connections.
    pub session: Session,
    /// The fields of its PROXY header, if there is one.
    pub announced: Option<Tlvs>,
    /// What its TLS handshake has told, on a listener with TLS.
    pub tls: Option<ClientTls>,
    /// How long its PROXY header and its TLS handshake took.
    pub greeted: Duration,
    /// The last server that was tried.
    pub server: Option<Seat>,
    /// The connection to it. It is open while the journal is told, if the client was served.
    pub to_server: Option<Handle>,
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
    /// The same in datagrams, for a session of them. `None`: it is a connection.
    pub datagrams: Option<[u64; 2]>,
    pub said: Said,
    /// What the rules want of the packets to the server.
    pub packets: Packets,
    /// Its place among those who wait for a server, as the rules want it.
    pub priority: Priority,
    /// The variables that the rules have set, of any scope: a client is one session, and one
    /// transaction.
    pub vars: Vars,
    /// Per-session SPOE state (disabled engines, cumulative ms). `None` when no SPOE ran.
    pub spoe: Option<Box<SpoeStreamState>>,
    /// What the rules on the answer of the server have set. It is kept with the rest when the client goes.
    pub(crate) later: RefCell<Option<Box<Edits>>>,
    /// Why it got no further than its PROXY header or its TLS handshake.
    pub lost: Option<ConnError>,
    /// How it ended, in the two letters of HAProxy ("Session state at disconnection").
    pub end: &'static str,
    /// Its entries in the stick tables, when the process has any. Given back (`conn_cur`) when the
    /// visit is dropped.
    pub stick: Option<Rc<StickState>>,
    /// The pool that took it: 0 is the listener's own, the others are its routes in order.
    pub pool: usize,
    /// The `do-log` calls of its rules: the profile (`None`: the listener's line) and the rule set.
    /// Written before the line of the connection. Empty, and no allocation, unless a rule asks.
    pub asked: Vec<Asked>,
    /// Turned away by a `tcp-request connection` rule: only what `do-log` asked is written.
    pub refused: bool,
}

/// A `do-log` call: the profile, the rule set that made it, and the `loggers` lists it goes to.
pub type Asked = DoLog;

impl Visit {
    /// It is over: nothing became of it.
    pub(crate) fn failed(&mut self, error: ConnError) {
        (self.lost, self.end) = (Some(error), "PR");
    }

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
    pub fn new(guest: Guest, session: Session, journal: Option<Journal>) -> Reported {
        let Guest { ends, vars, stick, asked, expects_proxy: _ } = guest;
        let visit = Visit {
            since: Instant::now(),
            ends,
            session,
            announced: None,
            tls: None,
            greeted: Duration::ZERO,
            server: None,
            to_server: None,
            queued: None,
            connect: None,
            retries: 0,
            ahead: 0,
            up: Cell::new(0),
            down: Cell::new(0),
            datagrams: None,
            said: Said::default(),
            packets: Packets::default(),
            priority: Priority::default(),
            vars,
            spoe: None,
            later: RefCell::default(),
            lost: None,
            pool: 0,
            end: "KR",
            stick,
            asked,
            refused: false,
        };
        Reported { visit, journal }
    }
}

impl Reported {
    /// Somebody else reports it.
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
        if let Some(edits) = self.visit.later.take() {
            self.visit.vars.keep(&edits);
            self.visit.said.level = edits.log_level().or(self.visit.said.level);
            self.visit.asked.extend(edits.do_logs().iter().cloned());
        }
        if let Some(journal) = &self.journal {
            journal(&self.visit);
        }
    }
}
