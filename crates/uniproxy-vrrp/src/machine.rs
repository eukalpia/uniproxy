//! The state machine of RFC 9568, 6.4, for one set of addresses. (The master of these texts is called the
//! active router there.) The time comes in as an argument, and what is to be done goes out as [`Step`]s.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::packet::{Advert, Every};

/// The priority of the machine that the addresses belong to.
pub const OWNER: u8 = 255;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// 1 to 255. The highest one is the master.
    pub priority: u8,
    /// How often this machine speaks as the master.
    pub every: Every,
    /// Whether a master with a lower priority is replaced.
    pub preempt: bool,
    /// For how long such a master is left alone first.
    pub preempt_delay: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// It takes no part.
    Initialize,
    Backup,
    Master,
}

impl Phase {
    pub fn name(self) -> &'static str {
        match self {
            Phase::Initialize => "initialize",
            Phase::Backup => "backup",
            Phase::Master => "master",
        }
    }
}

/// What is to be done, in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The addresses come to the interface.
    Take,
    /// They leave it.
    Release,
    /// The others hear that this machine is the master; with 0, that it no longer is.
    Advertise(u8),
    /// The machines around hear where the addresses are.
    Announce,
    /// It is something else than before.
    Now(Phase, Why),
}

/// Why the phase has changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    Started,
    /// They are its own addresses.
    Owner,
    /// Nothing has been heard of the master for this long.
    Silence(Duration),
    /// The master has said that it leaves.
    MasterLeft,
    /// It has the higher priority than the master that is heard.
    Preempted(IpAddr, u8),
    /// This one is to be the master.
    Yielded(IpAddr, u8),
    /// It was told to stop.
    Stopped,
    /// It was told to leave, and this one has taken over.
    Relieved(IpAddr),
    /// It was told to leave, and nobody has taken over.
    Unrelieved,
}

#[derive(Debug, Clone, Copy)]
enum State {
    Initialize,
    Backup {
        /// When it takes over.
        down: Instant,
        /// When this wait began.
        heard: Instant,
        /// The interval of the master, which is not always our own.
        theirs: Every,
        /// A master with a lower priority is heard since then.
        lower: Option<(Instant, IpAddr, u8)>,
        /// The master has said that it leaves.
        left: bool,
    },
    Master {
        next: Instant,
        /// When a message was last answered out of turn.
        answered: Option<Instant>,
    },
    /// It has said that it is no longer the master, and still serves until somebody else is.
    Leaving { until: Instant },
}

#[derive(Debug)]
pub struct Machine {
    settings: Settings,
    state: State,
    /// It is not a master again before this. The address must not go to and fro at the pace of another
    /// router, whose intervals may be a hundred times shorter.
    earliest: Option<Instant>,
}

impl Machine {
    pub fn new(settings: Settings) -> Machine {
        Machine { settings, state: State::Initialize, earliest: None }
    }

    pub fn phase(&self) -> Phase {
        match self.state {
            State::Initialize => Phase::Initialize,
            State::Backup { .. } => Phase::Backup,
            State::Master { .. } | State::Leaving { .. } => Phase::Master,
        }
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Whether it is on its way out.
    pub fn is_leaving(&self) -> bool {
        matches!(self.state, State::Leaving { .. })
    }

    /// Whatever the others say, the addresses are here.
    pub fn is_deaf(&self) -> bool {
        self.settings.priority == OWNER && !self.is_leaving()
    }

    /// When [`tick`](Machine::tick) has something to do.
    pub fn next(&self) -> Option<Instant> {
        match self.state {
            State::Initialize => None,
            State::Backup { down, .. } => self.earliest.max(Some(down)),
            State::Master { next, .. } => Some(next),
            State::Leaving { until } => Some(until),
        }
    }

    /// `Skew_Time`: the higher the priority, the sooner it takes over.
    fn skew(&self, theirs: Every) -> Duration {
        theirs.time() * (256 - u32::from(self.settings.priority)) / 256
    }

    /// `Active_Down_Interval`: how long nothing may be heard of a master that speaks this often.
    fn patience(&self, theirs: Every) -> Duration {
        theirs.time() * 3 + self.skew(theirs)
    }

    /// The same for a master with our own interval.
    pub fn own_patience(&self) -> Duration {
        self.patience(self.settings.every)
    }

    /// It begins to take part.
    pub fn start(&mut self, now: Instant) -> Vec<Step> {
        if self.phase() != Phase::Initialize {
            return Vec::new();
        }
        if self.settings.priority == OWNER {
            return self.take(now, Why::Owner);
        }
        self.wait(now, self.settings.every);
        vec![Step::Now(Phase::Backup, Why::Started)]
    }

    fn wait(&mut self, now: Instant, theirs: Every) {
        self.state = State::Backup { down: now + self.patience(theirs), heard: now, theirs, lower: None, left: false };
    }

    fn take(&mut self, now: Instant, why: Why) -> Vec<Step> {
        self.state = State::Master { next: now + self.settings.every.time(), answered: None };
        vec![Step::Take, Step::Advertise(self.settings.priority), Step::Announce, Step::Now(Phase::Master, why)]
    }

    /// It takes no part any more, from now on.
    pub fn stop(&mut self) -> Vec<Step> {
        let was = std::mem::replace(&mut self.state, State::Initialize);
        let end = Step::Now(Phase::Initialize, Why::Stopped);
        match was {
            State::Initialize => Vec::new(),
            State::Backup { .. } => vec![end],
            State::Master { .. } => vec![Step::Advertise(0), Step::Release, end],
            State::Leaving { .. } => vec![Step::Release, end],
        }
    }

    /// It is to stop, but as a master not before somebody else has taken over, or `limit` is over. (The
    /// others need less than one interval for that.)
    pub fn leave(&mut self, now: Instant, limit: Duration) -> Vec<Step> {
        match self.state {
            State::Initialize | State::Leaving { .. } => Vec::new(),
            State::Backup { .. } => self.stop(),
            State::Master { .. } => {
                self.state = State::Leaving { until: now + limit };
                vec![Step::Advertise(0)]
            }
        }
    }

    /// Other settings from now on. A master stays one until it hears a better one. Whom the addresses belong to
    /// does not wait for them: it hears nobody any more.
    pub fn change(&mut self, settings: Settings, now: Instant) {
        if settings == self.settings {
            return;
        }
        self.settings = settings;
        let owner = self.settings.priority == OWNER;
        if owner {
            self.earliest = None;
        }
        let patience = |theirs| if owner { Duration::ZERO } else { self.patience(theirs) };
        self.state = match self.state {
            State::Backup { theirs, lower, left, .. } => State::Backup { down: now + patience(theirs), heard: now, theirs, lower, left },
            State::Master { answered, .. } => State::Master { next: now, answered },
            other => other,
        };
    }

    /// Another router has said `advert`. `own` is the address that this machine speaks from.
    pub fn hear(&mut self, now: Instant, own: IpAddr, from: IpAddr, advert: &Advert<'_>) -> Vec<Step> {
        if self.is_deaf() {
            return Vec::new();
        }
        let theirs = advert.every;
        match self.state {
            State::Initialize => Vec::new(),
            State::Backup { down, theirs, .. } if advert.priority == 0 => {
                // (Not later than without it: it may be said again and again.)
                let down = down.min(now + self.skew(theirs));
                self.state = State::Backup { down, heard: now, theirs, lower: None, left: true };
                Vec::new()
            }
            State::Backup { down, heard, theirs: known, lower, .. } => {
                if advert.priority >= self.settings.priority || !self.settings.preempt {
                    self.wait(now, theirs);
                    return Vec::new();
                }
                let since = lower.map_or(now, |(since, ..)| since);
                let lower = Some((since, from, advert.priority));
                // (It is not listened to: the wait goes on, and ends with taking over.)
                let (mut down, mut heard, mut known) = (down, heard, known);
                if now.saturating_duration_since(since) < self.settings.preempt_delay {
                    (down, heard, known) = (now + self.patience(theirs), now, theirs);
                }
                self.state = State::Backup { down, heard, theirs: known, lower, left: false };
                Vec::new()
            }
            State::Master { answered, .. } => {
                if advert.priority > self.settings.priority || advert.priority == self.settings.priority && from > own {
                    self.wait(now, theirs);
                    self.earliest = Some(now + self.settings.every.time());
                    // The new master may not have heard of this one yet, and has to: the machines around
                    // believe the one that has spoken to them last.
                    return vec![Step::Release, Step::Advertise(self.settings.priority), Step::Now(Phase::Backup, Why::Yielded(from, advert.priority))];
                }
                // The other one is told at once who is the master. A few times per interval are enough,
                // however often it is asked.
                let pause = self.settings.every.time() / 4;
                if answered.is_some_and(|at| now.saturating_duration_since(at) < pause) {
                    return Vec::new();
                }
                self.state = State::Master { next: now + self.settings.every.time(), answered: Some(now) };
                let speak = Step::Advertise(self.settings.priority);
                // A second master has told the machines around that the addresses are with it.
                if advert.priority == 0 { vec![speak] } else { vec![speak, Step::Announce] }
            }
            State::Leaving { .. } if advert.priority == 0 => Vec::new(),
            State::Leaving { .. } => {
                self.state = State::Initialize;
                vec![Step::Release, Step::Now(Phase::Initialize, Why::Relieved(from))]
            }
        }
    }

    /// The time has come that [`next`](Machine::next) has named.
    pub fn tick(&mut self, now: Instant) -> Vec<Step> {
        if self.next().is_none_or(|next| now < next) {
            return Vec::new();
        }
        match self.state {
            State::Initialize => Vec::new(),
            State::Backup { heard, lower, left, .. } => {
                let why = match lower {
                    _ if self.settings.priority == OWNER => Why::Owner,
                    _ if left => Why::MasterLeft,
                    Some((_, from, priority)) => Why::Preempted(from, priority),
                    None => Why::Silence(now.saturating_duration_since(heard)),
                };
                self.take(now, why)
            }
            State::Master { answered, .. } => {
                self.state = State::Master { next: now + self.settings.every.time(), answered };
                vec![Step::Advertise(self.settings.priority)]
            }
            State::Leaving { .. } => {
                self.state = State::Initialize;
                vec![Step::Release, Step::Now(Phase::Initialize, Why::Unrelieved)]
            }
        }
    }
}
