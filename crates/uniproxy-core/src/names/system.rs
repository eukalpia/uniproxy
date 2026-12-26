//! Asks the system. The call blocks, so threads of their own make it.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::table::{Found, Table};
use super::{Asker, Target};
use uniproxy_rt::note;

/// Finds the addresses of a host for a port.
pub type Lookup = dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync;

/// How often names are looked up.
#[derive(Debug, Clone, Copy)]
pub struct Pace {
    /// A name whose address is known.
    pub every: Duration,
    /// A name that has no address yet, and the least time between two lookups of any name.
    pub soon: Duration,
}

impl Default for Pace {
    fn default() -> Pace {
        Pace { every: Duration::from_secs(10), soon: Duration::from_secs(1) }
    }
}

/// Most names that are looked up at the same time: one that gets no answer takes seconds.
const THREADS: usize = 8;

struct System {
    table: Arc<Table>,
    lookup: Arc<Lookup>,
    pace: Pace,
    plan: Mutex<Plan>,
    /// A name is due, or everything ends.
    due: Condvar,
}

struct Plan {
    turns: Vec<Turn>,
    stop: bool,
}

struct Turn {
    target: usize,
    /// Being looked up now.
    busy: bool,
    /// Somebody has asked for it meanwhile. The answer that is on its way may be from before
    /// that, so there is another lookup.
    again: bool,
    last: Option<Instant>,
    due: Instant,
}

/// Will look up the targets `share` of `table`, all of them at once to begin with.
pub(super) fn prepare(table: Arc<Table>, share: Vec<usize>, lookup: Arc<Lookup>, pace: Pace) -> Arc<dyn Asker> {
    let now = Instant::now();
    let turns: Vec<Turn> = share.into_iter().map(|target| Turn { target, busy: false, again: false, last: None, due: now }).collect();
    Arc::new(System { table, lookup, pace, plan: Mutex::new(Plan { turns, stop: false }), due: Condvar::new() })
}

impl Asker for System {
    fn begin(self: Arc<Self>) -> Result<(), String> {
        let threads = self.plan().turns.len().min(THREADS);
        for _ in 0..threads {
            let system = self.clone();
            let thread = std::thread::Builder::new().name("uniproxy-names".into()).stack_size(512 * 1024);
            if let Err(e) = thread.spawn(move || system.run()) {
                note!("cannot start a thread to look up names: {e}");
            }
        }
        Ok(())
    }

    fn hurry(&self, target: usize) {
        let mut plan = self.plan();
        let Some(turn) = plan.turns.iter_mut().find(|t| t.target == target) else { return };
        if turn.busy {
            turn.again = true;
            return;
        }
        let at = turn.last.map_or_else(Instant::now, |t| t + self.pace.soon);
        if at < turn.due {
            turn.due = at;
            self.due.notify_one();
        }
    }

    fn stop(&self) {
        self.plan().stop = true;
        self.due.notify_all();
    }
}

impl System {
    fn plan(&self) -> MutexGuard<'_, Plan> {
        self.plan.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// One thread: looks up the name that has been due the longest, until the end.
    fn run(&self) {
        let mut plan = self.plan();
        while !plan.stop {
            let next = plan.turns.iter_mut().filter(|t| !t.busy).min_by_key(|t| t.due);
            let wait = next.as_ref().map_or(self.pace.every, |t| t.due.saturating_duration_since(Instant::now()));
            let (Some(turn), true) = (next, wait.is_zero()) else {
                plan = self.due.wait_timeout(plan, wait).unwrap_or_else(|p| p.into_inner()).0;
                continue;
            };
            turn.busy = true;
            let target = turn.target;
            drop(plan);
            self.look_up(target);
            let known = self.table.is_known(target);
            plan = self.plan();
            if let Some(turn) = plan.turns.iter_mut().find(|t| t.target == target) {
                let now = Instant::now();
                let again = std::mem::replace(&mut turn.again, false);
                let wait = if known && !again { self.pace.every } else { self.pace.soon };
                (turn.busy, turn.last, turn.due) = (false, Some(now), now + wait);
                // This thread may be busy with another name by then.
                self.due.notify_one();
            }
        }
    }

    fn look_up(&self, i: usize) {
        self.table.asking(i);
        let (host, port) = match &self.table.targets()[i].target {
            Target::One { host, port } | Target::Each { host, port, .. } => (host, *port),
            // (Each of them has a port of its own.)
            Target::Apart { host, .. } => (host, 0),
            Target::Srv { .. } => unreachable!("the system is not asked about SRV records"),
        };
        match (self.lookup)(host, port) {
            Ok(list) if !list.is_empty() => self.table.learn(i, Found::Addrs(list), None),
            Ok(_) => self.table.learn(i, Found::Nothing, Some("no addresses".into())),
            Err(e) => self.table.learn(i, Found::Nothing, Some(e.to_string())),
        }
    }
}
