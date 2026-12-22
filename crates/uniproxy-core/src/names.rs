//! Servers that are given by name: finds their addresses at the start and keeps them up to date.
//!
//! A container that is restarted gets another address, and a proxy that looked its name up once
//! goes on asking at the old one. Here every name is looked up again and again, and at once when
//! its server cannot be reached. The answers come from the system (`/etc/hosts`, DNS with search
//! domains, whatever it is set up for). That call blocks, so threads of their own make it.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use crate::lb::{Addrs, Server};

/// Finds the addresses of a host for a port.
pub type Lookup = dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync;

/// The system's answer.
pub fn system(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    Ok((host, port).to_socket_addrs()?.collect())
}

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

/// The names of all servers. Lookups end when it is dropped.
pub struct Names {
    shared: Arc<Shared>,
}

struct Shared {
    state: Mutex<State>,
    /// A name is due, or everything ends.
    due: Condvar,
    /// Another name has had its first lookup.
    answered: Condvar,
    lookup: Arc<Lookup>,
    pace: Pace,
}

struct State {
    names: Vec<Name>,
    /// By `host:port`.
    index: HashMap<String, usize>,
    stop: bool,
}

struct Name {
    host: String,
    port: u16,
    /// The last addresses found. A lookup that fails leaves them as they are.
    known: Vec<SocketAddr>,
    /// The first lookup is over, and its servers and the operator know the result.
    asked: bool,
    failing: bool,
    /// Being looked up now.
    busy: bool,
    last: Option<Instant>,
    due: Instant,
    servers: Vec<Arc<Server>>,
}

impl Names {
    /// Begins to look up `names`, all at once.
    pub fn watch(names: impl IntoIterator<Item = (String, u16)>, pace: Pace, lookup: Arc<Lookup>) -> Names {
        let mut state = State { names: Vec::new(), index: HashMap::new(), stop: false };
        let now = Instant::now();
        for (host, port) in names {
            state.index.entry(format!("{host}:{port}")).or_insert_with(|| {
                state.names.push(Name {
                    host,
                    port,
                    known: Vec::new(),
                    asked: false,
                    failing: false,
                    busy: false,
                    last: None,
                    due: now,
                    servers: Vec::new(),
                });
                state.names.len() - 1
            });
        }
        let threads = state.names.len().min(THREADS);
        let shared =
            Arc::new(Shared { state: Mutex::new(state), due: Condvar::new(), answered: Condvar::new(), lookup, pace });
        for _ in 0..threads {
            let shared = shared.clone();
            let run = std::thread::Builder::new().name("uniproxy-names".into()).stack_size(512 * 1024);
            if let Err(e) = run.spawn(move || shared.run()) {
                eprintln!("uniproxy: cannot start a thread to look up names: {e}");
            }
        }
        Names { shared }
    }

    /// Waits until every name has been looked up once, `limit` at most.
    pub fn settle(&self, limit: Duration) {
        let state = self.shared.state();
        let waiting = |s: &mut State| s.names.iter().any(|n| !n.asked);
        drop(self.shared.answered.wait_timeout_while(state, limit, waiting));
    }

    /// What is known about `host:port`.
    pub fn addrs(&self, host: &str, port: u16) -> Addrs {
        let name = format!("{host}:{port}");
        let state = self.shared.state();
        let list = state.index.get(&name).map(|&i| state.names[i].known.clone()).unwrap_or_default();
        Addrs { name, list }
    }

    /// Keeps the address of `server` up to date, if it is given by one of the names.
    pub fn attach(&self, server: &Arc<Server>) {
        let mut state = self.shared.state();
        let Some(&i) = state.index.get(server.name()) else { return };
        let name = &mut state.names[i];
        server.move_to(name.known.clone());
        name.servers.push(server.clone());
        let shared = Arc::downgrade(&self.shared);
        server.when_unreachable(Box::new(move || hurry(&shared, i)));
    }
}

impl Drop for Names {
    fn drop(&mut self) {
        self.shared.state().stop = true;
        self.shared.due.notify_all();
    }
}

/// Looks name `i` up now, or as soon as the pace allows.
fn hurry(shared: &Weak<Shared>, i: usize) {
    let Some(shared) = shared.upgrade() else { return };
    let mut state = shared.state();
    let name = &mut state.names[i];
    let at = name.last.map_or_else(Instant::now, |t| t + shared.pace.soon);
    if at < name.due {
        name.due = at;
        shared.due.notify_one();
    }
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// One thread: looks up the name that has been due the longest, until the end.
    fn run(&self) {
        let mut state = self.state();
        while !state.stop {
            let next = state.names.iter().enumerate().filter(|(_, n)| !n.busy).min_by_key(|(_, n)| n.due);
            let (i, wait) = match next {
                Some((i, n)) => (i, n.due.saturating_duration_since(Instant::now())),
                None => (0, self.pace.every),
            };
            if !wait.is_zero() {
                state = self.due.wait_timeout(state, wait).unwrap_or_else(|p| p.into_inner()).0;
                continue;
            }
            let name = &mut state.names[i];
            name.busy = true;
            let (host, port) = (name.host.clone(), name.port);
            drop(state);
            let found = (self.lookup)(&host, port);
            let (news, known, servers) = {
                let mut state = self.state();
                let name = &mut state.names[i];
                (name.learn(found, self.pace), name.known.clone(), name.servers.clone())
            };
            // Without the lock: writing to the log may take long, and event loops need it too.
            if let Some(news) = news {
                eprintln!("uniproxy: the name {host} {news}");
            }
            for server in servers {
                server.move_to(known.clone());
            }
            state = self.state();
            (state.names[i].busy, state.names[i].asked) = (false, true);
            self.answered.notify_all();
        }
    }
}

impl Name {
    /// Takes the result of a lookup. Returns what the operator should know.
    fn learn(&mut self, found: io::Result<Vec<SocketAddr>>, pace: Pace) -> Option<String> {
        let was_failing = self.failing;
        let news = match found {
            Ok(list) if !list.is_empty() => {
                let mut seen = HashSet::new();
                self.known = list.into_iter().filter(|a| seen.insert(*a)).collect();
                self.failing = false;
                was_failing.then(|| format!("is found again: {}", self.known[0].ip()))
            }
            nothing => {
                self.failing = true;
                let why = nothing.err().map_or_else(|| "no addresses".into(), |e| e.to_string());
                let then = match self.known.first() {
                    Some(a) => format!("still using {}", a.ip()),
                    None => "its servers get no requests until it is".into(),
                };
                (!was_failing).then(|| format!("is not found ({why}): {then}"))
            }
        };
        let now = Instant::now();
        self.last = Some(now);
        self.due = now + if self.known.is_empty() { pace.soon } else { pace.every };
        news
    }
}
