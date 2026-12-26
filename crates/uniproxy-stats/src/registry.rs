//! The registry: frontends and backends of the configuration, and the servers there are now.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use crate::block::Block;
use crate::layout::Layout;
use crate::tally::{ServerState, Tally};
use crate::thread::ThreadStats;

macro_rules! object_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(u32);

        impl $name {
            /// Dense index of the object, from 0 in declaration order.
            pub fn index(self) -> usize {
                self.0 as usize
            }
        }
    };
}

object_id!(
    /// Id of a frontend (listener or site).
    FrontendId
);
object_id!(
    /// Id of a backend (route or TCP pool).
    BackendId
);
/// Errors from [`RegistryBuilder::build`] and [`Registry::add_server`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
    /// `build(0)`: at least one thread is needed.
    NoThreads,
    /// Two frontends share a name.
    DuplicateFrontend(String),
    /// Two backends share a name.
    DuplicateBackend(String),
    /// Two servers in the same backend share a name.
    DuplicateServer {
        /// Backend name.
        backend: String,
        /// Duplicated server name.
        server: String,
    },
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoThreads => f.write_str("stats registry needs at least one thread"),
            Self::DuplicateFrontend(n) => write!(f, "duplicate frontend name {n:?}"),
            Self::DuplicateBackend(n) => write!(f, "duplicate backend name {n:?}"),
            Self::DuplicateServer { backend, server } => {
                write!(f, "duplicate server {server:?} in backend {backend:?}")
            }
        }
    }
}

impl std::error::Error for BuildError {}

/// Errors from [`Registry::thread`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimError {
    /// The index is not below the thread count given to `build`.
    OutOfRange(usize),
    /// The handle for this index is already held by another live `ThreadStats`.
    AlreadyClaimed(usize),
}

impl fmt::Display for ClaimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfRange(i) => write!(f, "thread index {i} is out of range"),
            Self::AlreadyClaimed(i) => write!(f, "thread {i} is already claimed"),
        }
    }
}

impl std::error::Error for ClaimError {}

/// Collects the frontends and backends of the configuration. Ids are handed out in call order.
#[derive(Default)]
pub struct RegistryBuilder {
    frontends: Vec<String>,
    backends: Vec<String>,
    frontend_guids: Vec<Option<String>>,
    backend_guids: Vec<Option<String>>,
}

impl RegistryBuilder {
    /// An empty builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a frontend.
    pub fn frontend(&mut self, name: impl Into<String>) -> FrontendId {
        self.frontends.push(name.into());
        self.frontend_guids.push(None);
        FrontendId(u32::try_from(self.frontends.len() - 1).expect("too many frontends"))
    }

    /// Adds a backend.
    pub fn backend(&mut self, name: impl Into<String>) -> BackendId {
        self.backends.push(name.into());
        self.backend_guids.push(None);
        BackendId(u32::try_from(self.backends.len() - 1).expect("too many backends"))
    }

    /// Gives a frontend its HAProxy `guid`, the name of its line in the stats file.
    pub fn frontend_guid(&mut self, id: FrontendId, guid: impl Into<String>) {
        self.frontend_guids[id.index()] = Some(guid.into());
    }

    /// Gives a backend its HAProxy `guid`, the name of its line in the stats file.
    pub fn backend_guid(&mut self, id: BackendId, guid: impl Into<String>) {
        self.backend_guids[id.index()] = Some(guid.into());
    }

    /// Validates names and allocates the counters of every thread.
    pub fn build(self, threads: usize) -> Result<Registry, BuildError> {
        if threads == 0 {
            return Err(BuildError::NoThreads);
        }
        if let Some(dup) = first_duplicate(&self.frontends) {
            return Err(BuildError::DuplicateFrontend(dup));
        }
        if let Some(dup) = first_duplicate(&self.backends) {
            return Err(BuildError::DuplicateBackend(dup));
        }

        let layout = Layout { frontends: self.frontends.len(), backends: self.backends.len() };
        let clears = Arc::new(AtomicU64::new(0));
        Ok(Registry {
            layout,
            epoch: Instant::now(),
            servers: Mutex::new(vec![Vec::new(); self.backends.len()]),
            frontend_names: self.frontends,
            backend_names: self.backends,
            frontend_guids: self.frontend_guids,
            backend_guids: self.backend_guids,
            block: Arc::new(Block::new(layout.slots(), threads, clears.clone())),
            claims: (0..threads).map(|_| Arc::new(AtomicBool::new(false))).collect(),
            clears,
        })
    }
}

fn first_duplicate(names: &[String]) -> Option<String> {
    names
        .iter()
        .enumerate()
        .find(|(i, n)| names[..*i].contains(n))
        .map(|(_, n)| n.clone())
}

/// The counters of all objects, one copy per thread.
///
/// Shared by `&`, so it can be wrapped in an `Arc` and used from every thread.
pub struct Registry {
    layout: Layout,
    epoch: Instant,
    pub(crate) frontend_names: Vec<String>,
    pub(crate) backend_names: Vec<String>,
    /// The `guid` of each frontend and backend, if it has one.
    pub(crate) frontend_guids: Vec<Option<String>>,
    pub(crate) backend_guids: Vec<Option<String>>,
    /// The servers of each backend, in the order in which they came.
    servers: Mutex<Vec<Vec<Arc<Tally>>>>,
    /// The counters of the frontends and backends.
    pub(crate) block: Arc<Block>,
    /// Counts the clears of the maxima; see `clear.rs`.
    pub(crate) clears: Arc<AtomicU64>,
    claims: Vec<Arc<AtomicBool>>,
}

impl fmt::Debug for Registry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registry")
            .field("frontends", &self.frontend_names.len())
            .field("backends", &self.backend_names.len())
            .field("servers", &self.servers().iter().map(Vec::len).sum::<usize>())
            .field("threads", &self.threads())
            .finish()
    }
}

impl Registry {
    /// The names of the backends, in declaration order.
    pub fn backend_names(&self) -> impl Iterator<Item = &str> {
        self.backend_names.iter().map(String::as_str)
    }

    /// How many threads count.
    pub fn threads(&self) -> usize {
        self.block.threads()
    }

    pub(crate) fn layout(&self) -> Layout {
        self.layout
    }

    pub(crate) fn servers(&self) -> MutexGuard<'_, Vec<Vec<Arc<Tally>>>> {
        // Whole counters are put in or taken out: a panic elsewhere cannot leave half of one.
        self.servers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A server has come to `backend`: the snapshots show it from now on. A backup server is
    /// reported as such. Cold path, safe from any thread.
    ///
    /// # Panics
    /// Panics if `backend` is not from this registry.
    pub fn add_server(&self, backend: BackendId, name: &str, backup: bool, state: ServerState) -> Result<Arc<Tally>, BuildError> {
        self.add_server_with_guid(backend, name, backup, state, None)
    }

    /// [`Registry::add_server`] for a server with an HAProxy `guid`: its line in the stats file.
    pub fn add_server_with_guid(&self, backend: BackendId, name: &str, backup: bool, state: ServerState, guid: Option<&str>) -> Result<Arc<Tally>, BuildError> {
        let mut servers = self.servers();
        let there = &mut servers[backend.index()];
        if there.iter().any(|t| t.name == name) {
            return Err(BuildError::DuplicateServer { backend: self.backend_names[backend.index()].clone(), server: name.into() });
        }
        let tally = Arc::new(Tally::new((backend, name.into(), backup, guid.map(Into::into)), state, self.threads(), self.clears.clone()));
        let at = there.partition_point(|t| t.state().id <= state.id);
        there.insert(at, tally.clone());
        Ok(tally)
    }

    /// The server is gone, and no snapshot shows it any more. Its backend keeps what it has
    /// counted.
    pub fn remove_server(&self, tally: &Arc<Tally>) {
        self.servers()[tally.backend.index()].retain(|t| !Arc::ptr_eq(t, tally));
    }

    /// Milliseconds on the registry's monotonic clock. Pass this as `now_ms` to the
    /// hot-path calls and to [`Registry::snapshot`] to keep them on one clock.
    pub fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Claims the statistics handle of thread `index`.
    ///
    /// The handle is `Send` but not `Sync`: it is moved into the event-loop thread
    /// and used only there. Dropping it releases the claim, and a new handle can be
    /// claimed later. Counters keep their values across this.
    pub fn thread(&self, index: usize) -> Result<ThreadStats, ClaimError> {
        let claim = self
            .claims
            .get(index)
            .ok_or(ClaimError::OutOfRange(index))?;
        claim
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| ClaimError::AlreadyClaimed(index))?;
        Ok(ThreadStats::new(Arc::clone(&self.block), index, Arc::clone(claim), self.layout))
    }

    /// How many backends it has.
    pub fn backends(&self) -> usize {
        self.backend_names.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_dense_and_names_checked() {
        let mut b = RegistryBuilder::new();
        assert_eq!(b.frontend("a").index(), 0);
        assert_eq!(b.frontend("b").index(), 1);
        assert_eq!(b.backend("x").index(), 0);
        assert!(b.build(3).is_ok());
    }

    /// The name is free again when its server has gone, and the new one counts from zero.
    #[test]
    fn servers_come_and_go() {
        let mut b = RegistryBuilder::new();
        let (x, y) = (b.backend("x"), b.backend("y"));
        let reg = b.build(2).unwrap();
        let add = |to, name| reg.add_server(to, name, false, ServerState::default());
        let (first, _) = (add(x, "s").unwrap(), add(y, "s").unwrap());
        assert!(matches!(add(x, "s"), Err(BuildError::DuplicateServer { backend, server }) if (&*backend, &*server) == ("x", "s")));

        let t = reg.thread(1).unwrap();
        t.server(&first).request(0);
        reg.remove_server(&first);
        t.server(&first).request(0); // a request that began before
        let again = add(x, "s").unwrap();
        t.server(&again).retry();
        reg.add_server(x, "first", false, ServerState { id: 1, ..ServerState::default() }).unwrap();
        reg.add_server(x, "between", false, ServerState::default()).unwrap();
        let names: Vec<_> = reg.snapshot(0).servers.into_iter().map(|s| s.name).collect();
        assert_eq!(names, ["s", "between", "first", "s"], "by number");
        reg.servers()[x.index()].retain(|t| t.name == "s");
        let shown: Vec<_> = reg.snapshot(0).servers.into_iter().map(|s| (s.backend, s.traffic.requests_total, s.traffic.retries)).collect();
        assert_eq!(shown, [("x".to_string(), 0, 1), ("y".to_string(), 0, 0)]);
    }
}
