//! Config-time registry of frontends, backends and servers, and the per-thread blocks.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use crate::block::Block;
use crate::layout::Layout;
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
object_id!(
    /// Id of a server inside a backend.
    ServerId
);

/// Errors from [`RegistryBuilder::build`].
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

struct ServerDef {
    backend: BackendId,
    name: String,
    backup: bool,
}

/// Collects the objects of the configuration. Ids are handed out in call order.
#[derive(Default)]
pub struct RegistryBuilder {
    frontends: Vec<String>,
    backends: Vec<String>,
    servers: Vec<ServerDef>,
}

impl RegistryBuilder {
    /// An empty builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a frontend.
    pub fn frontend(&mut self, name: impl Into<String>) -> FrontendId {
        self.frontends.push(name.into());
        FrontendId(u32::try_from(self.frontends.len() - 1).expect("too many frontends"))
    }

    /// Adds a backend.
    pub fn backend(&mut self, name: impl Into<String>) -> BackendId {
        self.backends.push(name.into());
        BackendId(u32::try_from(self.backends.len() - 1).expect("too many backends"))
    }

    /// Adds a server to `backend`. A backup server is reported as such in the stats.
    ///
    /// # Panics
    /// Panics if `backend` was not returned by this builder.
    pub fn server(
        &mut self,
        backend: BackendId,
        name: impl Into<String>,
        backup: bool,
    ) -> ServerId {
        assert!(
            backend.index() < self.backends.len(),
            "backend id from another builder"
        );
        self.servers.push(ServerDef {
            backend,
            name: name.into(),
            backup,
        });
        ServerId(u32::try_from(self.servers.len() - 1).expect("too many servers"))
    }

    /// Validates names and allocates one block per thread.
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
        for (i, s) in self.servers.iter().enumerate() {
            let dup = self.servers[..i]
                .iter()
                .any(|o| o.backend == s.backend && o.name == s.name);
            if dup {
                return Err(BuildError::DuplicateServer {
                    backend: self.backends[s.backend.index()].clone(),
                    server: s.name.clone(),
                });
            }
        }

        let layout = Layout {
            frontends: self.frontends.len(),
            backends: self.backends.len(),
            servers: self.servers.len(),
        };
        let clears = Arc::new(AtomicU64::new(0));
        let blocks = (0..threads)
            .map(|_| Arc::new(Block::sharing(layout.slots(), clears.clone())))
            .collect();
        let claims = (0..threads)
            .map(|_| Arc::new(AtomicBool::new(false)))
            .collect();
        let (server_backend, server_names, server_backup) = self
            .servers
            .into_iter()
            .map(|s| (s.backend, s.name, s.backup))
            .fold(
                (Vec::new(), Vec::new(), Vec::new()),
                |mut acc, (b, n, k)| {
                    acc.0.push(b);
                    acc.1.push(n);
                    acc.2.push(k);
                    acc
                },
            );
        let states = Mutex::new(vec![ServerState::default(); server_names.len()]);
        let baseline = (0..layout.slots()).map(|_| AtomicU64::new(0)).collect();

        Ok(Registry {
            layout,
            epoch: Instant::now(),
            frontend_names: self.frontends,
            backend_names: self.backends,
            server_names,
            server_backend,
            server_backup,
            states,
            blocks,
            claims,
            baseline,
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

/// What a snapshot shows of a server beside its counters. The owner of the servers says it
/// before a snapshot is taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerState {
    /// Gets traffic, as far as the health checks are concerned.
    pub up: bool,
    /// Effective weight.
    pub weight: u32,
    /// Failed health checks.
    pub check_failures: u64,
    /// Up-to-down transitions.
    pub down_transitions: u64,
    /// When it last went up or down, on the clock of [`Registry::now_ms`].
    pub last_change_ms: u64,
}

impl Default for ServerState {
    fn default() -> Self {
        ServerState { up: true, weight: 1, check_failures: 0, down_transitions: 0, last_change_ms: 0 }
    }
}

/// The frozen set of objects plus one statistics block per thread.
///
/// Shared by `&`, so it can be wrapped in an `Arc` and used from every thread.
pub struct Registry {
    layout: Layout,
    epoch: Instant,
    pub(crate) frontend_names: Vec<String>,
    pub(crate) backend_names: Vec<String>,
    pub(crate) server_names: Vec<String>,
    pub(crate) server_backend: Vec<BackendId>,
    pub(crate) server_backup: Vec<bool>,
    states: Mutex<Vec<ServerState>>,
    blocks: Vec<Arc<Block>>,
    /// Counts the clears of the maxima; see `clear.rs`.
    pub(crate) clears: Arc<AtomicU64>,
    claims: Vec<Arc<AtomicBool>>,
    /// The sums of the cumulative slots when they were last cleared, per slot. See `clear.rs`.
    baseline: Box<[AtomicU64]>,
}

impl fmt::Debug for Registry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registry")
            .field("frontends", &self.frontend_names.len())
            .field("backends", &self.backend_names.len())
            .field("servers", &self.server_names.len())
            .field("threads", &self.blocks.len())
            .finish()
    }
}

impl Registry {
    /// Number of thread blocks.
    pub fn threads(&self) -> usize {
        self.blocks.len()
    }

    pub(crate) fn layout(&self) -> Layout {
        self.layout
    }

    pub(crate) fn blocks(&self) -> &[Arc<Block>] {
        &self.blocks
    }

    pub(crate) fn baseline(&self) -> &[AtomicU64] {
        &self.baseline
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
        Ok(ThreadStats::new(
            Arc::clone(&self.blocks[index]),
            Arc::clone(claim),
            self.layout,
        ))
    }

    /// How many backends it has.
    pub fn backends(&self) -> usize {
        self.backend_names.len()
    }

    /// Sets what the next snapshots show of a server. Cold path, safe from any thread.
    pub fn set_server(&self, id: ServerId, state: ServerState) {
        self.states()[id.index()] = state;
    }

    pub(crate) fn states(&self) -> MutexGuard<'_, Vec<ServerState>> {
        // A plain copy is stored under the lock: a panic elsewhere cannot leave half of one.
        self.states.lock().unwrap_or_else(PoisonError::into_inner)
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
        let be = b.backend("x");
        assert_eq!(b.server(be, "s", false).index(), 0);
        assert_eq!(b.server(be, "t", true).index(), 1);
        assert!(b.build(3).is_ok());
    }

    #[test]
    fn same_server_name_in_different_backends_is_fine() {
        let mut b = RegistryBuilder::new();
        let x = b.backend("x");
        let y = b.backend("y");
        b.server(x, "s", false);
        b.server(y, "s", false);
        assert!(b.build(1).is_ok());
    }
}
