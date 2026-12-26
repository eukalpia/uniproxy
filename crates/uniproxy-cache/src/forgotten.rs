//! What the caches of all the threads have to forget.
//!
//! Every thread has a cache of its own, and a request that changes a resource comes to one of them.
//! It raises a number that all of them see: what a server was asked before that is not used any more,
//! whether it is stored already or still on its way.

use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

/// Resources that are told apart. Two that share a place cost each other a miss, no more.
const PLACES: usize = 1 << 13;

/// Shared by the caches of one site.
pub struct Forgotten {
    /// Random keys of the process, so that nobody can choose what shares a place.
    hasher: RandomState,
    /// How many changes there were.
    now: AtomicU64,
    /// Which of them was the last one of each resource.
    last: Box<[AtomicU64]>,
    /// The last one that was of all resources.
    all: AtomicU64,
}

impl Forgotten {
    pub fn new() -> Self {
        Self { hasher: RandomState::new(), now: AtomicU64::new(0), last: (0..PLACES).map(|_| AtomicU64::new(0)).collect(), all: AtomicU64::new(0) }
    }

    pub(crate) fn hash(&self, bytes: &[u8]) -> u64 {
        self.hasher.hash_one(bytes)
    }

    /// The moment at which a server is asked, for [`has_changed`](Self::has_changed).
    pub(crate) fn now(&self) -> u64 {
        self.now.load(SeqCst)
    }

    /// The resource with this hash has changed.
    pub(crate) fn forget(&self, hash: u64) {
        let change = self.now.fetch_add(1, SeqCst) + 1;
        self.place(hash).fetch_max(change, SeqCst);
    }

    /// Everything is taken for changed.
    pub(crate) fn forget_all(&self) {
        let change = self.now.fetch_add(1, SeqCst) + 1;
        self.all.fetch_max(change, SeqCst);
    }

    /// Whether the resource with this hash has changed since a server was `asked` for it.
    pub(crate) fn has_changed(&self, hash: u64, asked: u64) -> bool {
        self.place(hash).load(SeqCst) > asked || self.all.load(SeqCst) > asked
    }

    fn place(&self, hash: u64) -> &AtomicU64 {
        &self.last[hash as usize % PLACES]
    }
}

impl Default for Forgotten {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Forgotten {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Forgotten").field("changes", &self.now()).finish_non_exhaustive()
    }
}
