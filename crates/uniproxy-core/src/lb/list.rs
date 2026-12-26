//! The servers of a pool, by their numbers. They come and go while the proxy runs: the list is replaced as a whole,
//! and who has read one keeps it as it was. Each thread has a copy, and sees by the version that
//! there is another one: a request pays for that with one plain load.

use std::fmt;
use std::ops::Deref;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering::{Acquire, Release}};
use std::sync::{Arc, PoisonError, RwLock};

use super::server::Server;

pub(super) struct List {
    /// Its readers count themselves in it. In a box: off the memory that every pick reads.
    now: Box<RwLock<Arc<[Arc<Server>]>>>,
    /// Changes with the list.
    version: AtomicU64,
}

impl List {
    pub fn new(servers: Vec<Arc<Server>>) -> List {
        List { now: Box::new(RwLock::new(servers.into())), version: AtomicU64::new(0) }
    }

    pub fn version(&self) -> u64 {
        self.version.load(Acquire)
    }

    pub fn get(&self) -> Arc<[Arc<Server>]> {
        self.now.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// The list for the use of one thread, and its version.
    pub fn copy(&self) -> (Rc<[Arc<Server>]>, u64) {
        let now = self.now.read().unwrap_or_else(PoisonError::into_inner);
        (now.iter().cloned().collect(), self.version())
    }

    /// Puts what `next` makes of the list in its place, unless it is an error. One at a time.
    pub fn change<T, E>(&self, next: impl FnOnce(&[Arc<Server>]) -> Result<(Vec<Arc<Server>>, T), E>) -> Result<T, E> {
        let mut now = self.now.write().unwrap_or_else(PoisonError::into_inner);
        let (servers, result) = next(&now)?;
        *now = servers.into();
        self.version.fetch_add(1, Release);
        Ok(result)
    }
}

/// A server of a pool, for the use of one thread. Cheaper to keep than an `Arc`, whose count all
/// threads share.
#[derive(Clone)]
pub struct Seat {
    servers: Rc<[Arc<Server>]>,
    at: usize,
}

impl Seat {
    pub(super) fn new(servers: &Rc<[Arc<Server>]>, at: usize) -> Seat {
        Seat { servers: servers.clone(), at }
    }

    /// One in no list.
    pub(super) fn alone(server: &Arc<Server>) -> Seat {
        Seat { servers: Rc::from([server.clone()]), at: 0 }
    }

    pub fn server(&self) -> &Arc<Server> {
        &self.servers[self.at]
    }

    /// Its place in the list that it was picked from. Another server may have it by now.
    pub fn index(&self) -> usize {
        self.at
    }
}

impl Deref for Seat {
    type Target = Arc<Server>;

    fn deref(&self) -> &Arc<Server> {
        self.server()
    }
}

impl fmt::Debug for Seat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Seat").field(&self.name()).finish()
    }
}
