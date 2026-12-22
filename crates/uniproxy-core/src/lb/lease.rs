//! A held connection slot on one server.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::server::Server;

/// Занятый сервер. Пока `Lease` жив, `active` сервера на единицу больше.
pub struct Lease {
    pub(super) server: Arc<Server>,
    pub(super) index: usize,
}

impl Lease {
    pub(super) fn try_new(server: Arc<Server>, index: usize) -> Option<Lease> {
        // `then`, not `then_some`: a Lease built eagerly and dropped on refusal would release
        // a slot it never took (found by the cross-thread queue test under load).
        if server.try_take() {
            server.beconn.fetch_add(1, Ordering::AcqRel);
            Some(Lease { server, index })
        } else {
            None
        }
    }

    pub fn server(&self) -> &Arc<Server> {
        &self.server
    }

    /// Индекс сервера в пуле (порядок из конфига).
    pub fn index(&self) -> usize {
        self.index
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let prev = self.server.active.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0, "lease released on a server with no active connections");
        self.server.beconn.fetch_sub(1, Ordering::AcqRel);
        // Also the balance factor refuses without max_connections, so always wake a waiter.
        self.server.queue.wake_one();
    }
}
