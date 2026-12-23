//! A held connection slot on one server.

use std::sync::Arc;

use super::list::Seat;
use super::server::Server;

/// Занятый сервер. Пока `Lease` жив, `active` сервера на единицу больше.
pub struct Lease(Seat);

impl Lease {
    pub(super) fn try_new(seat: Seat) -> Option<Lease> {
        // `then`, not `then_some`: a Lease built eagerly and dropped on refusal would release
        // a slot it never took (found by the cross-thread queue test under load).
        seat.try_take().then(|| Lease(seat))
    }

    pub fn server(&self) -> &Arc<Server> {
        self.0.server()
    }

    /// The server, for those who still need to know it when the place is given back.
    pub fn seat(&self) -> &Seat {
        &self.0
    }

    /// The place of the server in the pool when it was picked; in the order of the configuration.
    pub fn index(&self) -> usize {
        self.0.index()
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.give_back();
    }
}
