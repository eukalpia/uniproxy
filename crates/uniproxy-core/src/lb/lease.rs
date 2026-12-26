//! A held connection slot on one server.

use std::sync::Arc;

use super::list::Seat;
use super::server::Server;

/// Занятый сервер. Пока `Lease` жив, `active` сервера на единицу больше.
pub struct Lease {
    seat: Seat,
    /// `None`: another one has it now.
    held: Option<Held>,
}

/// What a request holds on a server; whoever has it has to [give it back](Server::free).
#[must_use]
pub(super) struct Held {
    /// Whether it is counted for the limits that follow the load of the pool.
    pub(super) counted: bool,
}

impl Lease {
    pub(super) fn try_new(seat: Seat) -> Option<Lease> {
        let held = seat.try_take()?;
        Some(Lease { seat, held: Some(held) })
    }

    /// For one whom the line has given this place.
    pub(super) fn of(seat: Seat, held: Held) -> Lease {
        Lease { seat, held: Some(held) }
    }

    /// The place, for somebody else.
    pub(super) fn give_on(mut self) -> Option<Held> {
        self.held.take()
    }

    pub(super) fn is_counted(&self) -> bool {
        self.held.as_ref().is_some_and(|held| held.counted)
    }

    pub fn server(&self) -> &Arc<Server> {
        self.seat.server()
    }

    /// The server, for those who still need to know it when the place is given back.
    pub fn seat(&self) -> &Seat {
        &self.seat
    }

    /// The place of the server in the pool when it was picked; in the order of the configuration.
    pub fn index(&self) -> usize {
        self.seat.index()
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(held) = self.held.take() {
            self.seat.server().free(held);
        }
    }
}
