//! The connections that a `peers` section has accepted and not closed yet. With TLS anybody may connect, and it
//! takes a while to see that somebody has no certificate: the members must have room meanwhile.

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::IpAddr;

/// Connections at once.
pub(super) const ALL: usize = 64;
/// Of these, those from addresses that the configuration does not know.
const STRANGERS: usize = 48;
/// Of these, those from one address (IPv6: from one /64).
const OF_ONE: usize = 8;

#[derive(Default)]
pub(super) struct Seats(RefCell<Taken>);

#[derive(Default)]
struct Taken {
    all: usize,
    strangers: usize,
    of: HashMap<IpAddr, usize>,
}

/// What [`Seats::take`] has given, for [`Seats::leave`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Seat {
    Known,
    Stranger(IpAddr),
}

fn neighbours(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) >> 64 << 64).into()),
        v4 => v4,
    }
}

impl Seats {
    /// A place for a connection from `from`, if there is one. `is_known`: a member may be there.
    pub(super) fn take(&self, from: IpAddr, is_known: bool) -> Option<Seat> {
        let mut taken = self.0.borrow_mut();
        if taken.all >= ALL {
            return None;
        }
        let seat = if is_known {
            Seat::Known
        } else {
            let from = neighbours(from);
            if taken.strangers >= STRANGERS || taken.of.get(&from).is_some_and(|n| *n >= OF_ONE) {
                return None;
            }
            taken.strangers += 1;
            *taken.of.entry(from).or_default() += 1;
            Seat::Stranger(from)
        };
        taken.all += 1;
        Some(seat)
    }

    pub(super) fn leave(&self, seat: Seat) {
        let mut taken = self.0.borrow_mut();
        taken.all -= 1;
        if let Seat::Stranger(from) = seat {
            taken.strangers -= 1;
            if let Some(n) = taken.of.get_mut(&from) {
                *n -= 1;
                if *n == 0 {
                    taken.of.remove(&from);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strangers_leave_room_for_the_members() {
        let seats = Seats::default();
        let ip = |n: u8| IpAddr::from([10, 0, 0, n]);
        let of_one: Vec<Seat> = (0..100).map_while(|_| seats.take(ip(1), false)).collect();
        assert_eq!(of_one.len(), OF_ONE);
        assert!(seats.take(ip(2), false).is_some(), "its neighbour is somebody else");
        let of_many = (3..=255).filter_map(|n| seats.take(ip(n), false)).count();
        assert_eq!(of_one.len() + 1 + of_many, STRANGERS);
        // All members of a large section come at once, from one address if they must.
        let members: Vec<Seat> = (0..100).map_while(|_| seats.take(ip(1), true)).collect();
        assert_eq!(members.len(), ALL - STRANGERS);
        of_one.into_iter().chain(members).for_each(|seat| seats.leave(seat));
        assert!(seats.take(ip(1), false).is_some());
    }

    #[test]
    fn a_net_of_ipv6_is_one_stranger() {
        let seats = Seats::default();
        let ip = |n: u16| IpAddr::from([0x2001, 0xdb8, 0, 1, 0, 0, 0, n]);
        assert_eq!((0..100).filter_map(|n| seats.take(ip(n), false)).count(), OF_ONE);
        assert!(seats.take(IpAddr::from([0x2001, 0xdb8, 0, 2, 0, 0, 0, 1]), false).is_some());
    }
}
