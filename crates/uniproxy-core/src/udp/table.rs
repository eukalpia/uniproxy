//! The sessions of one thread: by client, and in the order in which they were last used. So the one that
//! has been silent for the longest time is at hand, with any number of them.
//!
//! There are two such orders. Whoever has never been answered may be nobody at all: the address of a
//! datagram is what its sender writes there. Only those make room for others.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

/// Whose datagrams belong together: the client, and the address of this machine that it talks to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Key {
    client: u128,
    port: u16,
    /// Which of the networks of this machine a link-local address is of.
    scope: u32,
    to: u128,
}

impl Key {
    pub fn of(client: SocketAddr, to: Option<IpAddr>) -> Key {
        let scope = if let SocketAddr::V6(a) = client { a.scope_id() } else { 0 };
        Key { client: number(client.ip()), port: client.port(), scope, to: to.map_or(0, number) }
    }
}

/// The address as one of IPv6.
fn number(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().to_bits(),
        IpAddr::V6(ip) => ip.to_bits(),
    }
}

const NONE: u32 = u32::MAX;

/// One order: from the one that was used first to the one that was used last.
#[derive(Clone, Copy)]
struct Order {
    first: u32,
    last: u32,
}

const EMPTY: Order = Order { first: NONE, last: NONE };

struct Slot<T> {
    /// `None`: it is free.
    entry: Option<(Key, T)>,
    used: Instant,
    /// Its place is in the order of those that have been answered.
    answered: bool,
    before: u32,
    after: u32,
}

pub(super) struct Table<T> {
    by_key: HashMap<Key, u32>,
    slots: Vec<Slot<T>>,
    free: Vec<u32>,
    /// Those that have never been answered, and those that have.
    orders: [Order; 2],
    unanswered: u32,
}

impl<T> Default for Table<T> {
    fn default() -> Self {
        Table { by_key: HashMap::new(), slots: Vec::new(), free: Vec::new(), orders: [EMPTY; 2], unanswered: 0 }
    }
}

impl<T> Table<T> {
    pub fn len(&self) -> usize {
        self.by_key.len()
    }

    pub fn get(&self, key: &Key) -> Option<&T> {
        let slot = &self.slots[*self.by_key.get(key)? as usize];
        slot.entry.as_ref().map(|(_, item)| item)
    }

    /// Adds one that was last used at `used`, and says where it is. What had this key is gone.
    pub fn insert(&mut self, key: Key, item: T, used: Instant) -> u32 {
        if let Some(&at) = self.by_key.get(&key) {
            self.remove(at);
        }
        let slot = Slot { entry: Some((key, item)), used, answered: false, before: NONE, after: NONE };
        let at = match self.free.pop() {
            Some(at) => {
                self.slots[at as usize] = slot;
                at
            }
            None => {
                self.slots.push(slot);
                (self.slots.len() - 1) as u32
            }
        };
        self.by_key.insert(key, at);
        self.link(at);
        self.unanswered += 1;
        at
    }

    /// The one at `at` was used.
    pub fn touch(&mut self, at: u32, now: Instant) {
        self.unlink(at);
        self.slots[at as usize].used = now;
        self.link(at);
    }

    /// The one at `at` was answered: from now on it makes room for nobody.
    pub fn answered(&mut self, at: u32, now: Instant) {
        self.unlink(at);
        let slot = &mut self.slots[at as usize];
        self.unanswered -= u32::from(!slot.answered);
        (slot.answered, slot.used) = (true, now);
        self.link(at);
    }

    pub fn remove(&mut self, at: u32) -> Option<T> {
        let (key, item) = self.slots.get_mut(at as usize)?.entry.take()?;
        self.unlink(at);
        self.unanswered -= u32::from(!self.slots[at as usize].answered);
        self.by_key.remove(&key);
        self.free.push(at);
        Some(item)
    }

    /// The one that has been silent for the longest time of those that have never been answered.
    pub fn unanswered(&self) -> Option<&T> {
        self.at(self.orders[0].first)
    }

    pub fn unanswered_count(&self) -> u32 {
        self.unanswered
    }

    /// The one that has been silent for the longest time, and since when.
    pub fn most_silent(&self) -> Option<(&T, Instant)> {
        let since = |order: Order| self.slots.get(order.first as usize).map(|slot| (slot.used, order.first));
        let (used, at) = self.orders.into_iter().filter_map(since).min()?;
        Some((self.at(at)?, used))
    }

    /// The one to give to another process next: first those that have been answered, each kind from the most silent one.
    pub fn next_to_move(&self) -> Option<(&T, Instant)> {
        let [strangers, others] = self.orders;
        let at = if others.first == NONE { strangers.first } else { others.first };
        Some((self.at(at)?, self.slots[at as usize].used))
    }

    pub fn at(&self, at: u32) -> Option<&T> {
        self.slots.get(at as usize)?.entry.as_ref().map(|(_, item)| item)
    }

    /// Puts `at` at the end of its order. (Whoever comes later was not used earlier: the order counts.)
    fn link(&mut self, at: u32) {
        let answered = self.slots[at as usize].answered;
        let order = &mut self.orders[usize::from(answered)];
        let last = std::mem::replace(&mut order.last, at);
        if last == NONE {
            order.first = at;
        } else {
            let earlier = &mut self.slots[last as usize];
            earlier.after = at;
            let used = earlier.used;
            self.slots[at as usize].used = self.slots[at as usize].used.max(used);
        }
        let slot = &mut self.slots[at as usize];
        (slot.before, slot.after) = (last, NONE);
    }

    fn unlink(&mut self, at: u32) {
        let Slot { answered, before, after, .. } = self.slots[at as usize];
        let order = &mut self.orders[usize::from(answered)];
        match before {
            NONE => order.first = after,
            _ => self.slots[before as usize].after = after,
        }
        let order = &mut self.orders[usize::from(answered)];
        match after {
            NONE => order.last = before,
            _ => self.slots[after as usize].before = before,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn key(n: u16) -> Key {
        Key::of(SocketAddr::from(([127, 0, 0, 1], n)), None)
    }

    /// All of them, from the most silent one.
    fn emptied(mut t: Table<u16>) -> Vec<u16> {
        let mut all = Vec::new();
        while let Some(n) = t.most_silent().map(|(n, _)| *n) {
            all.push(n);
            let at = t.by_key[&key(n)];
            assert_eq!(t.remove(at), Some(n));
            assert_eq!(t.remove(at), None, "it goes once");
        }
        assert!(t.len() == 0 && t.unanswered().is_none() && t.unanswered_count() == 0);
        all
    }

    #[test]
    fn they_stand_in_the_order_of_their_last_use() {
        let (mut t, start) = (Table::default(), Instant::now());
        let at = |s| start + Duration::from_secs(s);
        let places: Vec<u32> = (0..5).map(|n| t.insert(key(n), n, at(n.into()))).collect();
        assert_eq!((t.len(), t.get(&key(3)), t.get(&key(9))), (5, Some(&3), None));
        t.touch(places[0], at(10));
        t.answered(places[2], at(11));
        t.touch(places[2], at(12));
        t.touch(places[4], at(13));
        assert_eq!(t.most_silent(), Some((&1, at(1))));
        assert_eq!((t.unanswered(), t.unanswered_count()), (Some(&1), 4));
        assert_eq!(t.next_to_move(), Some((&2, at(12))));
        assert_eq!(emptied(t), [1, 3, 0, 2, 4]);
    }

    #[test]
    fn those_that_were_answered_make_no_room() {
        let (mut t, now) = (Table::default(), Instant::now());
        for n in 0..3 {
            let at = t.insert(key(n), n, now);
            t.answered(at, now);
        }
        assert_eq!(t.unanswered(), None);
        let at = t.insert(key(7), 7, now);
        assert_eq!((t.unanswered(), t.next_to_move()), (Some(&7), Some((&0, now))));
        t.remove(at);
        assert_eq!((t.unanswered(), t.len()), (None, 3));
    }

    #[test]
    fn a_place_is_used_again_and_a_key_has_one() {
        let (mut t, now) = (Table::default(), Instant::now());
        let at = t.insert(key(1), 1, now);
        t.remove(at);
        assert_eq!(t.insert(key(2), 2, now), at);
        t.insert(key(2), 3, now);
        assert_eq!((t.len(), t.get(&key(2)), t.slots.len()), (1, Some(&3), 1));
    }

    #[test]
    fn who_talks_to_another_address_or_from_another_network_is_somebody_else() {
        let client: SocketAddr = "[fe80::1%1]:5".parse().unwrap();
        let of = |c: &str, to: &str| Key::of(c.parse().unwrap(), to.parse().ok());
        assert_eq!(Key::of(client, "::1".parse().ok()), of("[fe80::1%1]:5", "::1"));
        assert_ne!(of("[fe80::1%1]:5", "::1"), of("[fe80::1%2]:5", "::1"));
        assert_ne!(of("1.2.3.4:5", "10.0.0.1"), of("1.2.3.4:5", "10.0.0.2"));
        // The same client, however the system writes it.
        assert_eq!(of("1.2.3.4:5", "10.0.0.1"), of("[::ffff:1.2.3.4]:5", "::ffff:10.0.0.1"));
    }
}
