//! How many sessions each client has, on all threads. It is asked when a session begins and when it
//! ends, not for a datagram.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Threads that begin sessions at the same time seldom want the same part.
const PARTS: usize = 64;

pub(super) struct Clients {
    most: u32,
    hash: RandomState,
    parts: Vec<Mutex<HashMap<u128, u32>>>,
}

/// A session of a client, until dropped.
pub(super) struct Seat {
    of: Arc<Clients>,
    who: u128,
}

impl Clients {
    pub fn new(most: u32) -> Arc<Clients> {
        Arc::new(Clients { most, hash: RandomState::new(), parts: (0..PARTS).map(|_| Mutex::default()).collect() })
    }

    fn part(&self, who: u128) -> MutexGuard<'_, HashMap<u128, u32>> {
        let part = self.hash.hash_one(who) as usize % PARTS;
        self.parts[part].lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One session more; `None` if the client has as many as it may.
    pub fn enter(self: &Arc<Self>, client: IpAddr) -> Option<Seat> {
        let who = who(client);
        let mut part = self.part(who);
        let count = part.entry(who).or_default();
        if *count >= self.most {
            return None;
        }
        *count += 1;
        drop(part);
        Some(Seat { of: self.clone(), who })
    }
}

/// Of an IPv6 address the network: a client has a whole one.
fn who(client: IpAddr) -> u128 {
    match client.to_canonical() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().to_bits(),
        IpAddr::V6(ip) => ip.to_bits() >> 64 << 64,
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        let mut part = self.of.part(self.who);
        if let Some(count) = part.get_mut(&self.who) {
            *count -= 1;
            if *count == 0 {
                part.remove(&self.who);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_has_its_share_and_gives_it_back() {
        let clients = Clients::new(2);
        let enter = |ip: &str| clients.enter(ip.parse().unwrap());
        let (first, second) = (enter("10.0.0.1").unwrap(), enter("::ffff:10.0.0.1").unwrap());
        assert!(enter("10.0.0.1").is_none() && enter("10.0.0.2").is_some());
        drop(first);
        assert!(enter("10.0.0.1").is_some());
        drop(second);
        assert!(clients.parts.iter().all(|p| p.lock().unwrap().is_empty()), "nobody is remembered");
    }

    #[test]
    fn a_network_of_ipv6_is_one_client() {
        let clients = Clients::new(1);
        let _seat = clients.enter("2001:db8:1:2::1".parse().unwrap()).unwrap();
        assert!(clients.enter("2001:db8:1:2:ffff::9".parse().unwrap()).is_none());
        assert!(clients.enter("2001:db8:1:3::1".parse().unwrap()).is_some());
    }
}
