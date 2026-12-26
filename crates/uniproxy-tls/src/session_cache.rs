//! The sessions of clients that take no tickets, by the identifiers that they come back with
//! (`tune.ssl.cachesize`, `tune.ssl.lifetime`). Every listener has its own.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rustls::server::StoresServerSessions;

use crate::tickets::{NO_CERT_EXPIRY, current_cert_expiry, note_cert_expiry, now_secs_u64};

type Half = HashMap<Vec<u8>, (Instant, u64, Vec<u8>)>;

/// Two halves: a session goes to the young one, and when that is full it becomes the old one, whose
/// sessions are gone.
#[derive(Debug)]
pub(crate) struct SessionCache {
    half: usize,
    lifetime: Duration,
    halves: Mutex<[Half; 2]>,
}

impl SessionCache {
    /// For so many sessions, or one more.
    pub fn new(most: usize, lifetime: Duration) -> SessionCache {
        SessionCache { half: most.div_ceil(2).max(1), lifetime, halves: Mutex::default() }
    }

    fn halves(&self) -> MutexGuard<'_, [Half; 2]> {
        self.halves.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl SessionCache {
    fn valid_cert(cert_until: u64) -> bool {
        if cert_until == NO_CERT_EXPIRY {
            return true;
        }
        let ok = now_secs_u64().is_some_and(|n| n <= cert_until);
        if ok {
            note_cert_expiry(cert_until);
        }
        ok
    }
}

impl StoresServerSessions for SessionCache {
    fn put(&self, id: Vec<u8>, session: Vec<u8>) -> bool {
        let cert_until = current_cert_expiry();
        if cert_until != NO_CERT_EXPIRY && now_secs_u64().is_none_or(|n| n > cert_until) {
            return false;
        }
        let mut halves = self.halves();
        let [young, old] = &mut *halves;
        if young.len() >= self.half && !young.contains_key(&id) {
            *old = std::mem::take(young);
        }
        young.insert(id, (Instant::now(), cert_until, session));
        true
    }

    fn get(&self, id: &[u8]) -> Option<Vec<u8>> {
        let halves = self.halves();
        let (since, cert_until, session) = halves.iter().find_map(|half| half.get(id))?;
        (since.elapsed() < self.lifetime && Self::valid_cert(*cert_until)).then(|| session.clone())
    }

    fn take(&self, id: &[u8]) -> Option<Vec<u8>> {
        let mut halves = self.halves();
        let [young, old] = halves.each_mut().map(|half| half.remove(id));
        let (since, cert_until, session) = young.or(old)?;
        (since.elapsed() < self.lifetime && Self::valid_cert(cert_until)).then_some(session)
    }

    fn can_cache(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);

    #[test]
    fn it_holds_no_more_than_it_may_and_the_latest_stay() {
        let cache = SessionCache::new(10, HOUR);
        for i in 0..1000u32 {
            cache.put(i.to_be_bytes().into(), vec![0]);
            // Taken sessions leave nothing behind.
            if i % 3 == 0 {
                assert!(cache.take(&i.to_be_bytes()).is_some());
            }
        }
        assert!(cache.halves().iter().map(HashMap::len).sum::<usize>() <= 10);
        assert!([994u32, 995, 997, 998].iter().all(|i| cache.get(&i.to_be_bytes()).is_some()));
        assert!(cache.get(&900u32.to_be_bytes()).is_none());
    }

    #[test]
    fn the_last_session_of_an_identifier_counts() {
        let cache = SessionCache::new(2, HOUR);
        for (id, session) in [(1, 1), (2, 2), (1, 3)] {
            cache.put(vec![id], vec![session]);
        }
        assert_eq!(cache.get(&[1]), Some(vec![3]));
        assert_eq!(cache.take(&[1]), Some(vec![3]));
        assert_eq!(cache.take(&[1]), None);
    }

    #[test]
    fn an_old_session_is_none() {
        let cache = SessionCache::new(2, Duration::ZERO);
        cache.put(vec![1], vec![1]);
        assert_eq!((cache.get(&[1]), cache.take(&[1])), (None, None));
    }

    #[test]
    fn a_session_with_an_expired_client_certificate_is_refused() {
        use std::cell::Cell;
        let cache = SessionCache::new(4, HOUR);
        let now = now_secs_u64().unwrap();
        let valid_slot = Cell::new(Some(now + 600));
        assert!(crate::tickets::with_cert_expiry(&valid_slot, || cache.put(vec![1], vec![11])));
        let expired_slot = Cell::new(Some(now.saturating_sub(10)));
        assert!(!crate::tickets::with_cert_expiry(&expired_slot, || cache.put(vec![2], vec![22])));

        // Direct check of a cached entry whose cert_until has passed.
        cache.halves()[0].insert(vec![3], (Instant::now(), now.saturating_sub(1), vec![33]));
        assert_eq!(cache.get(&[3]), None);
        assert_eq!(cache.take(&[3]), None);
        assert_eq!(cache.get(&[1]), Some(vec![11]));
    }
}
