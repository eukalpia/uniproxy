//! The sessions of clients that take no tickets, by the identifiers that they come back with
//! (`tune.ssl.cachesize`, `tune.ssl.lifetime`). Every listener has its own.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rustls::server::StoresServerSessions;

type Half = HashMap<Vec<u8>, (Instant, Vec<u8>)>;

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

impl StoresServerSessions for SessionCache {
    fn put(&self, id: Vec<u8>, session: Vec<u8>) -> bool {
        let mut halves = self.halves();
        let [young, old] = &mut *halves;
        if young.len() >= self.half && !young.contains_key(&id) {
            *old = std::mem::take(young);
        }
        young.insert(id, (Instant::now(), session));
        true
    }

    fn get(&self, id: &[u8]) -> Option<Vec<u8>> {
        let halves = self.halves();
        let (since, session) = halves.iter().find_map(|half| half.get(id))?;
        (since.elapsed() < self.lifetime).then(|| session.clone())
    }

    fn take(&self, id: &[u8]) -> Option<Vec<u8>> {
        let mut halves = self.halves();
        let [young, old] = halves.each_mut().map(|half| half.remove(id));
        let (since, session) = young.or(old)?;
        (since.elapsed() < self.lifetime).then_some(session)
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
}
