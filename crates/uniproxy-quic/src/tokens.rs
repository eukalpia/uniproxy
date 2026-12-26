//! The tokens with which a client that comes back shows that its address is its own (NEW_TOKEN, RFC 9000, section 8.1.3).
//! Each is good once: who has recorded one has no use for it.

use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use quinn_proto::{TokenLog, TokenReuseError};

/// Tokens that are remembered for the time of one, at most. When there are more, those that come then prove nothing: their
/// clients are served as if they had none.
const MOST: usize = 100_000;

/// Those that were used. A token that is used now ends within one lifetime, and what is in `now` stays for at least
/// that long: it is moved to `before` first.
pub(crate) struct Used(Mutex<Halves>);

struct Halves {
    now: HashSet<u128>,
    before: HashSet<u128>,
    since: Instant,
}

impl Default for Used {
    fn default() -> Used {
        Used(Mutex::new(Halves { now: HashSet::new(), before: HashSet::new(), since: Instant::now() }))
    }
}

impl Used {
    fn take(&self, token: u128, now: Instant, lifetime: Duration) -> Result<(), TokenReuseError> {
        let mut halves = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let age = now.saturating_duration_since(halves.since);
        if age >= lifetime {
            let last = std::mem::take(&mut halves.now);
            // (Nothing has come for two lifetimes: all of it has ended.)
            halves.before = if age < lifetime * 2 { last } else { HashSet::new() };
            halves.since = now;
        }
        if halves.before.contains(&token) || halves.now.len() >= MOST || !halves.now.insert(token) {
            return Err(TokenReuseError);
        }
        Ok(())
    }
}

impl TokenLog for Used {
    fn check_and_insert(&self, token: u128, _issued: SystemTime, lifetime: Duration) -> Result<(), TokenReuseError> {
        self.take(token, Instant::now(), lifetime)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn a_token_is_good_once_for_as_long_as_it_lives() {
        let (used, start) = (Used::default(), Instant::now());
        let take = |token, at: u32| used.take(token, start + MINUTE * at / 10, MINUTE).is_ok();
        assert!(take(1, 0) && take(2, 9));
        for at in [0, 5, 9, 10, 15, 18] {
            assert!(!take(2, at), "{at}");
        }
        assert!(!take(1, 9), "the first lives for a minute");
        assert!(take(3, 19));
        // (All tokens that were used by then have ended by themselves.)
        assert!(take(2, 40));
    }

    #[test]
    fn it_remembers_a_bounded_number_and_takes_no_more() {
        let (used, start) = (Used::default(), Instant::now());
        assert!((0..MOST as u128).all(|token| used.take(token, start, MINUTE).is_ok()));
        assert!(used.take(MOST as u128, start, MINUTE).is_err());
        assert!(used.take(7, start, MINUTE).is_err(), "and forgets none for that");
        assert!(used.take(MOST as u128, start + MINUTE, MINUTE).is_ok());
    }
}
