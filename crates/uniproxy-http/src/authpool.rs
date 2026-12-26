//! Password hashes are verified off the event loop.
//!
//! A bcrypt hash at cost 12 takes ~170 ms of CPU. On a thread-per-core proxy that would stall
//! every connection of the thread (HAProxy calls crypt(3) inline and has exactly this
//! problem). Cache hits and plaintext passwords are decided inline (`Userlist::check_cached`);
//! everything else goes to this small pool of plain threads.
//!
//! Three properties keep honest users fast while bounding attacker cost:
//! - Identical `(userlist, header)` pairs already in flight share one verification instead of
//!   running the hash again (a browser opening dozens of concurrent requests for one page runs
//!   a single check).
//! - Distinct credentials wait in per-address FIFO queues drained round-robin across addresses,
//!   so a flood from one address delays only that address and not others.
//! - Total and per-address bounds on distinct in-flight credentials fail with [`Outcome::Overloaded`]
//!   (HTTP 503) rather than falsely answering "wrong password" (401).

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};

use uniproxy_auth::Userlist;
use uniproxy_rt as rt;

/// Distinct credentials waiting or running across all addresses at most.
const QUEUE: usize = 4096;

/// Distinct credentials waiting or running for one client address at most.
const MAX_PER_ADDR: usize = 512;

/// Longest `Authorization` value queued for off-thread hashing (~384 decoded bytes of Basic
/// credentials). Prevents multi-kilobyte passwords from multiplying hash cost.
const MAX_AUTH_HEADER: usize = 520;

/// Result of verifying credentials on the auth pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Credentials matched this user.
    User(String),
    /// Credentials were wrong or malformed.
    Wrong,
    /// Too many distinct credentials are already in flight (answer 503).
    Overloaded,
}

type Key = [u8; 32];

fn dedup_hmac() -> &'static ring::hmac::Key {
    static KEY: OnceLock<ring::hmac::Key> = OnceLock::new();
    KEY.get_or_init(|| {
        let mut secret = [0u8; 32];
        let _ = getrandom::fill(&mut secret);
        ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret)
    })
}

/// Keyed hash of `(list identity, header)` so plaintext credentials are not stored as map keys.
/// The `Arc<Userlist>` remains alive in the job while the key is in `in_flight`, so its pointer
/// cannot be reused by another list until the entry is removed.
fn dedup_key(list: &Arc<Userlist>, header: Option<&[u8]>) -> Key {
    let mut ctx = ring::hmac::Context::with_key(dedup_hmac());
    ctx.update(&(Arc::as_ptr(list) as usize as u64).to_be_bytes());
    match header {
        Some(h) => {
            ctx.update(&[1]);
            ctx.update(h);
        }
        None => ctx.update(&[0]),
    }
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

struct PendingJob {
    key: Key,
    list: Arc<Userlist>,
    header: Option<Vec<u8>>,
    client: Option<IpAddr>,
}

#[derive(Default)]
struct State {
    /// Client addresses that currently have at least one queued job, in round-robin order.
    ring: VecDeque<Option<IpAddr>>,
    /// FIFO queue of pending jobs per client address.
    queues: HashMap<Option<IpAddr>, VecDeque<PendingJob>>,
    /// Distinct in-flight (queued or running) credentials per client address.
    counts: HashMap<Option<IpAddr>, usize>,
    /// Total distinct in-flight credentials across all addresses.
    total: usize,
    /// Waiters sharing each in-flight `(list, header)` verification.
    in_flight: HashMap<Key, Vec<rt::Sender<Outcome>>>,
    closed: bool,
}

impl State {
    fn finish_job(&mut self, key: &Key, client: Option<IpAddr>) -> Vec<rt::Sender<Outcome>> {
        self.total = self.total.saturating_sub(1);
        if let Some(n) = self.counts.get_mut(&client) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.counts.remove(&client);
            }
        }
        self.in_flight.remove(key).unwrap_or_default()
    }
}

struct Pool {
    shared: Arc<(Mutex<State>, Condvar)>,
    max_total: usize,
    max_per_addr: usize,
    #[cfg(test)]
    checks: Arc<AtomicUsize>,
}

impl Pool {
    fn new(threads: usize, max_total: usize, max_per_addr: usize) -> Pool {
        let shared = Arc::new((Mutex::new(State::default()), Condvar::new()));
        #[cfg(test)]
        let checks = Arc::new(AtomicUsize::new(0));
        for i in 0..threads.max(1) {
            let shared = shared.clone();
            #[cfg(test)]
            let checks = checks.clone();
            std::thread::Builder::new()
                .name(format!("uniproxy-auth-{i}"))
                .spawn(move || {
                    worker(
                        &shared,
                        #[cfg(test)]
                        &checks,
                    );
                })
                .expect("auth thread");
        }
        Pool {
            shared,
            max_total,
            max_per_addr,
            #[cfg(test)]
            checks,
        }
    }

    fn submit(&self, list: Arc<Userlist>, header: Option<Vec<u8>>, client: Option<IpAddr>) -> Result<rt::Receiver<Outcome>, Outcome> {
        if header.as_deref().is_some_and(|h| h.len() > MAX_AUTH_HEADER) {
            return Err(Outcome::Wrong);
        }
        let key = dedup_key(&list, header.as_deref());
        let (lock, cv) = &*self.shared;
        let mut state = lock.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(waiters) = state.in_flight.get_mut(&key) {
            // Prune cancelled callers so abandoned bursts cannot grow the waiter list.
            // (Each time that it has doubled: the work stays small beside that of adding them.)
            if waiters.len() >= 16 && waiters.len().is_power_of_two() {
                waiters.retain(rt::Sender::is_wanted);
            }
            let (tx, rx) = rt::channel();
            waiters.push(tx);
            return Ok(rx);
        }
        let addr_count = state.counts.get(&client).copied().unwrap_or(0);
        if state.total >= self.max_total || addr_count >= self.max_per_addr {
            return Err(Outcome::Overloaded);
        }
        let (tx, rx) = rt::channel();
        state.in_flight.insert(key, vec![tx]);
        state.total += 1;
        *state.counts.entry(client).or_insert(0) += 1;
        let state = &mut *state;
        let q = state.queues.entry(client).or_default();
        if q.is_empty() {
            state.ring.push_back(client);
        }
        q.push_back(PendingJob { key, list, header, client });
        cv.notify_one();
        Ok(rx)
    }

    async fn verify(&self, list: Arc<Userlist>, header: Option<Vec<u8>>, client: Option<IpAddr>) -> Outcome {
        match self.submit(list, header, client) {
            Ok(rx) => rx.recv().await.unwrap_or(Outcome::Wrong),
            Err(immediate) => immediate,
        }
    }
}

#[cfg(test)]
impl Drop for Pool {
    fn drop(&mut self) {
        let (lock, cv) = &*self.shared;
        let mut state = lock.lock().unwrap_or_else(|p| p.into_inner());
        state.closed = true;
        cv.notify_all();
    }
}

fn worker(shared: &(Mutex<State>, Condvar), #[cfg(test)] checks: &AtomicUsize) {
    let (lock, cv) = shared;
    loop {
        let job = {
            let mut state = lock.lock().unwrap_or_else(|p| p.into_inner());
            loop {
                while state.ring.is_empty() && !state.closed {
                    state = cv.wait(state).unwrap_or_else(|p| p.into_inner());
                }
                let Some(client) = state.ring.pop_front() else {
                    return;
                };
                let Some(job) = state.queues.get_mut(&client).and_then(VecDeque::pop_front) else {
                    state.queues.remove(&client);
                    continue;
                };
                if state.queues.get(&client).is_some_and(VecDeque::is_empty) {
                    state.queues.remove(&client);
                } else {
                    state.ring.push_back(client);
                }
                // Skip hashing if every caller waiting on this credential has already gone away.
                let wanted = state.in_flight.get(&job.key).is_some_and(|ws| ws.iter().any(rt::Sender::is_wanted));
                if !wanted {
                    state.finish_job(&job.key, job.client);
                    continue;
                }
                break job;
            }
        };
        #[cfg(test)]
        checks.fetch_add(1, Ordering::Relaxed);
        // Whatever goes wrong in a check, those who wait for it get an answer, and the thread stays.
        let check = AssertUnwindSafe(|| job.list.check(job.header.as_deref()).map(str::to_owned));
        let user = catch_unwind(check).unwrap_or(None);
        let waiters = {
            let mut state = lock.lock().unwrap_or_else(|p| p.into_inner());
            state.finish_job(&job.key, job.client)
        };
        for tx in waiters {
            if tx.is_wanted() {
                tx.send(match &user {
                    Some(u) => Outcome::User(u.clone()),
                    None => Outcome::Wrong,
                });
            }
        }
    }
}

fn global_pool() -> &'static Pool {
    static POOL: OnceLock<Pool> = OnceLock::new();
    POOL.get_or_init(|| {
        let threads = std::thread::available_parallelism().map_or(2, |n| (n.get() / 4).clamp(2, 8));
        Pool::new(threads, QUEUE, MAX_PER_ADDR)
    })
}

/// Verifies `header` against `list` on the pool.
pub(crate) async fn verify(list: Arc<Userlist>, header: Option<Vec<u8>>, client: Option<IpAddr>) -> Outcome {
    global_pool().verify(list, header, client).await
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use base64::Engine as _;

    use super::*;

    /// sha-crypt 100k rounds vector: password "foobar".
    const SLOW_HASH: &str =
        "$6$rounds=100000$exn6tVc2j/MZD8uG$BI1Xh8qQSK9J4m14uwy7abn.ctj/TIAzlaVCto0MQrOFIeTXsc1iwzH16XEWo/a7c7Y9eVJvufVzYAs4EsPOy0";

    #[test]
    fn forty_concurrent_identical_credentials_run_exactly_one_check() {
        rt::block_on(async {
            let pool = Pool::new(4, QUEUE, MAX_PER_ADDR);
            let list = Arc::new(Userlist::parse([format!("user alice password {SLOW_HASH}").as_str()]).unwrap());
            let ip = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)));
            let header = Some(b"Basic YWxpY2U6Zm9vYmFy".to_vec());
            let rxs: Vec<_> = (0..40)
                .map(|_| pool.submit(list.clone(), header.clone(), ip).expect("must enqueue or coalesce"))
                .collect();
            for rx in rxs {
                assert_eq!(rx.recv().await, Some(Outcome::User("alice".into())));
            }
            assert_eq!(pool.checks.load(Ordering::Relaxed), 1, "40 identical uncached checks must coalesce into 1");
        });
    }

    #[test]
    fn round_robin_isolates_clients_and_enforces_per_addr_and_total_bounds() {
        rt::block_on(async {
            // Single worker thread makes round-robin order deterministic.
            let pool = Pool::new(1, QUEUE, MAX_PER_ADDR);
            let list = Arc::new(Userlist::parse([format!("user alice password {SLOW_HASH}").as_str()]).unwrap());
            let ip_a = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)));
            let ip_b = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)));

            // Oversized header fails immediately as Wrong without entering the queue.
            assert_eq!(pool.verify(list.clone(), Some(vec![b'A'; MAX_AUTH_HEADER + 1]), ip_a).await, Outcome::Wrong);

            // Submit 600 distinct wrong passwords from ip_a; keep receivers open while verifying
            // ip_b and overflow, then drop them so the worker cancels cleanly.
            let mut overloaded = 0usize;
            let mut pending_a = Vec::new();
            for i in 0..600usize {
                let raw = format!("alice:wrong-{i}");
                let header = Some(format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(raw)).into_bytes());
                match pool.submit(list.clone(), header, ip_a) {
                    Ok(rx) => pending_a.push(rx),
                    Err(Outcome::Overloaded) => overloaded += 1,
                    Err(other) => panic!("unexpected immediate outcome: {other:?}"),
                }
            }
            assert!(overloaded >= 80, "expected >= 80 Overloaded over 512 bound, got {overloaded}");

            // ip_b sends a valid login: round-robin must serve ip_b right after the current check
            // of ip_a finishes, not after all 512 queued jobs of ip_a.
            let before = pool.checks.load(Ordering::Relaxed);
            let b_out = pool.verify(list.clone(), Some(b"Basic YWxpY2U6Zm9vYmFy".to_vec()), ip_b).await;
            let ran = pool.checks.load(Ordering::Relaxed) - before;
            assert_eq!(b_out, Outcome::User("alice".into()));
            assert!(ran <= 3, "ip_b waited behind {ran} checks instead of jumping ahead in round-robin");

            drop(pending_a);

            // Global total bound across distinct addresses.
            let small = Pool::new(1, 4, 512);
            let mut holders = Vec::new();
            let mut global_overloaded = 0usize;
            for i in 0..6u8 {
                let ip = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, i)));
                let raw = format!("alice:global-{i}");
                let header = Some(format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(raw)).into_bytes());
                match small.submit(list.clone(), header, ip) {
                    Ok(rx) => holders.push(rx),
                    Err(Outcome::Overloaded) => global_overloaded += 1,
                    Err(other) => panic!("unexpected immediate outcome: {other:?}"),
                }
            }
            assert!(global_overloaded >= 1, "global queue bound must return Overloaded");
            drop(holders);
        });
    }
}
