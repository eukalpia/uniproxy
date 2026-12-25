//! Password hashes are verified off the event loop.
//!
//! A bcrypt hash at cost 12 takes ~170 ms of CPU. On a thread-per-core proxy that would stall
//! every connection of the thread (HAProxy calls crypt(3) inline and has exactly this
//! problem). Cache hits and plaintext passwords are decided inline (`Userlist::check_cached`);
//! everything else goes to this small pool of plain threads. The queue is bounded: when it
//! is full the check fails closed (the credentials count as wrong), so a flood of bad
//! passwords cannot grow memory or delay good requests without bound.

use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, OnceLock};

use uniproxy_auth::Userlist;
use uniproxy_rt as rt;

type Job = (Arc<Userlist>, Option<Vec<u8>>, rt::Sender<Option<String>>);

/// Checks waiting at most; beyond that a check fails at once.
const QUEUE: usize = 4096;

fn pool() -> &'static SyncSender<Job> {
    static POOL: OnceLock<SyncSender<Job>> = OnceLock::new();
    POOL.get_or_init(|| {
        let (tx, rx) = sync_channel::<Job>(QUEUE);
        let rx = Arc::new(std::sync::Mutex::new(rx));
        let threads = std::thread::available_parallelism().map_or(2, |n| (n.get() / 4).clamp(2, 8));
        for i in 0..threads {
            let rx = rx.clone();
            std::thread::Builder::new()
                .name(format!("uniproxy-auth-{i}"))
                .spawn(move || {
                    loop {
                        let job = rx.lock().unwrap_or_else(|p| p.into_inner()).recv();
                        let Ok((list, header, reply)) = job else { return };
                        // (A client that has left waits for nothing.)
                        if reply.is_wanted() {
                            reply.send(list.check(header.as_deref()).map(str::to_owned));
                        }
                    }
                })
                .expect("auth thread");
        }
        tx
    })
}

/// Verifies `header` against `list` on the pool. `None`: wrong, malformed, or overloaded.
pub(crate) async fn verify(list: Arc<Userlist>, header: Option<Vec<u8>>) -> Option<String> {
    let (tx, rx) = rt::channel();
    match pool().try_send((list, header, tx)) {
        Ok(()) => rx.recv().await.flatten(),
        Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => None,
    }
}
