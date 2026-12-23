//! Ending all sessions of a server at once: it went down (`on_marked_down`), a better server is
//! back (`on_marked_up`), or the operator says so (`shutdown sessions server`).
//!
//! No request pays for this. Each thread has a list of its connections to servers, and changes it
//! only when one is opened or closed. An order goes to every thread, which shuts the sockets in
//! question down: whoever uses one finds that the server is gone, as if it had left by itself.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::future::poll_fn;
use std::rc::{Rc, Weak};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak as ArcWeak};
use std::task::{Poll, Waker};

use uniproxy_rt as rt;

/// Why the sessions of a server were ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// It has gone down, or into maintenance.
    Down,
    /// It is a backup server, and one that is not has come back.
    BetterIsUp,
    /// The operator has asked for it.
    Killed,
}

/// Whether a connection was cut, for those who want to know when it is gone.
#[derive(Debug, Clone, Default)]
pub struct Fate(Rc<Cell<Option<Why>>>);

impl Fate {
    pub fn why(&self) -> Option<Why> {
        self.0.get()
    }

    /// How a session has ended whose end `seen` (the two letters of HAProxy) looks like the
    /// server's doing: HAProxy has letters of its own for a session that was cut.
    pub fn end(&self, seen: &'static str) -> &'static str {
        match (self.why(), seen) {
            (Some(Why::Down), "SC") => "DC",
            (Some(Why::Down), "SH") => "DH",
            (Some(Why::Down), "SD") => "DD",
            (Some(Why::BetterIsUp), "SC") => "UC",
            (Some(Why::BetterIsUp), "SH") => "UH",
            (Some(Why::BetterIsUp), "SD") => "UD",
            (Some(Why::Killed), "SC") => "KC",
            (Some(Why::Killed), "SH") => "KH",
            (Some(Why::Killed), "SD") => "KD",
            _ => seen,
        }
    }

    pub(crate) fn seal(&self, why: Why) {
        self.0.set(Some(why));
    }
}

/// A connection that can be cut. The servers are given by their numbers (`Server::number`).
pub(crate) trait Cuttable {
    fn serves(&self, server: u64) -> bool;
    fn cut(&self, why: Why);
}

type Orders = Vec<(u64, Why)>;

/// What a thread has been told to do.
#[derive(Default)]
struct Inbox {
    orders: Mutex<(Orders, Option<Waker>)>,
}

impl Inbox {
    fn lock(&self) -> MutexGuard<'_, (Orders, Option<Waker>)> {
        self.orders.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn next(&self) -> Orders {
        poll_fn(|cx| {
            let mut inbox = self.lock();
            if inbox.0.is_empty() {
                inbox.1 = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(std::mem::take(&mut inbox.0))
        })
        .await
    }
}

/// The inboxes of all threads that have had a connection.
static THREADS: Mutex<Vec<ArcWeak<Inbox>>> = Mutex::new(Vec::new());

fn threads() -> MutexGuard<'static, Vec<ArcWeak<Inbox>>> {
    THREADS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The connections of one thread, by their addresses in memory.
struct Open {
    links: RefCell<HashMap<usize, Weak<dyn Cuttable>>>,
    inbox: Arc<Inbox>,
    /// A task waits for orders.
    served: Cell<bool>,
}

thread_local! {
    static OPEN: Open = {
        let inbox = Arc::new(Inbox::default());
        threads().push(Arc::downgrade(&inbox));
        Open { links: RefCell::default(), inbox, served: Cell::new(false) }
    };
}

fn address<T>(link: *const T) -> usize {
    link as *const () as usize
}

/// Puts a new connection on the list of this thread. It has to [`forget`] itself.
pub(crate) fn remember<T: Cuttable + 'static>(link: &Rc<T>) {
    let weak: Weak<dyn Cuttable> = Rc::<T>::downgrade(link);
    OPEN.with(|open| {
        open.links.borrow_mut().insert(address(Rc::as_ptr(link)), weak);
        if !open.served.replace(true) {
            rt::spawn(obey(open.inbox.clone()));
        }
    });
}

/// The connection is being dropped.
pub(crate) fn forget<T: Cuttable>(link: &T) {
    // Without a list there is nothing to remove: the thread is ending.
    let _ = OPEN.try_with(|open| open.links.borrow_mut().remove(&address(link)));
}

/// Tells every thread to cut its connections to the server with this number.
pub(crate) fn order(server: u64, why: Why) {
    threads().retain(|inbox| {
        let Some(inbox) = inbox.upgrade() else { return false };
        let waker = {
            let mut inbox = inbox.lock();
            inbox.0.push((server, why));
            inbox.1.take()
        };
        waker.into_iter().for_each(Waker::wake);
        true
    });
}

/// Lets the next connection start the task again when this one has ended with its runtime.
struct Served;

impl Drop for Served {
    fn drop(&mut self) {
        let _ = OPEN.try_with(|open| open.served.set(false));
    }
}

async fn obey(inbox: Arc<Inbox>) {
    let _served = Served;
    loop {
        for (server, why) in inbox.next().await {
            // Out of the list first: whoever loses a connection may close others.
            let links: Vec<Rc<dyn Cuttable>> = OPEN.with(|open| open.links.borrow().values().filter_map(Weak::upgrade).collect());
            links.iter().filter(|l| l.serves(server)).for_each(|l| l.cut(why));
        }
    }
}
