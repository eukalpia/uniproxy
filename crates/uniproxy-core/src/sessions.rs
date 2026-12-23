//! The connections of clients that are open: `show sess` and `shutdown session`.
//!
//! Each thread has a list of its own, which only it reads and changes: a connection pays for one
//! small allocation, a request for two plain stores. Who wants to see the lists, or to end a
//! connection, asks the threads ([`crate::errand`]). A connection that is to end is broken by its
//! own thread, at the socket: also one that is silent hears of it, in whatever it waits. What it
//! waits for elsewhere, such as a server, ends too ([`Session::unless_killed`]).

use std::cell::{Cell, RefCell};
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use uniproxy_addr::Addr;
use uniproxy_rt::{self as rt, Ender, TcpStream};

use crate::errand;
use crate::lb::Server;

/// The connection of a client on the list of its thread, until the last clone is dropped.
#[derive(Clone, Debug)]
pub struct Session(Rc<Listed>);

#[derive(Debug)]
struct Listed {
    /// Of the thread, and of the connection among all it has had.
    id: u64,
    frontend: Rc<str>,
    client: Cell<Addr>,
    since: Instant,
    /// `None`: it is on no list.
    socket: Option<Ender>,
    requests: Cell<u32>,
    /// The number of the server ([`Server::number`]) that was asked last; zero: none yet.
    server: Cell<u64>,
    killed: Cell<bool>,
    /// The task that serves it.
    task: RefCell<Option<Waker>>,
    /// Its place in the list.
    at: usize,
}

/// The connections of a thread.
struct Open {
    /// The number of this thread, in the upper bits of the ids.
    thread: u64,
    /// How many it has had.
    had: Cell<u64>,
    list: RefCell<List>,
}

#[derive(Default)]
struct List {
    places: Vec<Weak<Listed>>,
    free: Vec<usize>,
}

/// Bits of an id for the number of the connection: enough for a million a second for years.
const OF_CONNECTION: u32 = 48;

static NEXT_THREAD: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static OPEN: Open = Open {
        thread: NEXT_THREAD.fetch_add(1, Ordering::Relaxed) << OF_CONNECTION,
        had: Cell::new(0),
        list: RefCell::default(),
    };
}

impl Session {
    /// Puts a connection that has just been accepted by `frontend` on the list of this thread.
    pub fn begin(frontend: &Rc<str>, socket: &TcpStream, client: Addr) -> Session {
        let session = OPEN.with(|open| {
            let had = open.had.get() + 1;
            open.had.set(had);
            let mut list = open.list.borrow_mut();
            let at = list.free.pop().unwrap_or(list.places.len());
            let listed = Rc::new(Listed {
                id: open.thread | had,
                frontend: frontend.clone(),
                client: Cell::new(client),
                since: rt::now(),
                socket: Some(socket.ender()),
                requests: Cell::new(0),
                server: Cell::new(0),
                killed: Cell::new(false),
                task: RefCell::default(),
                at,
            });
            match list.places.get_mut(at) {
                Some(place) => *place = Rc::downgrade(&listed),
                None => list.places.push(Rc::downgrade(&listed)),
            }
            Session(listed)
        });
        errand::take_part();
        session
    }

    /// One that is on no list, for tests.
    pub fn unlisted(client: Addr) -> Session {
        Session(Rc::new(Listed {
            id: 0,
            frontend: Rc::from(""),
            client: Cell::new(client),
            since: Instant::now(),
            socket: None,
            requests: Cell::new(0),
            server: Cell::new(0),
            killed: Cell::new(false),
            task: RefCell::default(),
            at: 0,
        }))
    }

    /// As `show sess` prints it and `shutdown session` takes it.
    pub fn id(&self) -> u64 {
        self.0.id
    }

    /// Its PROXY header says that this is the client.
    pub fn is_of(&self, client: Addr) {
        self.0.client.set(client);
    }

    /// One more request has come.
    pub fn count_request(&self) {
        self.0.requests.set(self.0.requests.get().saturating_add(1));
    }

    /// `server` is being asked for it.
    pub fn asks(&self, server: &Server) {
        self.0.server.set(server.number());
    }

    /// Does `work` for the connection; `None` if the connection is killed before it is done.
    pub async fn unless_killed<T>(&self, mut work: Pin<&mut impl Future<Output = T>>) -> Option<T> {
        poll_fn(|cx| {
            if self.0.killed.get() {
                return Poll::Ready(None);
            }
            let mut task = self.0.task.borrow_mut();
            if !task.as_ref().is_some_and(|known| known.will_wake(cx.waker())) {
                *task = Some(cx.waker().clone());
            }
            drop(task);
            work.as_mut().poll(cx).map(Some)
        })
        .await
    }

    /// How something has ended whose end `seen` (the two letters of HAProxy) looks like the
    /// client's doing: `K` says that the operator has ended it.
    pub fn end(&self, seen: &'static str) -> &'static str {
        match seen {
            _ if !self.0.killed.get() => seen,
            "CR" => "KR",
            "CQ" => "KQ",
            "CC" => "KC",
            "CH" => "KH",
            "CD" => "KD",
            "CT" => "KT",
            "CL" => "KL",
            _ => seen,
        }
    }
}

impl Drop for Listed {
    fn drop(&mut self) {
        if self.socket.is_some() {
            // Without a list there is nothing to leave: the thread is ending.
            let _ = OPEN.try_with(|open| {
                let mut list = open.list.borrow_mut();
                list.places[self.at] = Weak::new();
                list.free.push(self.at);
            });
        }
    }
}

/// Which connections to show.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Which {
    pub id: Option<u64>,
    pub frontend: Option<String>,
    /// Whose last server is one of these, by number.
    pub servers: Option<Vec<u64>>,
    /// Open for longer than this.
    pub older: Option<Duration>,
}

impl Which {
    fn has(&self, s: &Listed) -> bool {
        self.id.is_none_or(|id| id == s.id)
            && self.frontend.as_deref().is_none_or(|name| *name == *s.frontend)
            && self.servers.as_ref().is_none_or(|numbers| numbers.contains(&s.server.get()))
            && self.older.is_none_or(|age| s.since.elapsed() > age)
    }
}

/// One connection, for the admin endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub id: u64,
    pub frontend: String,
    pub client: Addr,
    pub age: Duration,
    pub requests: u32,
    /// The number of the server that was asked last.
    pub server: Option<u64>,
}

impl View {
    fn of(s: &Listed) -> View {
        View {
            id: s.id,
            frontend: s.frontend.to_string(),
            client: s.client.get(),
            age: s.since.elapsed(),
            requests: s.requests.get(),
            server: Some(s.server.get()).filter(|&n| n != 0),
        }
    }
}

/// The oldest of the connections that `which` asks for, at most `most`; and how many there are.
pub async fn list(which: Which, most: usize) -> (Vec<View>, usize) {
    let which = Arc::new(which);
    let of_threads = errand::ask(move || {
        OPEN.with(|open| {
            let list = open.list.borrow();
            let mut found: Vec<Rc<Listed>> = list.places.iter().filter_map(Weak::upgrade).filter(|s| which.has(s)).collect();
            let count = found.len();
            if count > most {
                found.select_nth_unstable_by_key(most, |s| s.since);
                found.truncate(most);
            }
            (found.iter().map(|s| View::of(s)).collect::<Vec<_>>(), count)
        })
    })
    .await;
    let count = of_threads.iter().map(|(_, count)| count).sum();
    let mut all: Vec<View> = of_threads.into_iter().flat_map(|(views, _)| views).collect();
    all.sort_by_key(|v| (std::cmp::Reverse(v.age), v.id));
    all.truncate(most);
    (all, count)
}

/// Breaks the connection `id`. False if there is none.
pub async fn kill(id: u64) -> bool {
    let done = errand::ask(move || {
        let found = OPEN.with(|open| {
            if id >> OF_CONNECTION != open.thread >> OF_CONNECTION {
                return None;
            }
            open.list.borrow().places.iter().filter_map(Weak::upgrade).find(|s| s.id == id)
        });
        found.is_some_and(|s| {
            s.killed.set(true);
            let was_open = s.socket.is_some_and(Ender::end);
            let task = s.task.take();
            task.into_iter().for_each(Waker::wake);
            was_open
        })
    });
    done.await.contains(&true)
}
