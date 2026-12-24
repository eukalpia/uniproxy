//! Ending all sessions of a server at once: it went down (`on_marked_down`), a better server is
//! back (`on_marked_up`), or the operator says so (`shutdown sessions server`).
//!
//! No request pays for this. Each thread has a list of its connections to servers, and changes it
//! only when one is opened or closed. An order goes to every thread, which shuts the sockets in
//! question down: whoever uses one finds that the server is gone, as if it had left by itself.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::{Rc, Weak};

use crate::errand;

/// Why the sessions of a server were ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// It has gone down, or into maintenance.
    Down,
    /// It is a backup server, and one that is not has come back.
    BetterIsUp,
    /// The operator has asked for it.
    Killed,
    /// It rested, and somebody needs a connection to a server that takes no more.
    Spared,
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
    /// Cuts it if it rests and another connection is to have its place. `None`: it does not rest;
    /// `Some(false)`: nobody waits for a place any more.
    fn spare(&self) -> Option<bool>;
}

thread_local! {
    /// The connections of this thread, by their addresses in memory.
    static OPEN: RefCell<HashMap<usize, Weak<dyn Cuttable>>> = RefCell::default();
}

fn address<T>(link: *const T) -> usize {
    link as *const () as usize
}

/// Puts a new connection on the list of this thread. It has to [`forget`] itself.
pub(crate) fn remember<T: Cuttable + 'static>(link: &Rc<T>) {
    let weak: Weak<dyn Cuttable> = Rc::<T>::downgrade(link);
    OPEN.with(|open| open.borrow_mut().insert(address(Rc::as_ptr(link)), weak));
    errand::take_part();
}

/// The connection is being dropped.
pub(crate) fn forget<T: Cuttable>(link: &T) {
    // Without a list there is nothing to remove: the thread is ending.
    let _ = OPEN.try_with(|open| open.borrow_mut().remove(&address(link)));
}

/// Has the threads cut as many connections to the server with this number as somebody waits for, of those
/// that rest.
pub(crate) fn spare(server: u64) {
    let here = move || {
        let links: Vec<Rc<dyn Cuttable>> = OPEN.with(|open| open.borrow().values().filter_map(Weak::upgrade).collect());
        links.iter().filter(|l| l.serves(server)).any(|l| l.spare() == Some(false))
    };
    // One of this thread is at hand.
    if !here() {
        errand::send(|| move || {
            here();
        });
    }
}

/// Has every thread cut its connections to the server with this number.
pub(crate) fn order(server: u64, why: Why) {
    errand::send(|| {
        move || {
            // Out of the list first: whoever loses a connection may close others.
            let links: Vec<Rc<dyn Cuttable>> = OPEN.with(|open| open.borrow().values().filter_map(Weak::upgrade).collect());
            links.iter().filter(|l| l.serves(server)).for_each(|l| l.cut(why));
        }
    });
}
