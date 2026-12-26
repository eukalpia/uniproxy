//! Variables that rules and health checks set and read (configuration.txt 2.8), by their full
//! names: `txn.id`, `sess.user`, `check.step`. Those of the scope `proc.` are of the whole process:
//! there is one table of them, and what a check has put in it a rule reads.
//!
//! [`Limits`] are those of `tune.vars.*`, and count as vars.c does: a variable takes [`ENTRY`] bytes, and a
//! text its length besides. What a transaction has counts for its session as well, and everything for
//! the process.

use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{PoisonError, RwLock};

use uniproxy_acl::sample::Sample;

use crate::edits::Edits;

/// What a variable takes without a text: the `struct var` of HAProxy.
const ENTRY: usize = 80;

/// The most bytes of a text that a variable keeps, as much as HAProxy has in a buffer.
pub(crate) const LONGEST: usize = 16 * 1024;

/// How many bytes the variables may take: all of them (`global` and `proc` are the same), those of a
/// session with its transactions, those of a transaction, of these `req.` and `res.`, and those of a
/// health check. 0: any number.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Limits {
    pub global: usize,
    pub proc: usize,
    pub sess: usize,
    pub txn: usize,
    pub reqres: usize,
    pub check: usize,
}

static LIMITS: [AtomicUsize; 6] = [const { AtomicUsize::new(0) }; 6];

/// `tune.vars.from-map.max`: the entries one `set-vars-from-map` processes.
static FROM_MAP_MAX: AtomicUsize = AtomicUsize::new(100);

/// Sets the entries that `set-vars-from-map` processes. Rules read it when they are parsed.
pub fn set_from_map_max(n: u32) {
    FROM_MAP_MAX.store(n as usize, Relaxed);
}

pub fn from_map_max() -> usize {
    FROM_MAP_MAX.load(Relaxed)
}

/// What the variables of all owners take, if there is a limit for that: threads would get into each
/// other's way here with every request.
static ALL: AtomicUsize = AtomicUsize::new(0);

/// Sets the limits. There must be no variables yet.
pub fn set_limits(limits: Limits) {
    let Limits { global, proc, sess, txn, reqres, check } = limits;
    LIMITS.iter().zip([global, proc, sess, txn, reqres, check]).for_each(|(limit, n)| limit.store(n, Relaxed));
}

fn limits() -> Limits {
    let [global, proc, sess, txn, reqres, check] = LIMITS.each_ref().map(|limit| limit.load(Relaxed));
    Limits { global, proc, sess, txn, reqres, check }
}

/// The variables of one owner: of a session, of a transaction, of a check, or of the process. There are
/// never more than the configuration names.
#[derive(Debug, Default)]
pub struct Vars {
    list: Vec<(String, Sample<'static>)>,
    /// What they take.
    size: usize,
    /// Those of the scopes `req.` and `res.` among them.
    reqres: usize,
    /// What the transactions of this session take.
    below: usize,
    /// Bytes this table has actually added to `ALL`, so `set_limits` changes cannot underflow `ALL`.
    counted_all: usize,
}

static PROCESS: RwLock<Vars> = RwLock::new(Vars {
    list: Vec::new(),
    size: 0,
    reqres: 0,
    below: 0,
    counted_all: 0,
});

fn of_process(name: &str) -> bool {
    name.starts_with("proc.")
}

/// The process-wide variable `name` (`proc.` names), as the runtime API reads it.
pub fn process_value(name: &str) -> Option<Sample<'static>> {
    PROCESS.read().unwrap_or_else(PoisonError::into_inner).own(name)
}

/// The most process-wide names the table holds. A name that a client may choose is a key of the
/// table, so the runtime API cannot add more than this.
pub const MAX_PROCESS_NAMES: usize = 256;

/// Sets or removes a process-wide variable from the runtime API. The caller cuts a text to the
/// size it allows. A new name beyond [`MAX_PROCESS_NAMES`] is refused.
pub fn set_process_value(name: &str, value: Option<Sample<'static>>) -> Result<(), &'static str> {
    put_process(name, value)
}

/// The one way into the process table, for the runtime API and for rules alike: a new name
/// beyond the limit is refused, and nothing changes.
fn put_process(name: &str, value: Option<Sample<'static>>) -> Result<(), &'static str> {
    let mut table = PROCESS.write().unwrap_or_else(PoisonError::into_inner);
    if value.is_some()
        && table.list.len() >= MAX_PROCESS_NAMES
        && !table.list.iter().any(|(n, _)| n == name)
    {
        return Err("Too many process-wide variables.");
    }
    table.put_own(name, value, None);
    Ok(())
}

impl Vars {
    /// A variable of these, or of the process.
    pub fn get(&self, name: &str) -> Option<Sample<'static>> {
        if of_process(name) {
            return process_value(name);
        }
        self.own(name)
    }

    /// Sets a variable of these, or of the process; `None` removes it. A text is cut to
    /// [`LONGEST`]: a rule that adds to a variable must not let clients fill the memory.
    pub fn put(&mut self, name: &str, value: Option<Sample<'static>>) {
        self.put_in(None, name, value);
    }

    /// The same for a transaction of `session`.
    pub fn put_in(&mut self, session: Option<&mut Vars>, name: &str, mut value: Option<Sample<'static>>) {
        if let Some(Sample::Str(text) | Sample::Bin(text)) = &mut value
            && text.len() > LONGEST
        {
            text.to_mut().truncate(LONGEST);
        }
        if of_process(name) {
            // As for a variable that finds no room: it does not come into being.
            let _ = put_process(name, value);
            return;
        }
        self.put_own(name, value, session);
    }

    /// Keeps all that an evaluation of rules has set.
    pub fn keep(&mut self, edits: &Edits) {
        for (name, value) in edits.vars() {
            self.put(name, value.cloned());
        }
    }

    /// A transaction of this session has ended.
    pub fn forget(&mut self, transaction: &Vars) {
        self.below = self.below.saturating_sub(transaction.size);
    }

    fn own(&self, name: &str) -> Option<Sample<'static>> {
        self.list.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone())
    }

    /// As HAProxy does it: a variable for which there is no room does not come into being, and one whose
    /// text finds none is `false`.
    fn put_own(&mut self, name: &str, value: Option<Sample<'static>>, mut session: Option<&mut Vars>) {
        let mut at = self.list.iter().position(|(n, _)| n == name);
        if let Some(i) = at {
            let text = text_of(&self.list[i].1);
            self.release(name, text, session.as_deref_mut());
        }
        let Some(mut value) = value else {
            if let Some(i) = at {
                self.list.swap_remove(i);
                self.release(name, ENTRY, session);
            }
            return;
        };
        if at.is_none() && self.reserve(name, ENTRY, session.as_deref_mut()) {
            self.list.push((name.to_owned(), Sample::Bool(false)));
            at = Some(self.list.len() - 1);
        }
        let Some(i) = at else { return };
        if !self.reserve(name, text_of(&value), session) {
            value = Sample::Bool(false);
        }
        self.list[i].1 = value;
    }

    /// Takes `n` bytes more for the variable `name`, if no limit is against it.
    fn reserve(&mut self, name: &str, n: usize, session: Option<&mut Vars>) -> bool {
        let most = limits();
        let fits = |limit: usize, taken: usize| limit == 0 || taken.saturating_add(n) <= limit;
        let (reqres, txn) = (is_reqres(name), is_reqres(name) || name.starts_with("txn."));
        // Without one these are those of a session: what they have of the other scopes is its as well.
        let of_session = session.as_deref().or((txn || name.starts_with("sess.")).then_some(self));
        if reqres && !fits(most.reqres, self.reqres)
            || txn && !fits(most.txn, self.size)
            || name.starts_with("check.") && !fits(most.check, self.size)
            || of_session.is_some_and(|s| !fits(most.sess, s.size.saturating_add(s.below)))
        {
            return false;
        }
        if counts_all(&most) {
            let ok = ALL
                .try_update(Relaxed, Relaxed, |all| {
                    let next = all.checked_add(n)?;
                    (fits(most.global, all) && fits(most.proc, all)).then_some(next)
                })
                .is_ok();
            if !ok {
                return false;
            }
            self.counted_all += n;
        }
        self.size += n;
        self.reqres += if reqres { n } else { 0 };
        if let Some(session) = session {
            session.below += n;
        }
        true
    }

    /// Gives `n` bytes of the variable `name` back.
    fn release(&mut self, name: &str, n: usize, session: Option<&mut Vars>) {
        self.size = self.size.saturating_sub(n);
        if is_reqres(name) {
            self.reqres = self.reqres.saturating_sub(n);
        }
        if let Some(session) = session {
            session.below = session.below.saturating_sub(n);
        }
        let drop_all = n.min(self.counted_all);
        if drop_all > 0 {
            self.counted_all -= drop_all;
            ALL.fetch_sub(drop_all, Relaxed);
        }
    }
}

impl Drop for Vars {
    fn drop(&mut self) {
        if self.counted_all > 0 {
            ALL.fetch_sub(self.counted_all, Relaxed);
        }
    }
}

fn counts_all(limits: &Limits) -> bool {
    limits.global > 0 || limits.proc > 0
}

fn is_reqres(name: &str) -> bool {
    name.starts_with("req.") || name.starts_with("res.")
}

/// The length of a text. Other values take nothing besides the variable.
fn text_of(value: &Sample<'_>) -> usize {
    match value {
        Sample::Str(text) | Sample::Bin(text) => text.len(),
        Sample::Bool(_) | Sample::Int(_) | Sample::Ip(_) => 0,
    }
}

pub use uniproxy_acl::var_cond::VarCond;
