//! Variables that rules and health checks set and read (configuration.txt 2.8), by their full
//! names: `txn.id`, `sess.user`, `check.step`. Those of the scope `proc.` are of the whole process:
//! there is one table of them, and what a check has put in it a rule reads.

use std::sync::{PoisonError, RwLock};

use uniproxy_acl::sample::Sample;

use crate::edits::Edits;

/// The variables of one owner. There are never more than the configuration names.
#[derive(Clone, Debug, Default)]
pub struct Vars(Vec<(String, Sample<'static>)>);

/// The most bytes of a text that a variable keeps, as much as HAProxy has in a buffer.
const LONGEST: usize = 16 * 1024;

static PROCESS: RwLock<Vars> = RwLock::new(Vars(Vec::new()));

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
    let mut table = PROCESS.write().unwrap_or_else(PoisonError::into_inner);
    if table.0.len() >= MAX_PROCESS_NAMES && !table.0.iter().any(|(n, _)| n == name) {
        return Err("Too many process-wide variables.");
    }
    table.put_own(name, value);
    Ok(())
}

impl Vars {
    /// A variable of these, or of the process.
    pub fn get(&self, name: &str) -> Option<Sample<'static>> {
        if of_process(name) {
            return PROCESS.read().unwrap_or_else(PoisonError::into_inner).own(name);
        }
        self.own(name)
    }

    /// Sets a variable of these, or of the process; `None` removes it. A text is cut to
    /// [`LONGEST`]: a rule that adds to a variable must not let clients fill the memory.
    pub fn put(&mut self, name: &str, mut value: Option<Sample<'static>>) {
        if let Some(Sample::Str(text) | Sample::Bin(text)) = &mut value
            && text.len() > LONGEST
        {
            text.to_mut().truncate(LONGEST);
        }
        if of_process(name) {
            return PROCESS.write().unwrap_or_else(PoisonError::into_inner).put_own(name, value);
        }
        self.put_own(name, value);
    }

    /// Keeps all that an evaluation of rules has set.
    pub fn keep(&mut self, edits: &Edits) {
        for (name, value) in edits.vars() {
            self.put(name, value.cloned());
        }
    }

    fn own(&self, name: &str) -> Option<Sample<'static>> {
        self.0.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone())
    }

    fn put_own(&mut self, name: &str, value: Option<Sample<'static>>) {
        let at = self.0.iter().position(|(n, _)| n == name);
        match (at, value) {
            (Some(i), Some(v)) => self.0[i].1 = v,
            (Some(i), None) => {
                self.0.swap_remove(i);
            }
            (None, Some(v)) => self.0.push((name.to_owned(), v)),
            (None, None) => {}
        }
    }
}

pub use uniproxy_acl::var_cond::VarCond;
