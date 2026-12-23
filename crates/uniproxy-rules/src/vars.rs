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

/// A condition of `set-var(<name>,<cond>...)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarCond {
    Exists,
    NotExists,
    Empty,
    NotEmpty,
    Set,
    NotSet,
    Gt,
    Lt,
}

impl VarCond {
    /// By its name in the configuration.
    pub fn named(name: &str) -> Option<VarCond> {
        Some(match name {
            "ifexists" => VarCond::Exists,
            "ifnotexists" => VarCond::NotExists,
            "ifempty" => VarCond::Empty,
            "ifnotempty" => VarCond::NotEmpty,
            "ifset" => VarCond::Set,
            "ifnotset" => VarCond::NotSet,
            "ifgt" => VarCond::Gt,
            "iflt" => VarCond::Lt,
            _ => return None,
        })
    }

    /// Whether the variable `name`, which is `current` now, may become `new`. `existed`: it has
    /// been set before, though it may be unset since. Those of the process exist from the start.
    pub fn holds(self, name: &str, existed: bool, current: Option<&Sample<'_>>, new: &Sample<'_>) -> bool {
        let existed = existed || current.is_some() || of_process(name);
        // Only numbers are greater or less; the condition says nothing of anything else.
        let numbers = match (current, new) {
            (Some(Sample::Int(current)), Sample::Int(new)) => Some((*current, *new)),
            _ => None,
        };
        // A number, an address, yes or no are never empty.
        let empty = matches!(new, Sample::Str(b) | Sample::Bin(b) if b.is_empty());
        match self {
            VarCond::Exists => existed,
            VarCond::NotExists => !existed,
            VarCond::Set => current.is_some(),
            VarCond::NotSet => current.is_none(),
            VarCond::Empty => empty,
            VarCond::NotEmpty => !empty,
            VarCond::Gt => numbers.is_none_or(|(current, new)| current > new),
            VarCond::Lt => numbers.is_none_or(|(current, new)| current < new),
        }
    }
}
