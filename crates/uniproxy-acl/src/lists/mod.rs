//! Lists that can change while they are used: the files of `acl … -f`, and maps.
//!
//! A list has a name, which is the name of its file, or starts with `virt@` when there is no
//! file. Everything that uses one name uses one list: ACLs with any matching method, `map`
//! converters, the rules `add-acl`, `set-map` and so on, and the runtime API. A change is seen
//! by the next request on every thread. The file is only read, and only at the start.
//!
//! Looking something up costs the same however long the list is, for the methods `str`, `bin`,
//! `int`, `ip`, `beg` and `end` (see `index`), and threads do not wait for each other
//! (see `uniproxy_io::ManyReaders`).

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

mod content;
mod file;
mod index;
mod list;
#[cfg(test)]
mod tests;

use crate::conv::TokenKeys;
use crate::mmdb::Database;

pub use content::{Entry, EntryId};
pub use file::Columns;
pub use index::{Probe, Way};
pub use list::{Change, List, Page};

/// All lists of a configuration, in the order in which they were first named.
#[derive(Debug, Default)]
pub struct Lists {
    all: Mutex<Vec<Arc<List>>>,
    /// Names that rules change.
    wanted: Mutex<Vec<String>>,
    /// The databases that `mmdb` reads, by their names. No rule changes them.
    databases: Mutex<Vec<(String, Arc<Database>)>>,
    /// What tokens are checked with. No rule changes them.
    token_keys: TokenKeys,
}

/// A list that a rule changes. What reads the list may stand after the rule in the
/// configuration, so it is looked up when the rule is first used.
#[derive(Debug, Clone)]
pub struct Wanted {
    lists: Arc<Lists>,
    name: String,
    found: OnceLock<Arc<List>>,
}

impl Wanted {
    pub fn get(&self) -> Option<&Arc<List>> {
        if self.found.get().is_none() {
            let _ = self.found.set(self.lists.get(&self.name)?);
        }
        self.found.get()
    }
}

/// The name without what only says how the file is read, and whether it may be missing.
fn plain(name: &str) -> (&str, bool) {
    match name.strip_prefix("opt@") {
        Some(rest) => (rest, true),
        None => (name.strip_prefix("file@").unwrap_or(name), false),
    }
}

impl Lists {
    fn all_mut(&self) -> MutexGuard<'_, Vec<Arc<List>>> {
        self.all.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// For a rule that changes the list `name`.
    pub fn wanted(self: &Arc<Self>, name: &str) -> Wanted {
        self.wanted.lock().unwrap_or_else(PoisonError::into_inner).push(plain(name).0.to_owned());
        Wanted { lists: self.clone(), name: name.to_owned(), found: OnceLock::new() }
    }

    /// Lists that rules change, and that no ACL and no map reads: a misspelt name. To be asked
    /// when the whole configuration has been compiled.
    pub fn unread(&self) -> Vec<String> {
        let mut names = self.wanted.lock().unwrap_or_else(PoisonError::into_inner).clone();
        names.retain(|n| self.get(n).is_none());
        names.sort();
        names.dedup();
        names
    }

    /// The certificates and public keys for tokens.
    pub fn token_keys(&self) -> &TokenKeys {
        &self.token_keys
    }

    pub fn all(&self) -> Vec<Arc<List>> {
        self.all_mut().clone()
    }

    /// A list by its name, or by its number (`#0` is the first one).
    pub fn get(&self, name: &str) -> Option<Arc<List>> {
        let all = self.all_mut();
        match name.strip_prefix('#') {
            Some(n) => all.get(n.parse::<usize>().ok()?).cloned(),
            None => all.iter().find(|l| l.name() == plain(name).0).cloned(),
        }
    }

    /// The MaxMind database `name`, which is read when it is named for the first time, as a list is.
    pub(crate) fn database(&self, name: &str, dir: Option<&Path>, no_file_reads: bool) -> Result<Arc<Database>, String> {
        let mut all = self.databases.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, database)) = all.iter().find(|(n, _)| n == name) {
            return Ok(database.clone());
        }
        if no_file_reads {
            return Err(format!("reading '{name}' from disk is not allowed here"));
        }
        let bytes = file::read(&dir.map_or_else(|| name.into(), |dir| dir.join(name)), false)?;
        let database = Arc::new(Database::new(bytes).map_err(|e| format!("'{name}' {e}"))?);
        all.push((name.to_owned(), database.clone()));
        Ok(database)
    }

    /// The list `name`, which is read from its file when it is named for the first time. A
    /// relative path starts at `dir`. When `no_file_reads` is set, only already-loaded lists and
    /// `virt@` lists are returned; opening a new file from disk is refused.
    pub(crate) fn open(&self, name: &str, dir: Option<&Path>, columns: Columns, no_file_reads: bool) -> Result<Arc<List>, String> {
        let (path, optional) = plain(name);
        if path.is_empty() {
            return Err("the name of the list is empty".into());
        }
        let mut all = self.all_mut();
        if let Some(l) = all.iter().find(|l| l.name() == path) {
            return match (l.columns(), columns) {
                (a, b) if a == b => Ok(l.clone()),
                (Columns::Key, _) => Err(format!("'{path}' is used as a list without values and cannot be a map as well")),
                (Columns::KeyAndValue, _) => {
                    Err(format!("'{path}' is used as a map: an ACL that takes its keys needs -M in front of -f"))
                }
            };
        }
        // An explicit `file@` allows a file whose name starts with `virt@`.
        let text = if path.starts_with("virt@") && !name.starts_with("file@") {
            Vec::new()
        } else if no_file_reads {
            return Err(format!("reading '{path}' from disk is not allowed here"));
        } else {
            let path = Path::new(path);
            file::read(&dir.map_or_else(|| path.to_path_buf(), |d| d.join(path)), optional)?
        };
        let list = List::load(path, columns, &text).map_err(|e| format!("'{path}' {e}"))?;
        let list = Arc::new(list);
        all.push(list.clone());
        Ok(list)
    }
}
