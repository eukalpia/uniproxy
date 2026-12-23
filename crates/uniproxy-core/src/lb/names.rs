//! What the servers of a pool are called: in the log, the statistics, the runtime API and the
//! rules.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::{Pool, Server, ServerSpec};

/// Makes names of what the configuration calls the servers of a pool. The first one of a name
/// keeps it, the others get `<name>_2`, `<name>_3` and so on.
pub fn names(wanted: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut taken = HashSet::new();
    let mut count = HashMap::<String, usize>::new();
    let one = |name: String| {
        let n = count.entry(name.clone()).or_insert(0);
        loop {
            *n += 1;
            let numbered = if *n == 1 { name.clone() } else { format!("{name}_{n}") };
            if taken.insert(numbered.clone()) {
                return numbered;
            }
        }
    };
    wanted.into_iter().map(one).collect()
}

impl ServerSpec {
    /// What the configuration calls it: by its `name`, or by its address.
    pub fn wanted_name(&self) -> String {
        self.name.as_ref().unwrap_or(&self.addrs.name).clone()
    }
}

impl Pool {
    /// The server of that name.
    pub fn server_named(&self, name: &str) -> Option<Arc<Server>> {
        self.servers().iter().find(|s| s.name() == name).cloned()
    }
}
