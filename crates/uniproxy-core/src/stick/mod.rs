//! Stick tables for every listener: the tables of the configuration, and what a connection or
//! an HTTP request tracks in them. Protocol-neutral; HTTP keeps the server persistence (`stick:`
//! lines of a route) to itself.

pub mod build;
pub mod rules;
pub mod count;
pub mod key;
pub mod state;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use uniproxy_stick::StickTable;

pub use build::build_tables;
pub use state::StickState;

/// The tables of the process by name. Built once, shared by every listener and `peers`.
pub type Tables = HashMap<String, Arc<StickTable>>;

/// The tables of the process, and the instant their clock starts. One set for every listener.
#[derive(Clone)]
pub struct Shared {
    pub tables: Arc<Tables>,
    pub epoch: Instant,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared").field("tables", &self.tables.len()).finish_non_exhaustive()
    }
}
