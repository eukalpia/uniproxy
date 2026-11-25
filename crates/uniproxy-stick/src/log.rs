//! Update log for peers: local changes in id order, each key once under its latest id.
//!
//! The log references entries and never copies them. A record is a `Weak` to the row, so a
//! log entry does not keep an evicted row alive. The table also removes a row's record
//! when the row leaves its shard, so the log never holds more records than the table has
//! entries (bounded by `size`).

use std::collections::BTreeMap;
use std::sync::Weak;

use crate::stick::Row;

/// Id-ordered records of local changes.
#[derive(Default)]
pub(crate) struct UpdateLog {
    /// Update id to the row that changed under it.
    pub(crate) entries: BTreeMap<u64, Weak<Row>>,
}
