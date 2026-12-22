//! Stick tables in HTTP rules: `track-sc*`, `sc-inc-gpc*`, `sc-set-gpt*`, `sc-add-gpc`, and the
//! `sc*_*`, `src_*` and `table_*` reads. Tables are shared by all threads. A request's tracked
//! entries live in its [`StickState`] and are released (conn_cur) when the request ends.

mod build;
mod count;
mod key;
mod state;

use std::collections::HashMap;
use std::sync::Arc;

use uniproxy_stick::StickTable;

pub(crate) use build::build_tables;
pub(crate) use state::StickState;

pub(crate) type Tables = HashMap<String, Arc<StickTable>>;
