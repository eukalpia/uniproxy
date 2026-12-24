//! Stick tables as rules see them (configuration.txt 11.1). The tables live in the HTTP layer,
//! which implements [`StickTables`]. This module only names what a rule asks for, so that
//! `uniproxy-acl` does not depend on `uniproxy-stick`.
//!
//! [`Found`] keeps three cases apart, as HAProxy's `stick_table.c` does:
//! - `Fail`: no tracked entry, no such table, or the table does not store the data. The fetch
//!   or converter fails.
//! - `Absent`: the table is there but has no entry for the key. Most fetches then give 0, and
//!   `table_expire` and `table_idle` give their default argument.
//! - `Value`: the value.

use crate::sample::Sample;
use crate::{conv, fetch};

/// Whether the first argument of the fetch or converter `name` is a stick table, and has to be
/// there: `src_conn_rate(per_ip)`.
pub fn takes_table(name: &str) -> bool {
    fetch::takes_table(name) || conv::takes_table(name)
}

/// A stick-table action of a rule (`track-sc*`, `sc-inc-gpc*`, `sc-set-gpt*`, `sc-add-gpc`).
#[derive(Debug, Clone, Copy)]
pub enum StickRequest<'a> {
    /// `track-sc<counter> <key> [table <t>]`. `status` is the response status when the rule runs
    /// after the response, which is when HAProxy counts 4xx and 5xx responses for it.
    Track { counter: u8, table: Option<&'a str>, key: &'a Sample<'a>, status: Option<u16> },
    /// `sc-inc-gpc(<index>,<counter>)`, and the legacy `sc-inc-gpc0/1`.
    IncGpc { counter: u8, index: u8 },
    /// `sc-add-gpc(<index>,<counter>) <value>`.
    AddGpc { counter: u8, index: u8, value: u32 },
    /// `sc-set-gpt(<index>,<counter>) <value>`.
    SetGpt { counter: u8, index: u8, value: u32 },
}

/// The entry a read or a change addresses.
#[derive(Debug, Clone, Copy)]
pub enum Entry<'a> {
    /// The entry that `track-sc<n>` tracks (`sc<n>_*`, `sc_*(<n>)`).
    Tracked(u8),
    /// The entry of a key, which is converted to the key type of the table (`src_*`, `table_*`,
    /// `in_table`). A key that cannot be converted has no entry.
    Key(&'a Sample<'a>),
}

/// What is read from an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Item<'a> {
    /// A stored data type by its configuration name (`conn_cnt`, `gpc0`, `gpc_rate`,
    /// `bytes_in_cnt`, `server_id`), at array element `index`.
    Data { name: &'a str, index: u32 },
    /// The key of the entry, in the key type of its table (`sc_key`).
    Key,
    /// The number of connections that track the entry (`trackers`).
    Trackers,
    /// Milliseconds until the entry expires (`table_expire`).
    Expire,
    /// Milliseconds since the entry was last used (`table_idle`).
    Idle,
    /// Whether the entry is in the table (`in_table`). Its value is a boolean.
    Present,
}

/// A change made to an entry. For `Entry::Key` the entry is created first when it is missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// Increments general purpose counter `index`; the value is the one HAProxy's fetch returns.
    IncGpc { index: u32 },
    /// Sets general purpose counter `index` to 0; the value is the previous one.
    ClrGpc { index: u32 },
    /// Adds one to `conn_cnt`; the value is the new one.
    UpdtConnCnt,
}

/// The result of a read or a change. See the module documentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// Nothing is tracked, the table does not exist, or the table does not store the data.
    Fail,
    /// The table has no entry for the key (or the entry could not be created).
    Absent,
    /// The value.
    Value(Sample<'static>),
}

/// The stick tables of a request.
pub trait StickTables {
    /// Applies a rule's action at once, so that later rules see it. Returns whether it took effect.
    fn act(&self, req: StickRequest<'_>) -> bool;
    /// Reads `item` of `entry`. `table` names the table; `None` means the table of the tracked
    /// entry. A tracked entry that is looked up in another table must have the key type and
    /// key length of that table, otherwise the result is `Fail`.
    fn read(&self, entry: Entry<'_>, table: Option<&str>, item: Item<'_>) -> Found;
    /// Changes `entry` as `change` says, creating it for `Entry::Key`.
    fn change(&self, entry: Entry<'_>, table: Option<&str>, change: Change) -> Found;
    /// Entries in use and free entries of the table (`table_cnt`, `table_avl`). `None` when
    /// there is no such table.
    fn usage(&self, table: Option<&str>) -> Option<(usize, usize)>;
}
