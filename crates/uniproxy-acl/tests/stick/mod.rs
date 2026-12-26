//! An in-memory stick table set for the stick fetch and converter tests. It follows the contract
//! of `uniproxy_acl::stick::StickTables`: the outcomes are the ones the trait documents, not
//! HAProxy's storage.
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use uniproxy_acl::ctx::{StickHandle, TestCtx};
use uniproxy_acl::sample::Sample;
use uniproxy_acl::stick::{Change, Entry, Found, Item, StickRequest, StickTables};

/// One table: the key kind (`str` or `ip`), the data it stores, and its size.
pub struct Table {
    pub string_keys: bool,
    pub stored: Vec<&'static str>,
    pub size: usize,
    pub rows: HashMap<String, Row>,
}

/// One entry's values. Counters that are not stored by the table are never read.
#[derive(Default, Clone)]
pub struct Row {
    pub values: HashMap<&'static str, i64>,
    pub conn_cur: i64,
    pub expire_left: i64,
    pub idle: i64,
}

#[derive(Default)]
pub struct State {
    pub tables: HashMap<String, Table>,
    /// The entry of each `track-sc<n>`: (table, key).
    pub tracked: [Option<(String, String)>; 3],
}

/// The tables, shared with the context through [`StickHandle`].
#[derive(Clone, Default)]
pub struct Fake(pub Arc<Mutex<State>>);

impl Fake {
    pub fn with_table(self, name: &str, string_keys: bool, stored: &[&'static str], size: usize) -> Self {
        let table = Table { string_keys, stored: stored.to_vec(), size, rows: HashMap::new() };
        self.0.lock().unwrap().tables.insert(name.to_string(), table);
        self
    }

    /// Puts `key` into `table` with the given values, as a `track` or an earlier request would.
    pub fn put(&self, table: &str, key: &str, values: &[(&'static str, i64)]) {
        let mut st = self.0.lock().unwrap();
        let row = Row { values: values.iter().copied().collect(), ..Row::default() };
        st.tables.get_mut(table).expect("table").rows.insert(key.to_string(), row);
    }

    /// Makes `counter` track `key` of `table`.
    pub fn track(&self, counter: usize, table: &str, key: &str) {
        self.0.lock().unwrap().tracked[counter] = Some((table.to_string(), key.to_string()));
    }

    /// A context with these tables, from 192.0.2.1 unless `src` is given.
    pub fn ctx(&self) -> TestCtx {
        TestCtx { stick: Some(StickHandle(Arc::new(self.clone()))), ..TestCtx::get("/") }
    }
}

/// The key text of a sample, as the table stores it.
fn key_text(s: &Sample<'_>) -> Option<String> {
    match s {
        Sample::Str(b) => Some(String::from_utf8_lossy(b).into_owned()),
        Sample::Ip(ip) => Some(ip.to_string()),
        Sample::Int(i) => Some(i.to_string()),
        _ => None,
    }
}

/// A key the table accepts: strings in string tables, addresses in ip tables.
fn key_for(table: &Table, s: &Sample<'_>) -> Option<String> {
    match (table.string_keys, s) {
        (true, Sample::Str(_)) => key_text(s),
        (false, Sample::Ip(IpAddr::V4(_) | IpAddr::V6(_))) => key_text(s),
        (false, Sample::Str(b)) => {
            let text = std::str::from_utf8(b).ok()?;
            text.parse::<IpAddr>().ok().map(|ip| ip.to_string())
        }
        _ => None,
    }
}

impl StickTables for Fake {
    fn act(&self, req: StickRequest<'_>) -> bool {
        match req {
            StickRequest::Track { counter, table, key, .. } => {
                let mut st = self.0.lock().unwrap();
                let name = table.unwrap_or("").to_string();
                let Some(t) = st.tables.get(&name) else { return false };
                let Some(k) = key_for(t, key) else { return false };
                st.tracked[usize::from(counter)] = Some((name, k));
                true
            }
            _ => false,
        }
    }

    fn read(&self, entry: Entry<'_>, table: Option<&str>, item: Item<'_>) -> Found {
        let st = self.0.lock().unwrap();
        let (name, key) = match entry {
            Entry::Tracked(n) => match st.tracked.get(usize::from(n)) {
                Some(Some(t)) => t.clone(),
                _ => return Found::Fail,
            },
            Entry::Key(s) => {
                let name = table.unwrap_or("").to_string();
                let Some(t) = st.tables.get(&name) else { return Found::Fail };
                match key_for(t, s) {
                    Some(k) => (name, k),
                    None => return Found::Absent,
                }
            }
        };
        let Some(t) = st.tables.get(&name) else { return Found::Fail };
        if let Entry::Tracked(_) = entry {
            // A tracked key looked up in another table must have the same key kind.
            if table.is_some_and(|n| n != name) {
                let other = st.tables.get(table.unwrap_or_default());
                match other {
                    Some(o) if o.string_keys == t.string_keys => {}
                    _ => return Found::Fail,
                }
            }
        }
        let target = table.filter(|n| *n != name).unwrap_or(&name);
        let Some(t) = st.tables.get(target) else { return Found::Fail };
        let Some(row) = t.rows.get(&key) else { return Found::Absent };
        read_row(t, row, &key, item)
    }

    fn change(&self, entry: Entry<'_>, table: Option<&str>, change: Change) -> Found {
        let mut st = self.0.lock().unwrap();
        let (name, key) = match entry {
            Entry::Tracked(n) => match st.tracked.get(usize::from(n)) {
                Some(Some(t)) => t.clone(),
                _ => return Found::Fail,
            },
            Entry::Key(s) => {
                let name = table.unwrap_or("").to_string();
                let Some(t) = st.tables.get(&name) else { return Found::Fail };
                match key_for(t, s) {
                    Some(k) => (name, k),
                    None => return Found::Absent,
                }
            }
        };
        let Some(t) = st.tables.get_mut(&name) else { return Found::Fail };
        if !t.rows.contains_key(&key) {
            if t.rows.len() >= t.size {
                return Found::Absent;
            }
            t.rows.insert(key.clone(), Row::default());
        }
        let stored = t.stored.clone();
        let row = t.rows.get_mut(&key).expect("row");
        let counter = |name: &'static str| stored.contains(&name).then_some(name);
        match change {
            Change::IncGpc { index } => {
                let Some(n) = counter(if index == 0 { "gpc0" } else { "gpc1" }) else { return Found::Value(Sample::Int(0)) };
                let v = row.values.entry(n).or_insert(0);
                *v += 1;
                Found::Value(Sample::Int(*v))
            }
            Change::ClrGpc { index } => {
                let Some(n) = counter(if index == 0 { "gpc0" } else { "gpc1" }) else { return Found::Fail };
                let old = row.values.insert(n, 0).unwrap_or(0);
                Found::Value(Sample::Int(old))
            }
            Change::UpdtConnCnt => {
                let Some(n) = counter("conn_cnt") else { return Found::Fail };
                let v = row.values.entry(n).or_insert(0);
                *v += 1;
                Found::Value(Sample::Int(*v))
            }
        }
    }

    fn usage(&self, table: Option<&str>) -> Option<(usize, usize)> {
        let st = self.0.lock().unwrap();
        let t = st.tables.get(table?)?;
        Some((t.rows.len(), t.size.saturating_sub(t.rows.len())))
    }
}

/// The value of `item` in a row, or `Fail` for data the table does not store.
fn read_row(t: &Table, row: &Row, key: &str, item: Item<'_>) -> Found {
    match item {
        Item::Data { name, index } => {
            let stored = t.stored.contains(&name);
            let array = matches!(name, "gpc" | "gpt" | "gpc_rate");
            if !stored || (array && index >= 2) {
                return Found::Fail;
            }
            Found::Value(Sample::Int(row.values.get(name).copied().unwrap_or(0)))
        }
        Item::Key if t.string_keys => Found::Value(Sample::Str(std::borrow::Cow::Owned(key.as_bytes().to_vec()))),
        Item::Key => key.parse::<IpAddr>().map_or(Found::Fail, |ip| Found::Value(Sample::Ip(ip))),
        Item::Trackers => Found::Value(Sample::Int(row.conn_cur)),
        Item::Expire => Found::Value(Sample::Int(row.expire_left)),
        Item::Idle => Found::Value(Sample::Int(row.idle)),
        Item::Present => Found::Value(Sample::Bool(true)),
    }
}
