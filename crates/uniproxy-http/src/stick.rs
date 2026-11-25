//! Stick tables in HTTP rules: `track-sc*`, `sc-inc-gpc*`, `sc-set-gpt*`, `sc-add-gpc` and the
//! `sc*_*` fetches. Tables are shared by all threads; a request's tracked entries live in its
//! [`StickState`] and are released (conn_cur) when the request ends.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;

use uniproxy_acl::ctx::StickRequest;
use uniproxy_acl::sample::Sample;
use uniproxy_stick::{DataType, Key, KeyType, StickTable, TableSchema, TrackGuard};

pub(crate) type Tables = HashMap<String, Arc<StickTable>>;

/// Builds the tables of the config; errors name the file and line.
pub(crate) fn build_tables(config: &uniproxy_config::Config, threads: usize, errors: &mut Vec<String>) -> Tables {
    let mut out = Tables::new();
    for t in &config.stick_tables {
        let at = format!("{}:{}: stick_tables.{}", t.file, t.line, t.name);
        let key_type = match t.key_type.as_str() {
            "ip" => KeyType::Ip,
            "ipv6" => KeyType::Ipv6,
            "integer" => KeyType::Integer,
            "string" => KeyType::String,
            "binary" => KeyType::Binary,
            other => {
                errors.push(format!("{at}: type \"{other}\" (ip, ipv6, integer, string, binary)"));
                continue;
            }
        };
        let key_len = match key_type {
            KeyType::String | KeyType::Binary => t.len.unwrap_or(32) as usize,
            _ => 0,
        };
        let mut data = Vec::new();
        let mut gpc_rate_len = 0;
        let mut ok = true;
        for item in &t.store {
            match store_item(item) {
                Ok((ty, arg, extra)) => {
                    if let Some(n) = extra {
                        gpc_rate_len = n;
                    }
                    data.push((ty, arg));
                }
                Err(e) => {
                    errors.push(format!("{at}: store \"{item}\": {e}"));
                    ok = false;
                }
            }
        }
        if !ok {
            continue;
        }
        let schema = TableSchema {
            name: t.name.clone(),
            key_type,
            key_len,
            size: t.size as usize,
            expire: t.expire,
            nopurge: false,
            peers: false,
            data,
            gpc_rate_len,
        };
        match StickTable::new(schema, threads.max(1)) {
            Ok(table) => {
                out.insert(t.name.clone(), Arc::new(table));
            }
            Err(e) => errors.push(format!("{at}: {e}")),
        }
    }
    out
}

/// `http_req_rate(10s)`, `gpc(3)`, `gpc_rate(2,10s)`, `conn_cur`: (type, schema argument,
/// gpc_rate element count).
fn store_item(item: &str) -> Result<(DataType, Option<u32>, Option<u32>), String> {
    let (name, args) = match item.split_once('(') {
        Some((n, rest)) => (n.trim(), Some(rest.strip_suffix(')').ok_or("missing ')'")?)),
        None => (item.trim(), None),
    };
    let ty = DataType::from_name(name).ok_or_else(|| format!("unknown data type \"{name}\""))?;
    let ms = |s: &str| -> Result<u32, String> {
        let d = uniproxy_config::value::parse_duration(s.trim()).map_err(|e| e.message)?;
        u32::try_from(d.as_millis()).map_err(|_| "period too long".to_string())
    };
    let count = |s: &str| s.trim().parse::<u32>().map_err(|_| format!("\"{s}\" is not a count"));
    Ok(match (ty, args) {
        (DataType::GpcRate, Some(a)) => {
            let (n, period) = a.split_once(',').ok_or("gpc_rate(<count>,<period>)")?;
            (ty, Some(ms(period)?), Some(count(n)?))
        }
        (t, Some(a)) if t.is_array() => (t, Some(count(a)?), None),
        (t, Some(a)) if t.is_rate() => (t, Some(ms(a)?), None),
        (t, None) if t.is_rate() || t.is_array() => return Err("needs an argument".into()),
        (t, None) => (t, None, None),
        (_, Some(_)) => return Err("takes no argument".into()),
    })
}

/// One tracked counter: the table and the held entry.
type Slot = Option<(Arc<StickTable>, TrackGuard)>;

/// The entries one request tracks (`sc0`..`sc2`).
pub(crate) struct StickState<'a> {
    pub tables: &'a Tables,
    pub now_ms: u64,
    slots: RefCell<[Slot; 3]>,
}

impl<'a> StickState<'a> {
    pub(crate) fn new(tables: &'a Tables, now_ms: u64) -> Self {
        StickState { tables, now_ms, slots: RefCell::new([None, None, None]) }
    }

    /// Takes the tracked entries, to keep until the request ends.
    pub(crate) fn take_trackers(&self) -> Vec<TrackGuard> {
        self.slots.borrow_mut().iter_mut().filter_map(Option::take).map(|(_, g)| g).collect()
    }

    fn table(&self, name: Option<&str>) -> Option<&Arc<StickTable>> {
        match name {
            Some(n) => self.tables.get(n),
            // No `table`: the only table, when there is exactly one.
            None if self.tables.len() == 1 => self.tables.values().next(),
            None => None,
        }
    }

    pub(crate) fn apply(&self, req: StickRequest<'_>) -> bool {
        let now = self.now_ms;
        match req {
            StickRequest::Track { counter, table, key } => {
                let i = usize::from(counter);
                if i >= 3 || self.slots.borrow()[i].is_some() {
                    return false; // HAProxy: an already tracked counter is left alone
                }
                let Some(t) = self.table(table) else { return false };
                let Some(guard) = key_of(t.schema().key_type, key).and_then(|k| t.track(&k, now).ok()) else {
                    return false;
                };
                guard.on_http_req(now);
                self.slots.borrow_mut()[i] = Some((t.clone(), guard));
                true
            }
            StickRequest::IncGpc { counter, index } => {
                self.with(counter, |g| g.inc_gpc(u32::from(index), now).is_some())
            }
            StickRequest::AddGpc { counter, index, value } => self.with(counter, |g| {
                (0..value).all(|_| g.inc_gpc(u32::from(index), now).is_some())
            }),
            StickRequest::SetGpt { counter, index, value } => {
                self.with(counter, |g| g.set_gpt(u32::from(index), value, now))
            }
        }
    }

    fn with(&self, counter: u8, f: impl FnOnce(&TrackGuard) -> bool) -> bool {
        let slots = self.slots.borrow();
        match slots.get(usize::from(counter)).and_then(Option::as_ref) {
            Some((_, g)) => f(g),
            None => false,
        }
    }

    pub(crate) fn value(&self, counter: u8, name: &str, table: Option<&str>) -> Option<i64> {
        let slots = self.slots.borrow();
        let (own, g) = slots.get(usize::from(counter))?.as_ref()?;
        let v = match table {
            // The tracked key, looked up in another table.
            Some(t) if self.tables.get(t).is_some_and(|x| !Arc::ptr_eq(x, own)) => {
                let other = self.tables.get(t)?;
                let key = g.key().to_vec();
                let k = match other.schema().key_type {
                    KeyType::String => Key::Str(&key),
                    KeyType::Binary => Key::Bin(&key),
                    _ => return None,
                };
                other.lookup(&k).ok()??.get_by_name(name, self.now_ms)?
            }
            _ => g.get_by_name(name, self.now_ms)?,
        };
        i64::try_from(v.as_i128()).ok()
    }
}

/// A sample as a key for a table of `kind`.
fn key_of<'s>(kind: KeyType, s: &'s Sample<'_>) -> Option<Key<'s>> {
    Some(match (kind, s) {
        (KeyType::Ip | KeyType::Ipv6, Sample::Ip(ip)) => Key::Ip(*ip),
        (KeyType::Ip | KeyType::Ipv6, Sample::Str(t)) => Key::Ip(std::str::from_utf8(t).ok()?.parse().ok()?),
        (KeyType::Integer, Sample::Int(i)) => Key::Int(i32::try_from(*i).ok()?),
        (KeyType::String, Sample::Str(t)) => Key::Str(t),
        (KeyType::String, Sample::Bin(t)) => Key::Str(t),
        (KeyType::Binary, Sample::Bin(t) | Sample::Str(t)) => Key::Bin(t),
        _ => return None,
    })
}

/// What a response adds to the tracked entries: 4xx → http_err, 5xx → http_fail, bytes out.
pub(crate) fn on_response(trackers: &[TrackGuard], status: u16, bytes_out: u64, now_ms: u64) {
    for g in trackers {
        match status {
            400..=499 => g.on_http_err(now_ms),
            500..=599 => g.on_http_fail(now_ms),
            _ => {}
        }
        if bytes_out > 0 {
            g.on_bytes_out(now_ms, bytes_out);
        }
    }
}
