//! Stick tables in the runtime API.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Instant;

use uniproxy_api::{TableEntry, TableSummary, TableValue};
use uniproxy_rt as rt;
use uniproxy_stick::{DataType, Filter, Key, KeyType, StickEntry, StickError, Value};

/// One stick table of the config, with the clock its entries expire on.
pub(super) struct TableCtl {
    table: Arc<uniproxy_stick::StickTable>,
    epoch: Instant,
}

impl TableCtl {
    pub(super) fn new(table: &Arc<uniproxy_stick::StickTable>, epoch: Instant) -> Self {
        TableCtl { table: table.clone(), epoch }
    }

    /// Milliseconds on the clock the table's entries are tracked with (the request path's).
    fn now(&self) -> u64 {
        rt::now().saturating_duration_since(self.epoch).as_millis() as u64
    }

    /// `rate` and `gpc_rate` print their period (`http_req_rate(10000)`), as HAProxy does.
    fn period_of(&self, ty: DataType) -> Option<u32> {
        self.table.schema().data.iter().find(|(t, _)| *t == ty).and_then(|(_, arg)| *arg)
    }

    /// One stored value. Rates carry their period in the label (`http_req_rate(10000)`).
    fn value_of(&self, ty: DataType, idx: u32, value: Value, label: &str) -> TableValue {
        let label = match self.period_of(ty) {
            Some(p) if ty.is_rate() => format!("{label}({p})"),
            _ => label.to_string(),
        };
        TableValue { name: ty.name().to_string(), index: idx, label, value: value.as_i128() }
    }

    fn set_key(&self, owned: OwnedKey, data: &[(String, String)]) -> Result<(), String> {
        let schema = self.table.schema();
        // Check every pair before writing any, so a bad pair leaves the entry as it was.
        let mut writes = Vec::with_capacity(data.len());
        for (dt, text) in data {
            let (name, idx) = split_index(dt).ok_or("Unknown data type")?;
            let ty = DataType::from_name(name).ok_or("Unknown data type")?;
            if ty.is_rate() || ty.is_local() {
                return Err("Data type cannot be set".into());
            }
            let stored = schema.data.iter().any(|(t, _)| *t == ty);
            if !stored || ty == DataType::ServerKey {
                return Err("Data type not stored in this table".into());
            }
            let value = Value::parse(ty, text).ok_or("Require a valid integer value to store")?;
            self.table.check_set(ty, idx, &value).map_err(stick_error)?;
            writes.push((ty, idx, value));
        }
        let now = self.now();
        let entry = self.table.lookup_or_insert(&owned.as_key(), now).map_err(stick_error)?;
        for (ty, idx, value) in writes {
            entry.set(ty, idx, value, now).map_err(stick_error)?;
        }
        Ok(())
    }

    fn format_entry(&self, e: StickEntry, now: u64) -> TableEntry {
        let kt = self.table.schema().key_type;
        // HAProxy prints an entry's address first; that is not exposed here, so the
        // pointer is a stable identifier of the key instead.
        let mut h = DefaultHasher::new();
        e.key().hash(&mut h);
        let mut values: Vec<(DataType, u32, Value)> = e.snapshot(now);
        // HAProxy dumps data types in their id order, array elements in index order.
        values.sort_by_key(|(t, i, _)| (t.id(), *i));
        let data = values
            .into_iter()
            .map(|(t, idx, v)| {
                let label = if t.is_array() {
                    // `gpc3_rate` for `gpc_rate` element 3: the index goes after the prefix.
                    let name = t.name();
                    match name.split_once('_') {
                        Some((base, sfx)) => format!("{base}{idx}_{sfx}"),
                        None => format!("{name}{idx}"),
                    }
                } else {
                    t.name().to_string()
                };
                self.value_of(t, idx, v, &label)
            })
            .collect();
        TableEntry {
            ptr: format!("0x{:016x}", h.finish()),
            key: key_text(kt, e.key()),
            use_count: e.conn_cur(),
            expire_ms: e.expire_at().saturating_sub(now),
            data,
        }
    }
}

fn key_type_name(kt: KeyType) -> &'static str {
    match kt {
        KeyType::Ip => "ip",
        KeyType::Ipv6 => "ipv6",
        KeyType::Integer => "integer",
        KeyType::String => "string",
        KeyType::Binary => "binary",
    }
}

/// A key as `show table` prints it: an address, a decimal integer, the text of a string (escaped
/// like HAProxy's `dump_text`), or the hex of a binary key.
fn key_text(kt: KeyType, bytes: &[u8]) -> String {
    match kt {
        KeyType::Ip => bytes
            .get(..4)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(|b| Ipv4Addr::from(b).to_string())
            .unwrap_or_default(),
        KeyType::Ipv6 => bytes
            .get(..16)
            .and_then(|b| <[u8; 16]>::try_from(b).ok())
            .map(|b| Ipv6Addr::from(b).to_string())
            .unwrap_or_default(),
        KeyType::Integer => bytes
            .get(..4)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(|b| i32::from_be_bytes(b).to_string())
            .unwrap_or_default(),
        KeyType::String => {
            let mut out = String::new();
            for &c in bytes.iter().take_while(|&&c| c != 0) {
                match c {
                    b'\\' => out.push_str("\\\\"),
                    b' ' => out.push_str("\\ "),
                    b'=' => out.push_str("\\="),
                    c if c.is_ascii_graphic() => out.push(c as char),
                    c => out.push_str(&format!("\\x{c:02x}")),
                }
            }
            out
        }
        KeyType::Binary => bytes.iter().map(|b| format!("{b:02x}")).collect(),
    }
}

/// A key typed on the command line, before it is normalised by the table.
enum OwnedKey {
    Ip(IpAddr),
    Int(i32),
    Str(Vec<u8>),
    Bin(Vec<u8>),
}

impl OwnedKey {
    fn parse(kt: KeyType, text: &str) -> Result<Self, String> {
        let bad = || "Invalid key".to_string();
        Ok(match kt {
            KeyType::Ip => match text.parse::<IpAddr>() {
                Ok(a @ IpAddr::V4(_)) => OwnedKey::Ip(a),
                _ => return Err(bad()),
            },
            KeyType::Ipv6 => OwnedKey::Ip(text.parse::<IpAddr>().map_err(|_| bad())?),
            KeyType::Integer => OwnedKey::Int(text.parse::<i32>().map_err(|_| bad())?),
            KeyType::String => OwnedKey::Str(text.as_bytes().to_vec()),
            KeyType::Binary => {
                if text.is_empty() || !text.len().is_multiple_of(2) {
                    return Err(bad());
                }
                let bytes: Option<Vec<u8>> = (0..text.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
                    .collect();
                OwnedKey::Bin(bytes.ok_or_else(bad)?)
            }
        })
    }

    /// A key as `entries` prints it (see [`key_text`]); the text of a key that does not parse is
    /// kept as it is.
    fn parse_printed(kt: KeyType, text: &str) -> Result<Self, String> {
        if kt != KeyType::String {
            return Self::parse(kt, text);
        }
        let bad = || "Invalid key".to_string();
        let mut out = Vec::with_capacity(text.len());
        let bytes = text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] != b'\\' {
                out.push(bytes[i]);
                i += 1;
                continue;
            }
            match bytes.get(i + 1) {
                Some(&c @ (b'\\' | b' ' | b'=')) => {
                    out.push(c);
                    i += 2;
                }
                Some(b'x') => {
                    let hex = text.get(i + 2..i + 4).and_then(|h| u8::from_str_radix(h, 16).ok()).ok_or_else(bad)?;
                    out.push(hex);
                    i += 4;
                }
                _ => return Err(bad()),
            }
        }
        Ok(OwnedKey::Str(out))
    }

    fn as_key(&self) -> Key<'_> {
        match self {
            OwnedKey::Ip(a) => Key::Ip(*a),
            OwnedKey::Int(i) => Key::Int(*i),
            OwnedKey::Str(b) => Key::Str(b),
            OwnedKey::Bin(b) => Key::Bin(b),
        }
    }
}

/// `name` or `name[index]` (HAProxy's spelling of an array element).
fn split_index(text: &str) -> Option<(&str, u32)> {
    match text.split_once('[') {
        None => Some((text, 0)),
        Some((name, rest)) => Some((name, rest.strip_suffix(']')?.parse().ok()?)),
    }
}

/// Maps a table error to HAProxy's text for it.
fn stick_error(e: StickError) -> String {
    match e {
        StickError::Key(_) => "Invalid key".into(),
        StickError::Full => "Unable to allocate a new entry".into(),
        StickError::NoData(_) => "Data type not stored in this table".into(),
        StickError::NotSettable(_) => "Data type cannot be set".into(),
        StickError::BadValue(_) => "Require a valid integer value to store".into(),
        StickError::BadIndex(_) => "index out of range in this data array".into(),
    }
}

/// Removes the entry whose key `show table` prints as `key`.
fn remove(table: &uniproxy_stick::StickTable, key: &str) -> bool {
    OwnedKey::parse_printed(table.schema().key_type, key).is_ok_and(|key| table.clear_key(&key.as_key()).unwrap_or(false))
}

impl uniproxy_api::StickTable for TableCtl {
    fn summary(&self) -> TableSummary {
        let schema = self.table.schema();
        TableSummary {
            name: schema.name.clone(),
            key_type: key_type_name(schema.key_type).to_string(),
            size: schema.size,
            used: self.table.len(),
            data_types: schema.data.iter().map(|(t, _)| t.name().to_string()).collect(),
        }
    }

    fn entries(&self) -> Vec<TableEntry> {
        let now = self.now();
        self.table
            .entries_matching(&Filter::default(), now)
            .into_iter()
            .map(|e| self.format_entry(e, now))
            .collect()
    }

    fn entry(&self, key: &str) -> Option<TableEntry> {
        let owned = OwnedKey::parse(self.table.schema().key_type, key).ok()?;
        let now = self.now();
        let e = self.table.lookup_live(&owned.as_key(), now).ok()??;
        Some(self.format_entry(e, now))
    }

    fn for_each_entry(&self, f: &mut dyn FnMut(TableEntry) -> bool) {
        let now = self.now();
        self.table.visit_live_entries(now, |e| f(self.format_entry(e, now)));
    }

    fn set(&mut self, key: &str, data: &[(String, String)]) -> Result<(), String> {
        self.set_key(OwnedKey::parse(self.table.schema().key_type, key)?, data)
    }

    fn set_printed(&mut self, key: &str, data: &[(String, String)]) -> Result<(), String> {
        self.set_key(OwnedKey::parse_printed(self.table.schema().key_type, key)?, data)
    }

    fn remove(&mut self, key: &str) -> bool {
        remove(&self.table, key)
    }

    fn remove_those(&mut self, is_doomed: &mut dyn FnMut(&TableEntry) -> bool) {
        self.for_each_entry(&mut |e| {
            if is_doomed(&e) {
                remove(&self.table, &e.key);
            }
            true
        });
    }

    fn clear(&mut self) -> usize {
        self.table.clear()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use uniproxy_api::StickTable as _;
    use uniproxy_stick::TableSchema;

    fn table() -> Arc<uniproxy_stick::StickTable> {
        let schema = TableSchema {
            name: "t".into(),
            key_type: KeyType::String,
            key_len: 16,
            size: 16,
            expire: Duration::from_secs(60),
            nopurge: false,
            peers: false,
            gpc_rate_len: 0,
            data: vec![],
        };
        let table = Arc::new(uniproxy_stick::StickTable::new(schema, 1).unwrap());
        table.lookup_or_insert(&Key::Str(b"a b"), 0).unwrap();
        table.lookup_or_insert(&Key::Str(b"a\\ b"), 0).unwrap();
        table
    }

    #[test]
    fn clear_table_removes_the_entry_that_show_table_printed() {
        let table = table();
        let mut ctl = TableCtl::new(&table, Instant::now());
        // `show table` prints the key `a b` as `a\ b`. Looking up or removing by the typed/printed
        // text must target the exact entry without touching `a\ b`.
        rt::block_on(async {
            assert_eq!(ctl.entry("a b").map(|e| e.key), Some("a\\ b".to_string()));
            assert_eq!(ctl.entry("a\\ b").map(|e| e.key), Some("a\\\\\\ b".to_string()));
        });
        assert!(ctl.remove("a\\ b"));
        assert!(table.clear_key(&Key::Str(b"a\\ b")).unwrap(), "the other entry was removed");
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn a_pair_that_cannot_be_set_leaves_the_table_as_it_was() {
        let schema = TableSchema { name: "t".into(), data: vec![(DataType::Gpc, Some(2)), (DataType::ConnCnt, None)], ..table().schema().clone() };
        let table = Arc::new(uniproxy_stick::StickTable::new(schema, 1).unwrap());
        let mut ctl = TableCtl::new(&table, Instant::now());
        let pairs = |last: &str| [("conn_cnt", "5"), (last, "7")].map(|(k, v)| (k.to_owned(), v.to_owned()));
        rt::block_on(async {
            assert!(ctl.set("a", &pairs("gpc[2]")).is_err());
            assert_eq!(table.len(), 0);
            ctl.set("a", &pairs("gpc[1]")).unwrap();
            assert_eq!(table.len(), 1);
        });
    }

    #[test]
    fn a_table_that_is_full_says_so() {
        let schema = TableSchema { nopurge: true, data: vec![(DataType::ConnCnt, None)], ..table().schema().clone() };
        let table = Arc::new(uniproxy_stick::StickTable::new(schema, 1).unwrap());
        let mut ctl = TableCtl::new(&table, Instant::now());
        let pairs = [("conn_cnt".to_owned(), "5".to_owned())];
        rt::block_on(async {
            let why = (0..1000).find_map(|i| ctl.set(&format!("k{i}"), &pairs).err());
            assert_eq!(why.as_deref(), Some("Unable to allocate a new entry"));
        });
    }

    #[test]
    fn expired_entries_are_absent_from_table_api_while_pinned_entries_remain() {
        let schema = TableSchema {
            name: "t".into(),
            key_type: KeyType::String,
            key_len: 16,
            size: 16,
            expire: Duration::from_millis(500),
            nopurge: false,
            peers: false,
            gpc_rate_len: 0,
            data: vec![],
        };
        let table = Arc::new(uniproxy_stick::StickTable::new(schema, 1).unwrap());
        table.lookup_or_insert(&Key::Str(b"stale"), 0).unwrap();
        let _pin = table.track(&Key::Str(b"pinned"), 0).unwrap();
        // Epoch 2 seconds in the past so `now()` is well past the 500 ms expiry.
        let ctl = TableCtl::new(&table, Instant::now() - Duration::from_secs(2));
        rt::block_on(async {
            assert!(ctl.entry("stale").is_none(), "expired unpinned entry is absent");
            assert!(ctl.entry("pinned").is_some(), "pinned entry remains visible");
            let mut seen = Vec::new();
            ctl.for_each_entry(&mut |e| {
                seen.push(e.key);
                true
            });
            assert_eq!(seen, vec!["pinned"]);
            assert_eq!(ctl.entries().len(), 1);
        });
    }

    fn of(key_type: KeyType, key_len: usize) -> Arc<uniproxy_stick::StickTable> {
        let schema = TableSchema { key_type, key_len, size: 10_000, data: vec![(DataType::ConnCnt, None)], ..table().schema().clone() };
        Arc::new(uniproxy_stick::StickTable::new(schema, 1).unwrap())
    }

    /// What the endpoint does with `command` for the table `t`.
    fn command(table: &Arc<uniproxy_stick::StickTable>, command: &str) -> String {
        struct One(TableCtl);
        impl uniproxy_api::Backend for One {
            fn info(&self) -> uniproxy_api::Info {
                Default::default()
            }
            fn stats(&self) -> Vec<uniproxy_api::StatRow> {
                Vec::new()
            }
            fn servers(&self) -> Vec<uniproxy_api::ServerState> {
                Vec::new()
            }
            fn backend_names(&self) -> Vec<String> {
                Vec::new()
            }
            fn server(&mut self, _: &str, _: &str) -> Option<&mut dyn uniproxy_api::ServerControl> {
                None
            }
            fn frontend(&mut self, _: &str) -> Option<&mut dyn uniproxy_api::FrontendControl> {
                None
            }
            fn table(&mut self, _: &str) -> Option<&mut dyn uniproxy_api::StickTable> {
                Some(&mut self.0)
            }
        }
        let mut one = One(TableCtl::new(table, Instant::now()));
        let command = uniproxy_api::parse_line(command).unwrap().remove(0);
        rt::block_on(async { uniproxy_api::execute(&command, &mut uniproxy_api::Session::new(uniproxy_api::Level::Admin), &mut one).text })
    }

    #[test]
    fn a_binary_key_is_typed_as_it_is_printed() {
        let table = of(KeyType::Binary, 4);
        for key in ["00ff1020", "0a", "0b0c0d0e0f"] {
            assert_eq!(command(&table, &format!("set table t key {key} data.conn_cnt 7")), "", "{key}");
            assert!(command(&table, &format!("show table t key {key}")).contains(" conn_cnt=7\n"), "{key}");
        }
        // They are filled up and cut to the length of the table's keys.
        let shown = command(&table, "show table t");
        assert!(["00ff1020", "0a000000", "0b0c0d0e"].iter().all(|k| shown.contains(&format!(" key={k} "))), "{shown}");
        command(&table, "clear table t key 0b0c0d0e0f");
        command(&table, "clear table t key 0a");
        assert_eq!(table.len(), 1);
        assert!(command(&table, "set table t key 0g data.conn_cnt 7").contains("Invalid key"));
        command(&table, "clear table t data.conn_cnt eq 6");
        assert_eq!(table.len(), 1);
        command(&table, "clear table t data.conn_cnt eq 7");
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn a_string_that_is_longer_than_the_keys_names_the_entry_it_was_cut_to() {
        let table = of(KeyType::String, 5);
        for key in ["alphabet", "beta"] {
            command(&table, &format!("set table t key {key} data.conn_cnt 1"));
        }
        assert!(command(&table, "show table t").contains(" key=alph "));
        command(&table, "clear table t key alphabet data.conn_cnt gt 1");
        assert_eq!(table.len(), 2, "the filter keeps it");
        command(&table, "clear table t key alphabet");
        assert!(table.lookup(&Key::Str(b"alph")).unwrap().is_none() && table.len() == 1);
    }

    #[test]
    fn a_filter_clears_all_that_match_in_a_table_of_many_pages() {
        let table = of(KeyType::Integer, 0);
        for i in 0..5_000 {
            table.lookup_or_insert(&Key::Int(i), 0).unwrap().set(DataType::ConnCnt, 0, Value::Uint(i as u32 % 5), 0).unwrap();
        }
        command(&table, "clear table t data.conn_cnt ne 3");
        assert_eq!(table.len(), 1_000);
        assert!(table.lookup(&Key::Int(3)).unwrap().is_some() && table.lookup(&Key::Int(4)).unwrap().is_none());
    }

    /// `ptr` is what stands at the beginning of a line of `show table`.
    #[test]
    fn an_entry_is_found_by_its_pointer() {
        let table = of(KeyType::String, 16);
        table.lookup_or_insert(&Key::Str(b"a b"), 0).unwrap();
        table.lookup_or_insert(&Key::Str(b"other"), 0).unwrap();
        let said = command(&table, "show table t key a\\ b");
        let ptr = said.lines().nth(1).unwrap().split(':').next().unwrap().to_owned();
        assert!(ptr.starts_with("0x"), "{said}");
        assert_eq!(command(&table, &format!("set table t ptr {ptr} data.conn_cnt 7")), "");
        let said = command(&table, &format!("show table t ptr {ptr}"));
        assert!(said.contains(" key=a\\ b ") && said.contains(" conn_cnt=7") && said.lines().count() == 2, "{said}");
        assert_eq!(command(&table, &format!("clear table t ptr {ptr} data.conn_cnt lt 7")), "");
        assert_eq!(table.len(), 2, "the filter counts as well");
        assert_eq!(command(&table, &format!("clear table t ptr {ptr}")), "");
        assert_eq!(table.len(), 1);
        for what in ["show table t ptr", "clear table t ptr", "set table t ptr"] {
            let gone = command(&table, &format!("{what} {ptr}"));
            assert_eq!(gone, "No entry can be found matching ptr.\n", "{what}");
            assert!(command(&table, &format!("{what} 12")).starts_with("Pointer expected (0xffff notation)"));
            assert!(command(&table, &format!("{what} 0xzz")).starts_with("Malformed ptr."));
        }
    }
}
