//! One stick table as the peers protocol sees it. The peers session works on its own copy of the
//! table (`TableStore`), so the copy is the one place where the stick table's update log is read
//! and where values learned from a peer are written back. Nothing here runs on the request path.

use std::cell::Cell;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use uniproxy_peers::table::{DataSpec, Freq, StdType};
use uniproxy_peers::{DataType as PDataType, KeyType, Scalar, TableDef, TableStore};
use uniproxy_stick::{DataType, FreqSnapshot, Key, KeyType as SKeyType, RemoteUpdate, RemoteValue, StickEntry, StickTable, TableSchema, Value};

/// A stick table with its peers copy.
pub(crate) struct Mirror {
    pub(crate) table: Arc<StickTable>,
    /// Local changes are not copied: the table only learns from the peers.
    recv_only: bool,
    pub(crate) store: Arc<Mutex<TableStore>>,
    def: TableDef,
    /// Last local update of the stick table that is in the copy.
    cursor: Cell<u64>,
    /// Data types of the table in definition order, and the element count of each.
    stored: Vec<(DataType, u32)>,
}

fn lock(store: &Arc<Mutex<TableStore>>) -> MutexGuard<'_, TableStore> {
    store.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Mirror {
    /// The copy of `table`, named as the stick table is. Fails with the reason when the table
    /// cannot be announced to peers.
    pub(crate) fn new(table: Arc<StickTable>, recv_only: bool, shards: u32) -> Result<Mirror, String> {
        let schema = table.schema().clone();
        let key_len = key_len(&schema);
        let key_type = match schema.key_type {
            SKeyType::Ip => KeyType::Ipv4,
            SKeyType::Ipv6 => KeyType::Ipv6,
            SKeyType::Integer => KeyType::Sint,
            SKeyType::String => KeyType::Str,
            SKeyType::Binary => KeyType::Bin,
        };
        let expire_ms = u32::try_from(schema.expire.as_millis()).unwrap_or(u32::MAX).max(1);
        let mut data = Vec::with_capacity(schema.data.len());
        let mut stored = Vec::with_capacity(schema.data.len());
        for &(ty, arg) in &schema.data {
            let pty = PDataType::from_id(ty.id()).ok_or("data type unknown to peers")?;
            let spec = match pty.std_type() {
                StdType::Frqp if ty == DataType::GpcRate => DataSpec::new(pty).with_period(arg.unwrap_or(0)).with_nbelem(schema.gpc_rate_len),
                StdType::Frqp => DataSpec::new(pty).with_period(arg.unwrap_or(0)),
                _ if ty.is_array() => DataSpec::new(pty).with_nbelem(arg.unwrap_or(1)),
                _ => DataSpec::new(pty),
            };
            stored.push((ty, spec.nbelem));
            data.push(spec);
        }
        let def = TableDef::new(&schema.name, key_type, key_len, expire_ms, data).map_err(|e| format!("table \"{}\": {e}", schema.name))?;
        let mut store = TableStore::with_capacity(def.clone(), schema.size);
        store.set_shards(shards);
        Ok(Mirror {
            table,
            recv_only,
            store: Arc::new(Mutex::new(store)),
            def,
            cursor: Cell::new(0),
            stored,
        })
    }

    /// The name of the table.
    pub(crate) fn name(&self) -> &str {
        &self.table.schema().name
    }

    /// Entries in the copy of the table.
    pub(crate) fn entries(&self) -> usize {
        lock(&self.store).len()
    }

    /// Copies up to `max` local updates that are not in the copy yet, and returns whether more are
    /// waiting. Each key is copied once, with its latest values: updates made in between coalesce
    /// into one. The lock of the copy is held for this batch only.
    pub(crate) fn push_local(&self, now_peers: u64, now_table: u64, max: usize) -> bool {
        if self.recv_only {
            return false;
        }
        let since = self.cursor.get();
        if self.table.localupdate() <= since {
            return false;
        }
        let records = self.table.updates_upto(since, max);
        let more = records.len() == max;
        let mut store = lock(&self.store);
        for rec in records {
            let key = peer_key(rec.entry.key(), self.def.key_type);
            let values = self.values_of(&rec.entry, now_table);
            // Full only when the copy has no room: the key is then left out until it expires.
            let _ = store.upsert(now_peers, &key, values);
            self.cursor.set(rec.id);
        }
        more
    }

    /// The values of one entry, in definition order, as peers carry them.
    fn values_of(&self, entry: &StickEntry, now: u64) -> Vec<Vec<Scalar>> {
        self.stored
            .iter()
            .zip(&self.def.data)
            .map(|(&(ty, n), spec)| {
                (0..n)
                    .map(|idx| match spec.ty.std_type() {
                        StdType::Frqp => {
                            let f = entry.freq(ty, idx).unwrap_or_default();
                            // The session sends the age of the tick (`now - tick`), so the tick
                            // is only meaningful on the clock of this process, which is what the
                            // copy keeps: the session and the table share the same epoch.
                            Scalar::Freq(Freq { tick_ms: f.tick_ms, curr: f.curr, prev: f.prev })
                        }
                        _ => match entry.get_elem(ty, idx, now) {
                            Some(Value::Sint(v)) => Scalar::Sint(v),
                            Some(Value::Uint(v)) => Scalar::Uint(v),
                            Some(Value::Ull(v)) => Scalar::Ull(v),
                            None => Scalar::zero(spec.ty.std_type()).unwrap_or(Scalar::Uint(0)),
                        },
                    })
                    .collect()
            })
            .collect()
    }

    /// Writes an entry a peer sent into the stick table. Stick tables do not log peer writes, so
    /// the value does not go back to the peers that sent it.
    pub(crate) fn apply(&self, key: &[u8], now: u64) {
        let Some(values) = lock(&self.store).get(key) else { return };
        let mut updates = Vec::new();
        for (&(ty, _), vals) in self.stored.iter().zip(&values) {
            if ty.is_local() {
                continue;
            }
            for (idx, v) in vals.iter().enumerate() {
                let value = match *v {
                    Scalar::Sint(x) => RemoteValue::Scalar(u64::from(x as u32)),
                    Scalar::Uint(x) => RemoteValue::Scalar(u64::from(x)),
                    Scalar::Ull(x) => RemoteValue::Scalar(x),
                    Scalar::Freq(f) => RemoteValue::Freq(FreqSnapshot { tick_ms: f.tick_ms, curr: f.curr, prev: f.prev }),
                };
                updates.push(RemoteUpdate { ty, index: idx as u32, value });
            }
        }
        let Some(stick_key) = stick_key(key, self.def.key_type) else { return };
        let _ = self.table.set_remote(&stick_key, now, None, &updates);
    }
}

/// Bytes of a key of this table as peers carry it. A string key is stored zero-padded to its
/// length; peers send it without the padding.
fn peer_key(key: &[u8], kt: KeyType) -> Vec<u8> {
    match kt {
        KeyType::Str => {
            let end = key.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
            key[..end].to_vec()
        }
        _ => key.to_vec(),
    }
}

/// The stick key for the bytes of a peers key. `None` if the bytes do not fit the type.
fn stick_key(key: &[u8], kt: KeyType) -> Option<Key<'_>> {
    Some(match kt {
        KeyType::Ipv4 => Key::Ip(IpAddr::from(<[u8; 4]>::try_from(key).ok()?)),
        KeyType::Ipv6 => Key::Ip(IpAddr::from(<[u8; 16]>::try_from(key).ok()?)),
        KeyType::Sint => Key::Int(i32::from_be_bytes(<[u8; 4]>::try_from(key).ok()?)),
        KeyType::Str => Key::Str(key),
        KeyType::Bin => Key::Bin(key),
    })
}

/// Length of a key of the table, as the peers table has it.
fn key_len(schema: &TableSchema) -> usize {
    match schema.key_type {
        SKeyType::Ip => 4,
        SKeyType::Ipv6 => 16,
        SKeyType::Integer => 4,
        SKeyType::String | SKeyType::Binary => schema.key_len,
    }
}
