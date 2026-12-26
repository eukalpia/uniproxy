//! One stick table as the peers protocol sees it. The peers session works on its own copy of the
//! table (`TableStore`), so the copy is the one place where the stick table's update log is read
//! and where values learned from a peer are written back. Nothing here runs on the request path.

use std::cell::Cell;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use uniproxy_peers::table::{DataSpec, Freq, StdType};
use uniproxy_peers::{DataType as PDataType, KeyType, Scalar, TableDef, TableStore};
use uniproxy_rt::note;
use uniproxy_stick::{DataType, FreqSnapshot, Key, KeyType as SKeyType, RemoteUpdate, RemoteValue, StickEntry, StickTable, TableSchema, Value};

/// Rate limit for repeated `TableStore::upsert` warnings per mirrored table.
const UPSERT_WARN_INTERVAL: Duration = Duration::from_secs(10);

/// A stick table with its peers copy.
pub(crate) struct Mirror {
    pub(crate) table: Arc<StickTable>,
    /// Local changes are not copied: the table only learns from the peers.
    recv_only: bool,
    pub(crate) store: Arc<Mutex<TableStore>>,
    def: TableDef,
    /// Last local update of the stick table that is in the copy.
    cursor: Cell<u64>,
    /// Data types of the table in wire-id (`def.data`) order, and the element count of each.
    stored: Vec<(DataType, u32)>,
    /// Last time a refused `upsert` warning was logged for this table.
    warned_at: Cell<Option<Instant>>,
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
        for &(ty, arg) in &schema.data {
            let pty = PDataType::from_id(ty.id()).ok_or("data type unknown to peers")?;
            let spec = match pty.std_type() {
                StdType::Frqp if ty == DataType::GpcRate => DataSpec::new(pty).with_period(arg.unwrap_or(0)).with_nbelem(schema.gpc_rate_len),
                StdType::Frqp => DataSpec::new(pty).with_period(arg.unwrap_or(0)),
                _ if ty.is_array() => DataSpec::new(pty).with_nbelem(arg.unwrap_or(1)),
                _ => DataSpec::new(pty),
            };
            data.push(spec);
        }
        let def = TableDef::new(&schema.name, key_type, key_len, expire_ms, data).map_err(|e| format!("table \"{}\": {e}", schema.name))?;
        // `TableDef::new` sorts `def.data` by wire id; build `stored` from `def.data` so both
        // lists stay in lockstep regardless of the configuration's `store` order.
        let stored = def
            .data
            .iter()
            .map(|spec| {
                let &(ty, _) = schema
                    .data
                    .iter()
                    .find(|(ty, _)| ty.id() == spec.ty.id())
                    .ok_or("data type missing from schema")?;
                Ok((ty, spec.nbelem))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let mut store = TableStore::with_capacity(def.clone(), schema.size);
        store.set_shards(shards);
        Ok(Mirror {
            table,
            recv_only,
            store: Arc::new(Mutex::new(store)),
            def,
            cursor: Cell::new(0),
            stored,
            warned_at: Cell::new(None),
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
        let mut expired_once = false;
        for rec in records {
            let key = peer_key(rec.entry.key(), self.def.key_type);
            let res = match store.upsert(now_peers, &key, self.values_of(&rec.entry, now_table)) {
                Err(uniproxy_peers::Error::Full) if !expired_once => {
                    expired_once = true;
                    store.expire(now_peers);
                    store.upsert(now_peers, &key, self.values_of(&rec.entry, now_table))
                }
                other => other,
            };
            if let Err(e) = res {
                let now = Instant::now();
                if self.warned_at.get().is_none_or(|t| now.saturating_duration_since(t) >= UPSERT_WARN_INTERVAL) {
                    self.warned_at.set(Some(now));
                    note!("warning: peers table {:?}: local update skipped: {e}", self.name());
                }
            }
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

    /// Writes an entry a peer sent into the stick table, keeping its remaining lifetime instead of
    /// renewing it to the full table `expire`. Stick tables do not log peer writes, so the value
    /// does not go back to the peers that sent it.
    pub(crate) fn apply(&self, key: &[u8], now: u64) {
        let (values, expire_at) = {
            let store = lock(&self.store);
            let Some(values) = store.get(key) else { return };
            (values, store.expire_at(key))
        };
        let remaining = match expire_at {
            Some(exp) if exp <= now => return,
            Some(exp) => Some(Duration::from_millis(exp - now)),
            None => None,
        };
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
        let _ = self.table.set_remote(&stick_key, now, remaining, &updates);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    fn ip(last: u8) -> Key<'static> {
        Key::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)))
    }

    #[test]
    fn out_of_wire_order_store_preserves_every_column_on_push_and_apply() {
        let make = || {
            let schema = TableSchema {
                name: "t".into(),
                key_type: SKeyType::Ip,
                key_len: 0,
                size: 100,
                expire: Duration::from_secs(60),
                nopurge: false,
                peers: true,
                // Out of wire-id order: http_req_rate (id 12) before gpc0 (id 1).
                data: vec![(DataType::HttpReqRate, Some(10_000)), (DataType::Gpc0, None)],
                gpc_rate_len: 0,
            };
            let table = Arc::new(StickTable::new(schema, 1).unwrap());
            let mirror = Mirror::new(table.clone(), false, 0).unwrap();
            (table, mirror)
        };
        let (src, m_src) = make();
        let (dst, m_dst) = make();
        let entry = src.lookup_or_insert(&ip(1), 1_000).unwrap();
        for _ in 0..3 {
            entry.on_http_req(1_000);
        }
        for _ in 0..5 {
            assert!(entry.inc_gpc(0, 1_000).is_some());
        }
        m_src.push_local(1_000, 1_000, 16);

        let wire_key = [10u8, 0, 0, 1];
        let copied = lock(&m_src.store).get(&wire_key).expect("entry in source mirror");
        assert_eq!(copied.len(), 2);
        // Def order is sorted by wire id: gpc0 first, then http_req_rate.
        assert_eq!(copied[0], vec![Scalar::Uint(5)], "gpc0 must be 5");
        assert!(
            matches!(copied[1].as_slice(), [Scalar::Freq(f)] if f.curr == 3),
            "http_req_rate must be 3, got {:?}",
            copied[1]
        );

        lock(&m_dst.store).upsert(1_000, &wire_key, copied).unwrap();
        m_dst.apply(&wire_key, 1_000);

        let got = dst.lookup(&ip(1)).unwrap().expect("applied to destination stick table");
        assert_eq!(got.get(DataType::Gpc0, 1_000), Some(Value::Uint(5)));
        assert_eq!(got.get(DataType::HttpReqRate, 1_000), Some(Value::Uint(3)));
    }

    #[test]
    fn expired_entries_in_full_mirror_are_cleared_before_pushing_a_new_key() {
        let schema = TableSchema {
            name: "small".into(),
            key_type: SKeyType::Ip,
            key_len: 0,
            size: 2,
            expire: Duration::from_millis(100),
            nopurge: false,
            peers: true,
            data: vec![(DataType::Gpc0, None)],
            gpc_rate_len: 0,
        };
        let table = Arc::new(StickTable::with_shards(schema, 1).unwrap());
        let mirror = Mirror::new(table.clone(), false, 0).unwrap();
        table.lookup_or_insert(&ip(1), 0).unwrap().inc_gpc(0, 0);
        table.lookup_or_insert(&ip(2), 0).unwrap().inc_gpc(0, 0);
        mirror.push_local(0, 0, 16);
        assert_eq!(mirror.entries(), 2);

        // After expiry, a new key is inserted into the stick table and must enter the mirror.
        table.lookup_or_insert(&ip(3), 200).unwrap().inc_gpc(0, 200);
        mirror.push_local(200, 200, 16);
        assert_eq!(
            lock(&mirror.store).get(&[10, 0, 0, 3]),
            Some(vec![vec![Scalar::Uint(1)]]),
            "new key after expiry must not be dropped when mirror store has stale entries"
        );
    }

    #[test]
    fn apply_preserves_remaining_lifetime_instead_of_resetting_to_full_expire() {
        let schema = TableSchema {
            name: "ttl".into(),
            key_type: SKeyType::Ip,
            key_len: 0,
            size: 16,
            expire: Duration::from_secs(60),
            nopurge: false,
            peers: true,
            data: vec![(DataType::Gpc0, None)],
            gpc_rate_len: 0,
        };
        let table = Arc::new(StickTable::with_shards(schema, 1).unwrap());
        let mirror = Mirror::new(table.clone(), false, 0).unwrap();
        let wire_key = [10u8, 0, 0, 7];
        // Stored at t = 0 with 60s expiry (expire_at = 60_000 ms).
        lock(&mirror.store).upsert(0, &wire_key, vec![vec![Scalar::Uint(4)]]).unwrap();
        // Applied at t = 55_000 ms: only 5_000 ms remain, so expire_at must stay 60_000 (not 115_000).
        mirror.apply(&wire_key, 55_000);
        let got = table.lookup(&ip(7)).unwrap().expect("applied");
        assert_eq!(got.expire_at(), 60_000, "remaining lifetime must not reset to full expire");

        // Already-expired mirror entry must not be resurrected into the stick table.
        let expired_key = [10u8, 0, 0, 8];
        lock(&mirror.store).upsert(0, &expired_key, vec![vec![Scalar::Uint(2)]]).unwrap();
        mirror.apply(&expired_key, 65_000);
        assert!(table.lookup(&ip(8)).unwrap().is_none(), "expired peer entry must not be inserted");
    }
}
