#![no_main]

//! A stick table against a model: a map from key to the connections that hold it and its general
//! purpose counter. An entry that a connection holds is never evicted; the table never holds more
//! entries than its size; and without eviction or purge its counters are exactly the model's.

use std::collections::HashMap;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use uniproxy_stick::{ConnGuard, Table, TableConfig};

const KEYS: u8 = 8;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, ops)) = data.split_first() else { return };
    // Big: no eviction and no purge can happen, so the model is exact. Small: entries are evicted and
    // purged, and only the invariants hold.
    let big = mode & 1 == 0;
    let table: Table<u8> = Table::new(if big {
        TableConfig { threads: 1, max_entries: 1024, expire: Duration::from_secs(3600), rate_period: Duration::from_secs(1) }
    } else {
        TableConfig { threads: 1, max_entries: 4, expire: Duration::from_millis(50), rate_period: Duration::from_secs(1) }
    });
    assert!(table.capacity() <= if big { 1024 } else { 4 }, "capacity above the size");

    let mut now: u64 = 1_000;
    let mut guards: Vec<(u8, ConnGuard)> = Vec::new();
    let mut live: HashMap<u8, u32> = HashMap::new();
    let mut gpc0: HashMap<u8, u64> = HashMap::new();
    let mut seen: std::collections::HashSet<u8> = std::collections::HashSet::new();

    for chunk in ops.chunks(2) {
        let op = chunk[0];
        let arg = chunk.get(1).copied().unwrap_or(0);
        let key = arg % KEYS;
        match op % 6 {
            // Look up or create an entry: it counts the live connections of its key.
            0 => {
                if let Some(entry) = table.lookup_or_insert(&key, now) {
                    seen.insert(key);
                    assert_eq!(entry.conn_cur(), live.get(&key).copied().unwrap_or(0), "connections of key {key} differ");
                }
            }
            // A connection takes the key.
            1 => {
                if let Some(guard) = table.track_conn(&key, now) {
                    seen.insert(key);
                    *live.entry(key).or_default() += 1;
                    guards.push((key, guard));
                }
            }
            // A connection ends.
            2 => {
                if !guards.is_empty() {
                    let at = usize::from(arg) % guards.len();
                    let (key, guard) = guards.swap_remove(at);
                    drop(guard);
                    *live.get_mut(&key).expect("a live connection") -= 1;
                }
            }
            // General purpose counter.
            3 => {
                if let Some(entry) = table.lookup_or_insert(&key, now) {
                    seen.insert(key);
                    let n = u64::from(arg);
                    let value = entry.gpc0_add(n);
                    if big {
                        let model = gpc0.entry(key).or_default();
                        *model += n;
                        assert_eq!(value, *model, "the counter of key {key} differs from the model");
                    }
                }
            }
            // Time passes; idle entries may go.
            4 => now += u64::from(arg) * 4,
            // Purge: pinned entries stay.
            _ => {
                table.purge(now);
                if !big {
                    for (&k, &n) in &live {
                        if n > 0 {
                            let entry = table.lookup_or_insert(&k, now).expect("a pinned entry is not refused");
                            assert_eq!(entry.conn_cur(), n, "a connection's entry was purged or replaced");
                        }
                    }
                }
            }
        }
        assert!(table.len() <= table.capacity(), "{} entries in a table of {}", table.len(), table.capacity());
        if big {
            assert_eq!(table.len(), seen.len(), "the table holds other entries than were looked up");
        }
    }
});
