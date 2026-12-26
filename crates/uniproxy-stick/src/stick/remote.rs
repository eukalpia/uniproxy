//! Peer updates: the values a peer sends (`RemoteValue`, `RemoteUpdate`, `UpdateRecord`), and the
//! code that applies them to a row (`Core::apply_remote`) and to the table (`StickTable::set_remote`).

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use crate::data::DataType;
use crate::error::StickError;
use crate::freq::FreqSnapshot;
use crate::schema::Place;
use crate::key::Key;
use super::engine::{is_expired, lock};
use super::{Cell, Core, Row, StickEntry, StickTable};

/// A value a peer sent for one data type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteValue {
    /// A counter, or an element of a counter array.
    Scalar(u64),
    /// A frequency counter (`*_rate`, `gpc_rate`), with its bucket state.
    Freq(FreqSnapshot),
}

/// One value of a peer update: the data type, the element index for arrays (0 for
/// scalars), and the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteUpdate {
    /// The data type.
    pub ty: DataType,
    /// Element index (arrays), 0 for scalars.
    pub index: u32,
    /// The value.
    pub value: RemoteValue,
}

/// One record of the update log.
#[derive(Debug, Clone)]
pub struct UpdateRecord {
    /// The update id.
    pub id: u64,
    /// The entry that changed under this id.
    pub entry: StickEntry,
}

impl Core {
    /// Applies one value a peer sent. Returns `false` when the table does not store it.
    fn apply_remote(&self, row: &Row, u: &RemoteUpdate) {
        if u.ty.is_local() {
            return;
        }
        let Some(Place::Cell(c)) = self.layout.place(u.ty) else {
            return;
        };
        let idx = u.index as usize;
        match (&row.cells[usize::from(c)], u.value) {
            (Cell::Counter(a), RemoteValue::Scalar(v)) if idx == 0 => a.store(v, Ordering::Relaxed),
            (Cell::Rate(f), RemoteValue::Freq(s)) if idx == 0 => f.set_snapshot_of(s, self.block_of(u.ty)),
            (Cell::Array(arr), RemoteValue::Scalar(v)) => {
                if let Some(a) = arr.get(idx) {
                    a.store(v, Ordering::Relaxed);
                }
            }
            (Cell::RateArray(arr), RemoteValue::Freq(s)) => {
                if let Some(f) = arr.get(idx) {
                    f.set_snapshot(s);
                }
            }
            _ => {}
        }
    }
}

impl StickTable {
    /// Applies a peer's update to `key`. The entry is created if needed (`false` if the
    /// table is full and cannot make room). `expire` is the peer's remaining lifetime
    /// (relative to `now`), or the table's expiry when `None`. Peer updates are not logged,
    /// so a node never relays what it received, and a change of ours that is still in the log leaves it: the values of
    /// the entry are the peer's from now on. `conn_cur` is never applied.
    pub fn set_remote(
        &self,
        key: &Key<'_>,
        now: u64,
        expire: Option<Duration>,
        updates: &[RemoteUpdate],
    ) -> Result<bool, StickError> {
        let key = self.normalize(key)?;
        let core = &*self.core;
        let mut shard = lock(core.shard_for(&key));
        let mut drop_hook = |r: &Row| core.unrecord(r);
        let i = match shard.find(&key, now, &is_expired, &mut drop_hook) {
            Some(i) => i,
            None => {
                let room = shard.ensure_room(
                    core.per_shard_cap,
                    now,
                    core.schema.nopurge,
                    &is_expired,
                    &|r, now| core.refresh(r, now),
                    &mut drop_hook,
                );
                if !room {
                    return Ok(false);
                }
                let expire_at = now.saturating_add(core.expire_ms);
                shard.insert(
                    Arc::clone(&key),
                    Row::new(Arc::clone(&key), expire_at, &core.layout),
                )
            }
        };
        core.unrecord(shard.value(i));
        for u in updates {
            core.apply_remote(shard.value(i), u);
        }
        // The table's expiry is the most a peer may ask for (peers.c: "if (expire > table->expire)").
        let ms = expire.map_or(core.expire_ms, |d| {
            u64::try_from(d.as_millis()).unwrap_or(u64::MAX).min(core.expire_ms)
        });
        shard
            .value(i)
            .expire_at
            .store(now.saturating_add(ms), Ordering::Relaxed);
        shard.reposition(i);
        Ok(true)
    }
}
