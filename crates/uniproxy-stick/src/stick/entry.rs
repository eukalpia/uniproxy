//! Handles to an entry: `StickEntry` reads and writes its values, `TrackGuard` holds a tracked
//! connection and drops it when done.

use std::ops::Deref;
use std::sync::Arc;
use crate::error::StickError;
use crate::freq::{FreqCounter, FreqSnapshot};
use crate::schema::CellKind;
use std::sync::atomic::{AtomicU64, Ordering};
use crate::data::{DataType, Value};
use super::engine::lock;
use super::{Cell, Core, Row, StickEntry, TrackGuard};

impl std::fmt::Debug for StickEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StickEntry")
            .field("key", &self.row.key)
            .finish_non_exhaustive()
    }
}

impl StickEntry {
    /// The normalised key bytes, as stored (padded to the key length).
    pub fn key(&self) -> &[u8] {
        &self.row.key
    }

    /// Expiry instant in milliseconds on the caller's clock.
    pub fn expire_at(&self) -> u64 {
        self.row.expire_at.load(Ordering::Relaxed)
    }

    /// Tracked connections on this entry.
    pub fn conn_cur(&self) -> u32 {
        self.row.conn_cur.load(Ordering::Acquire)
    }

    /// Whether the entry is still live at `now`: pinned by an active connection, or not yet expired.
    pub fn is_live(&self, now: u64) -> bool {
        self.conn_cur() > 0 || self.expire_at() > now
    }

    /// Value of `ty` at `now`. Rates are computed at `now`. `None` if the table does not store
    /// the type. Gpc0, gpc1, gpc0_rate, gpc1_rate and gpt0 fall back to their array elements.
    pub fn get(&self, ty: DataType, now: u64) -> Option<Value> {
        self.get_elem(ty, 0, now)
    }

    /// Value of element `idx` of `ty` at `now`.
    pub fn get_elem(&self, ty: DataType, idx: u32, now: u64) -> Option<Value> {
        self.table.core.read(&self.row, ty, idx, now)
    }

    /// State of rate counter `ty[idx]` as peers carry it (see [`FreqCounter::snapshot`]).
    /// `None` if the table has no such rate counter.
    pub fn freq(&self, ty: DataType, idx: u32) -> Option<FreqSnapshot> {
        self.table.core.read_freq(&self.row, ty, idx)
    }

    /// Value of a type named as in the configuration, with an optional index: `conn_cnt`,
    /// `gpc(1)`, `gpt(2)`.
    pub fn get_by_name(&self, name: &str, now: u64) -> Option<Value> {
        let (ty, idx) = parse_field(name)?;
        self.get_elem(ty, idx, now)
    }

    /// Every stored value at `now`, as `(type, element index, value)`, in layout order.
    pub fn snapshot(&self, now: u64) -> Vec<(DataType, u32, Value)> {
        let core = &self.table.core;
        let mut out = Vec::new();
        if core.layout.has(DataType::ConnCur) {
            out.push((DataType::ConnCur, 0, Value::Uint(self.conn_cur())));
        }
        for (ty, kind) in &core.layout.cells {
            let len = match *kind {
                CellKind::Counter | CellKind::Rate { .. } => 1,
                CellKind::Array { len } | CellKind::RateArray { len, .. } => len,
            };
            for idx in 0..len {
                if let Some(v) = core.read(&self.row, *ty, idx, now) {
                    out.push((*ty, idx, v));
                }
            }
        }
        out
    }

    /// Runs `f` under the entry's shard lock, touches the entry, and returns `Some` if the
    /// entry is still in its table.
    fn write<R>(&self, now: u64, f: impl FnOnce(&Row, &Core) -> R) -> Option<R> {
        let core = &*self.table.core;
        let mut shard = lock(core.shard_for(&self.row.key));
        let i = shard.find_index(&self.row.key)?;
        if !Arc::ptr_eq(shard.value(i), &self.row) {
            return None;
        }
        let r = f(&self.row, core);
        core.touch(&mut shard, i, now);
        Some(r)
    }

    /// Refreshes the entry's expiry as a local update (HAProxy's `stktable_touch_local`).
    /// Returns `false` if the entry has left its table. Reads do not call this.
    pub fn touch(&self, now: u64) -> bool {
        self.write(now, |_, _| ()).is_some()
    }

    /// A connection was accepted: `conn_cnt` and `conn_rate` count it.
    pub fn on_conn(&self, now: u64) {
        self.write(now, |r, c| {
            c.bump(r, now, DataType::ConnCnt, DataType::ConnRate, 1)
        });
    }

    /// A session was accepted: `sess_cnt` and `sess_rate` count it.
    pub fn on_sess(&self, now: u64) {
        self.write(now, |r, c| {
            c.bump(r, now, DataType::SessCnt, DataType::SessRate, 1)
        });
    }

    /// An HTTP request was seen: `http_req_cnt` and `http_req_rate` count it.
    pub fn on_http_req(&self, now: u64) {
        self.write(now, |r, c| {
            c.bump(r, now, DataType::HttpReqCnt, DataType::HttpReqRate, 1)
        });
    }

    /// An HTTP error response (4xx) was sent: `http_err_cnt` and `http_err_rate` count it.
    pub fn on_http_err(&self, now: u64) {
        self.write(now, |r, c| {
            c.bump(r, now, DataType::HttpErrCnt, DataType::HttpErrRate, 1)
        });
    }

    /// A server failed the request (5xx): `http_fail_cnt` and `http_fail_rate` count it.
    pub fn on_http_fail(&self, now: u64) {
        self.write(now, |r, c| {
            c.bump(r, now, DataType::HttpFailCnt, DataType::HttpFailRate, 1)
        });
    }

    /// `n` bytes were received from the client: `bytes_in_cnt` and `bytes_in_rate` add them.
    pub fn on_bytes_in(&self, now: u64, n: u64) {
        self.write(now, |r, c| {
            c.bump(r, now, DataType::BytesInCnt, DataType::BytesInRate, n)
        });
    }

    /// `n` bytes were sent to the client: `bytes_out_cnt` and `bytes_out_rate` add them.
    pub fn on_bytes_out(&self, now: u64, n: u64) {
        self.write(now, |r, c| {
            c.bump(r, now, DataType::BytesOutCnt, DataType::BytesOutRate, n)
        });
    }

    /// A client went `n` times against its protocol: `glitch_cnt` and `glitch_rate` count it.
    pub fn on_glitches(&self, now: u64, n: u64) {
        self.write(now, |r, c| {
            c.bump(r, now, DataType::GlitchCnt, DataType::GlitchRate, n)
        });
    }

    /// `sc-inc-gpc` and the `inc_gpc` fetch: increments general purpose counter `idx` and its
    /// rate. Returns what HAProxy's fetch returns: the counter after the increment, or the
    /// current rate bucket when only the rate is stored. `None` when the table stores neither
    /// (the entry is then not touched) or the entry is gone.
    pub fn inc_gpc(&self, idx: u32, now: u64) -> Option<u32> {
        let (cnt, rate) = gpc_slots(&self.table.core, idx);
        if cnt.is_none() && rate.is_none() {
            return None;
        }
        self.write(now, |r, c| {
            let mut value = None;
            if let Some(f) = rate.and_then(|(ty, j)| rate_at(r, c, ty, j)) {
                f.add(now, 1);
                value = Some(f.current() as u32);
            }
            if let Some(a) = cnt.and_then(|(ty, j)| counter_at(r, c, ty, j)) {
                let v = (a.load(Ordering::Acquire) as u32).wrapping_add(1);
                a.store(u64::from(v), Ordering::Release);
                value = Some(v);
            }
            value
        })
        .flatten()
    }

    /// `sc-add-gpc`: adds `n` to general purpose counter `idx` in one step. The counter wraps at
    /// 2^32 as HAProxy's does, and the rate counts `n` events. Returns `false`, without touching
    /// the entry, when the table stores neither the counter nor its rate.
    pub fn add_gpc(&self, idx: u32, n: u32, now: u64) -> bool {
        let (cnt, rate) = gpc_slots(&self.table.core, idx);
        if cnt.is_none() && rate.is_none() {
            return false;
        }
        self.write(now, |r, c| {
            if let Some(a) = cnt.and_then(|(ty, j)| counter_at(r, c, ty, j)) {
                let v = (a.load(Ordering::Acquire) as u32).wrapping_add(n);
                a.store(u64::from(v), Ordering::Release);
            }
            if let Some(f) = rate.and_then(|(ty, j)| rate_at(r, c, ty, j)) {
                f.add(now, u64::from(n));
            }
            true
        })
        .unwrap_or(false)
    }

    /// Sets general purpose counter `idx` to 0. Its rate is kept. Returns whether the table
    /// stores it.
    pub fn clr_gpc(&self, idx: u32, now: u64) -> bool {
        self.take_gpc(idx, now).is_some()
    }

    /// `clr_gpc` as the fetch reads it: sets general purpose counter `idx` to 0 and returns its
    /// previous value. `None` when the table does not store the counter (the entry is then not
    /// touched).
    pub fn take_gpc(&self, idx: u32, now: u64) -> Option<u32> {
        let (Some((cnt_ty, j)), _) = gpc_slots(&self.table.core, idx) else {
            return None;
        };
        self.write(now, |r, c| {
            let a = counter_at(r, c, cnt_ty, j)?;
            Some(a.swap(0, Ordering::AcqRel) as u32)
        })
        .flatten()
    }

    /// `updt_conn_cnt`: adds one to `conn_cnt` and returns the new value. `None` when the table
    /// does not store `conn_cnt`.
    pub fn updt_conn_cnt(&self, now: u64) -> Option<u32> {
        if !self.table.core.layout.has(DataType::ConnCnt) {
            return None;
        }
        self.write(now, |r, c| match c.cell(r, DataType::ConnCnt)? {
            Cell::Counter(a) => {
                let v = (a.load(Ordering::Acquire) as u32).wrapping_add(1);
                a.store(u64::from(v), Ordering::Release);
                Some(v)
            }
            _ => None,
        })
        .flatten()
    }

    /// Sets general purpose tag `idx` (gpt0, or `gpt[idx]`) to `value`. Returns whether the
    /// table stores it.
    pub fn set_gpt(&self, idx: u32, value: u32, now: u64) -> bool {
        let ty = if self.table.core.layout.has(DataType::Gpt) {
            DataType::Gpt
        } else {
            DataType::Gpt0
        };
        if !self.table.core.has_index(ty, idx) {
            return false;
        }
        self.write(now, |r, c| match counter_at(r, c, ty, idx) {
            Some(a) => {
                a.store(u64::from(value), Ordering::Release);
                true
            }
            None => false,
        })
        .unwrap_or(false)
    }

    /// Sets `ty[idx]` to `value`, for the runtime `set table ... data.<type>`. Rates and
    /// `server_key` cannot be set.
    pub fn set(&self, ty: DataType, idx: u32, value: Value, now: u64) -> Result<(), StickError> {
        let core = &*self.table.core;
        core.check_set(ty, idx, &value)?;
        let raw: u64 = match value {
            Value::Sint(v) => u64::from(v as u32),
            Value::Uint(v) => u64::from(v),
            Value::Ull(v) => v,
        };
        let (rty, j) = core.resolve(ty, idx).ok_or(StickError::NoData(ty))?;
        self.write(now, |r, c| {
            if let Some(a) = counter_at(r, c, rty, j) {
                a.store(raw, Ordering::Release);
            }
        });
        Ok(())
    }

    /// [`set`](Self::set) by configuration name, with an optional index (`conn_cnt`,
    /// `gpc(1)`).
    pub fn set_by_name(&self, name: &str, value: Value, now: u64) -> Result<(), StickError> {
        let (ty, idx) = parse_field(name).ok_or(StickError::NoData(DataType::ServerKey))?;
        self.set(ty, idx, value, now)
    }
}

/// A data type of an entry and the element of it.
type Slot = (DataType, u32);

/// Stored `(counter, rate)` slots for general purpose counter `idx`.
/// Counter and rate layouts are resolved independently so a table with only `gpc_rate`
/// (or a mix of scalar and array forms) still addresses every in-bounds element, and
/// out-of-bounds indices return `(None, None)` before touching the entry.
fn gpc_slots(c: &Core, idx: u32) -> (Option<Slot>, Option<Slot>) {
    let cnt = if c.layout.has(DataType::Gpc) {
        Some((DataType::Gpc, idx))
    } else {
        match idx {
            0 => Some((DataType::Gpc0, 0)),
            1 => Some((DataType::Gpc1, 0)),
            _ => None,
        }
    }
    .filter(|&(ty, j)| c.has_index(ty, j));

    let rate = if c.layout.has(DataType::GpcRate) {
        Some((DataType::GpcRate, idx))
    } else {
        match idx {
            0 => Some((DataType::Gpc0Rate, 0)),
            1 => Some((DataType::Gpc1Rate, 0)),
            _ => None,
        }
    }
    .filter(|&(ty, j)| c.has_index(ty, j));

    (cnt, rate)
}

/// The counter `ty[idx]` of `r`, with the fallbacks of [`Core::resolve`].
fn counter_at<'a>(r: &'a Row, c: &Core, ty: DataType, idx: u32) -> Option<&'a AtomicU64> {
    let (ty, idx) = c.resolve(ty, idx)?;
    match c.cell(r, ty)? {
        Cell::Counter(a) if idx == 0 => Some(a),
        Cell::Array(arr) => arr.get(idx as usize),
        _ => None,
    }
}

/// The rate `ty[idx]` of `r`, with the fallbacks of [`Core::resolve`].
fn rate_at<'a>(r: &'a Row, c: &Core, ty: DataType, idx: u32) -> Option<&'a FreqCounter> {
    let (ty, idx) = c.resolve(ty, idx)?;
    match c.cell(r, ty)? {
        Cell::Rate(f) if idx == 0 => Some(f),
        Cell::RateArray(arr) => arr.get(idx as usize),
        _ => None,
    }
}

/// `name` or `name(index)` to `(type, index)`.
fn parse_field(name: &str) -> Option<(DataType, u32)> {
    match name.split_once('(') {
        Some((base, tail)) => {
            let idx = tail.strip_suffix(')')?.parse().ok()?;
            Some((DataType::from_name(base)?, idx))
        }
        None => Some((DataType::from_name(name)?, 0)),
    }
}

impl std::fmt::Debug for TrackGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrackGuard")
            .field("entry", &self.entry)
            .finish()
    }
}

impl Deref for TrackGuard {
    type Target = StickEntry;

    fn deref(&self) -> &StickEntry {
        &self.entry
    }
}

impl Drop for TrackGuard {
    fn drop(&mut self) {
        self.entry.row.conn_cur.fetch_sub(1, Ordering::AcqRel);
    }
}
