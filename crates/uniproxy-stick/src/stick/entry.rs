//! Handles to an entry: `StickEntry` reads and writes its values, `TrackGuard` holds a tracked
//! connection and drops it when done.

use std::ops::Deref;
use std::sync::Arc;
use crate::error::StickError;
use crate::freq::FreqCounter;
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

    /// Value of `ty` at `now`. Rates are computed at `now`. `None` if the table does not store
    /// the type. Gpc0, gpc1, gpc0_rate, gpc1_rate and gpt0 fall back to their array elements.
    pub fn get(&self, ty: DataType, now: u64) -> Option<Value> {
        self.get_elem(ty, 0, now)
    }

    /// Value of element `idx` of `ty` at `now`.
    pub fn get_elem(&self, ty: DataType, idx: u32, now: u64) -> Option<Value> {
        self.table.core.read(&self.row, ty, idx, now)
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

    /// A front-end glitch: `glitch_cnt` and `glitch_rate` count it.
    pub fn on_glitch(&self, now: u64) {
        self.write(now, |r, c| {
            c.bump(r, now, DataType::GlitchCnt, DataType::GlitchRate, 1)
        });
    }

    /// Increments general purpose counter `idx` (gpc0, gpc1, or `gpc[idx]`) and its rate.
    /// Returns the new value, or `None` if the table does not store that counter or the
    /// entry is gone.
    pub fn inc_gpc(&self, idx: u32, now: u64) -> Option<u32> {
        self.write(now, |r, c| {
            let (cnt, rate_ty, j) = gpc_target(c, idx)?;
            let v = counter_at(r, c, cnt, j)?.fetch_add(1, Ordering::AcqRel) + 1;
            if let Some(f) = rate_at(r, c, rate_ty, j) {
                f.add(now, 1);
            }
            Some(v as u32)
        })
        .flatten()
    }

    /// Sets general purpose counter `idx` to 0. Its rate is kept. Returns whether the table
    /// stores it.
    pub fn clr_gpc(&self, idx: u32, now: u64) -> bool {
        self.write(now, |r, c| {
            let (cnt, _, j) = match gpc_target(c, idx) {
                Some(t) => t,
                None => return false,
            };
            match counter_at(r, c, cnt, j) {
                Some(a) => {
                    a.store(0, Ordering::Release);
                    true
                }
                None => false,
            }
        })
        .unwrap_or(false)
    }

    /// Sets general purpose tag `idx` (gpt0, or `gpt[idx]`) to `value`. Returns whether the
    /// table stores it.
    pub fn set_gpt(&self, idx: u32, value: u32, now: u64) -> bool {
        self.write(now, |r, c| {
            let ty = if c.layout.has(DataType::Gpt) {
                DataType::Gpt
            } else {
                DataType::Gpt0
            };
            match counter_at(r, c, ty, idx) {
                Some(a) => {
                    a.store(u64::from(value), Ordering::Release);
                    true
                }
                None => false,
            }
        })
        .unwrap_or(false)
    }

    /// Sets `ty[idx]` to `value`, for the runtime `set table ... data.<type>`. Rates and
    /// `server_key` cannot be set.
    pub fn set(&self, ty: DataType, idx: u32, value: Value, now: u64) -> Result<(), StickError> {
        if ty.is_rate() || ty.is_local() {
            return Err(StickError::NotSettable(ty));
        }
        if ty == DataType::ServerKey {
            return Err(StickError::NoData(ty));
        }
        let core = &*self.table.core;
        core.check_index(ty, idx)?;
        if !value.matches(ty.std_type()) {
            return Err(StickError::BadValue(ty));
        }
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

/// `(counter type, rate type, element)` of general purpose counter `idx`.
fn gpc_target(c: &Core, idx: u32) -> Option<(DataType, DataType, u32)> {
    if c.layout.has(DataType::Gpc) {
        return Some((DataType::Gpc, DataType::GpcRate, idx));
    }
    match idx {
        0 => Some((DataType::Gpc0, DataType::Gpc0Rate, 0)),
        1 => Some((DataType::Gpc1, DataType::Gpc1Rate, 0)),
        _ => None,
    }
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
