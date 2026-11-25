//! Table schema: key type, size, expiry, and the data types an entry stores. Validated when a
//! [`crate::StickTable`] is built, with HAProxy's rules from `stick_table.c`.

use std::time::Duration;

use crate::data::DataType;
use crate::error::SchemaError;

/// Longest table name.
pub const MAX_NAME_LEN: usize = 256;
/// Longest string or binary key, in bytes.
pub const MAX_KEY_LEN: usize = 1024;
/// Largest element count of an array (`STKTABLE_MAX_DT_ARRAY_SIZE`).
pub const MAX_ARRAY_LEN: u32 = 100;

/// Key type of a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyType {
    /// IPv4 address: 4 bytes.
    Ip,
    /// IPv6 address: 16 bytes. An IPv4 key is stored as `::ffff:a.b.c.d`.
    Ipv6,
    /// Signed 32-bit integer: 4 bytes.
    Integer,
    /// NUL-terminated string of `key_len` bytes. Keys are cut at the first NUL and at
    /// `key_len - 1` bytes, then zero-padded to `key_len`.
    String,
    /// Binary of `key_len` bytes. Shorter keys are zero-padded, longer keys are cut.
    Binary,
}

impl KeyType {
    /// The length the type fixes, if any.
    pub const fn fixed_len(self) -> Option<usize> {
        match self {
            KeyType::Ip | KeyType::Integer => Some(4),
            KeyType::Ipv6 => Some(16),
            KeyType::String | KeyType::Binary => None,
        }
    }
}

/// Schema of a stick table. Fields are public, so a schema can be a struct literal. Call
/// [`validate`](Self::validate) or build a table with [`crate::StickTable::new`], which validates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableSchema {
    /// Table name, the identity shared with peers.
    pub name: String,
    /// Key type.
    pub key_type: KeyType,
    /// Key length in bytes. Must be 0 or the fixed length for ip, ipv6 and integer. Must be
    /// 2 to 1024 for string, and 1 to 1024 for binary.
    pub key_len: usize,
    /// Maximum number of entries (HAProxy's `size`).
    pub size: usize,
    /// Idle lifetime of an entry (HAProxy's `expire`). At least 1 ms.
    pub expire: Duration,
    /// Never evict to make room: a full table refuses new keys (HAProxy's `nopurge`).
    pub nopurge: bool,
    /// Keep an update log for peers (HAProxy's `peers`).
    pub peers: bool,
    /// Data types, with their argument. A rate type takes its period in milliseconds, an
    /// array (`gpt`, `gpc`) its element count, and a scalar takes `None`.
    ///
    /// `gpc_rate` takes the period here; its element count is [`gpc_rate_len`](Self::gpc_rate_len),
    /// because HAProxy's `gpc_rate(N, period)` has two arguments.
    pub data: Vec<(DataType, Option<u32>)>,
    /// Element count of `gpc_rate` (the first argument of HAProxy's `gpc_rate(N, period)`).
    /// Used only when `data` has `GpcRate`.
    pub gpc_rate_len: u32,
}

/// How an entry stores one configured data type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CellKind {
    /// A scalar counter.
    Counter,
    /// A scalar frequency counter with its period.
    Rate { period_ms: u32 },
    /// An array of counters.
    Array { len: u32 },
    /// An array of frequency counters.
    RateArray { len: u32, period_ms: u32 },
}

/// Where a data type lives: a cell of the entry, or the entry's `conn_cur` (which the
/// track guard maintains, so it has no cell).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place {
    Cell(u16),
    ConnCur,
}

/// Layout shared by all entries of a table. An entry stores only the cells its table
/// configures, so an entry for a table of three counters holds three cells.
#[derive(Debug)]
pub(crate) struct Layout {
    place: [Option<Place>; 27],
    pub(crate) cells: Vec<(DataType, CellKind)>,
}

impl Layout {
    pub(crate) fn place(&self, ty: DataType) -> Option<Place> {
        self.place[usize::from(ty.id())]
    }

    pub(crate) fn has(&self, ty: DataType) -> bool {
        self.place(ty).is_some()
    }
}

impl TableSchema {
    /// Checks the schema against HAProxy's rules. Returns the first error found.
    pub fn validate(&self) -> Result<(), SchemaError> {
        self.build_layout().map(|_| ())
    }

    /// Effective key length for the key type (the fixed length, or `key_len`).
    pub(crate) fn effective_key_len(&self) -> usize {
        self.key_type.fixed_len().unwrap_or(self.key_len)
    }

    pub(crate) fn build_layout(&self) -> Result<Layout, SchemaError> {
        self.check_header()?;
        let mut place = [None; 27];
        let mut cells = Vec::new();
        let mut seen = [false; 27];
        for &(ty, arg) in &self.data {
            let slot = usize::from(ty.id());
            if seen[slot] {
                return Err(SchemaError::DuplicateData(ty));
            }
            seen[slot] = true;
            if ty == DataType::ServerKey {
                return Err(SchemaError::ServerKeyUnsupported);
            }
            if ty == DataType::ConnCur {
                if arg.is_some() {
                    return Err(SchemaError::UnexpectedArg(ty));
                }
                place[slot] = Some(Place::ConnCur);
                continue;
            }
            let kind = self.cell_kind(ty, arg)?;
            let idx = u16::try_from(cells.len()).map_err(|_| SchemaError::TooManyCells)?;
            place[slot] = Some(Place::Cell(idx));
            cells.push((ty, kind));
        }
        check_conflicts(&seen)?;
        Ok(Layout { place, cells })
    }

    fn check_header(&self) -> Result<(), SchemaError> {
        if self.name.is_empty() {
            return Err(SchemaError::EmptyName);
        }
        if self.name.len() > MAX_NAME_LEN {
            return Err(SchemaError::NameTooLong);
        }
        if self.size == 0 {
            return Err(SchemaError::ZeroSize);
        }
        if self.expire.as_millis() < 1 {
            return Err(SchemaError::ZeroExpire);
        }
        match self.key_type {
            KeyType::Ip | KeyType::Ipv6 | KeyType::Integer => {
                let fixed = self.key_type.fixed_len().unwrap_or(0);
                if self.key_len != 0 && self.key_len != fixed {
                    return Err(SchemaError::BadKeyLen(self.key_type));
                }
            }
            KeyType::String => {
                if !(2..=MAX_KEY_LEN).contains(&self.key_len) {
                    return Err(SchemaError::BadKeyLen(self.key_type));
                }
            }
            KeyType::Binary => {
                if !(1..=MAX_KEY_LEN).contains(&self.key_len) {
                    return Err(SchemaError::BadKeyLen(self.key_type));
                }
            }
        }
        Ok(())
    }

    fn cell_kind(&self, ty: DataType, arg: Option<u32>) -> Result<CellKind, SchemaError> {
        if ty.is_array() {
            let len = if ty == DataType::GpcRate {
                // Its length is `gpc_rate_len`; the argument is the period.
                self.gpc_rate_len
            } else {
                arg.ok_or(SchemaError::MissingArg(ty))?
            };
            if !(1..=MAX_ARRAY_LEN).contains(&len) {
                return Err(SchemaError::ArrayLenOutOfRange(ty));
            }
            if ty == DataType::GpcRate {
                let period_ms = arg.ok_or(SchemaError::MissingArg(ty))?;
                check_period(ty, period_ms)?;
                return Ok(CellKind::RateArray { len, period_ms });
            }
            return Ok(CellKind::Array { len });
        }
        if ty.is_rate() {
            let period_ms = arg.ok_or(SchemaError::MissingArg(ty))?;
            check_period(ty, period_ms)?;
            return Ok(CellKind::Rate { period_ms });
        }
        if arg.is_some() {
            return Err(SchemaError::UnexpectedArg(ty));
        }
        Ok(CellKind::Counter)
    }
}

fn check_period(ty: DataType, period_ms: u32) -> Result<(), SchemaError> {
    if period_ms == 0 {
        return Err(SchemaError::PeriodOutOfRange(ty));
    }
    Ok(())
}

/// HAProxy refuses a table that declares both an array and its scalar form, because the
/// array overrides the scalar (`stick_table.c`, around line 1596).
fn check_conflicts(seen: &[bool; 27]) -> Result<(), SchemaError> {
    let has = |t: DataType| seen[usize::from(t.id())];
    if has(DataType::Gpt) && has(DataType::Gpt0) {
        return Err(SchemaError::Conflict("gpt and gpt0"));
    }
    if has(DataType::Gpc) && (has(DataType::Gpc0) || has(DataType::Gpc1)) {
        return Err(SchemaError::Conflict("gpc and gpc0/gpc1"));
    }
    if has(DataType::GpcRate) && (has(DataType::Gpc0Rate) || has(DataType::Gpc1Rate)) {
        return Err(SchemaError::Conflict("gpc_rate and gpc0_rate/gpc1_rate"));
    }
    Ok(())
}
