//! Stick-table schema: key types, data types (HAProxy's `STKTABLE_DT_*` ids), and the
//! definition a table announces with a "define" message.

use crate::error::Error;

/// Longest table name accepted from the wire or from configuration.
pub const MAX_NAME_LEN: usize = 256;
/// Longest string or binary key accepted for a table.
pub const MAX_KEY_LEN: usize = 1024;
/// Largest element count of an array data type (gpt, gpc, gpc_rate): that of the stick tables here and in
/// HAProxy (`STKTABLE_MAX_DT_ARRAY_SIZE`).
pub const MAX_ARRAY_LEN: u32 = 100;

/// Key type of a table. Numbers are the network values of `peer_net_key_type` (peers.c).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyType {
    /// Signed 32-bit integer key, sent as big-endian u32.
    Sint,
    /// IPv4 address, 4 raw bytes.
    Ipv4,
    /// IPv6 address, 16 raw bytes.
    Ipv6,
    /// String, length-prefixed, at most the table key length.
    Str,
    /// Binary, exactly the table key length.
    Bin,
}

impl KeyType {
    /// Network number of this key type in a define message.
    pub const fn wire(self) -> u64 {
        match self {
            KeyType::Sint => 2,
            KeyType::Ipv4 => 4,
            KeyType::Ipv6 => 5,
            KeyType::Str => 6,
            KeyType::Bin => 7,
        }
    }

    /// The key type for a network number, if it is one of the five HAProxy knows.
    pub const fn from_wire(v: u64) -> Option<Self> {
        match v {
            2 => Some(KeyType::Sint),
            4 => Some(KeyType::Ipv4),
            5 => Some(KeyType::Ipv6),
            6 => Some(KeyType::Str),
            7 => Some(KeyType::Bin),
            _ => None,
        }
    }

    /// Key length when the type fixes it, `None` for string and binary.
    pub const fn fixed_len(self) -> Option<usize> {
        match self {
            KeyType::Sint | KeyType::Ipv4 => Some(4),
            KeyType::Ipv6 => Some(16),
            KeyType::Str | KeyType::Bin => None,
        }
    }
}

/// Encoding class of one data value (HAProxy's `STD_T_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdType {
    /// Signed 32-bit integer, varint of the sign-extended value.
    Sint,
    /// Unsigned 32-bit integer, varint.
    Uint,
    /// Unsigned 64-bit integer, varint.
    Ull,
    /// Frequency counter: varint age, varint current, varint previous.
    Frqp,
    /// Dictionary string (server_key). Decoded and dropped by this crate.
    Dict,
}

/// A stick-table data type. The discriminant is the bit index in the define bitfield.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum DataType {
    /// Server id (signed).
    ServerId = 0,
    /// General purpose tag 0 (uint).
    Gpt0 = 1,
    /// General purpose counter 0 (uint).
    Gpc0 = 2,
    /// Event rate of gpc0.
    Gpc0Rate = 3,
    /// Cumulated connections (uint).
    ConnCnt = 4,
    /// Connection rate.
    ConnRate = 5,
    /// Concurrent connections. Local to the process: not applied from peers.
    ConnCur = 6,
    /// Cumulated sessions (uint).
    SessCnt = 7,
    /// Session rate.
    SessRate = 8,
    /// Cumulated HTTP requests (uint).
    HttpReqCnt = 9,
    /// HTTP request rate.
    HttpReqRate = 10,
    /// Cumulated HTTP errors (uint).
    HttpErrCnt = 11,
    /// HTTP error rate.
    HttpErrRate = 12,
    /// Cumulated bytes in (ull).
    BytesInCnt = 13,
    /// Bytes-in rate.
    BytesInRate = 14,
    /// Cumulated bytes out (ull).
    BytesOutCnt = 15,
    /// Bytes-out rate.
    BytesOutRate = 16,
    /// General purpose counter 1 (uint).
    Gpc1 = 17,
    /// Event rate of gpc1.
    Gpc1Rate = 18,
    /// Server key (dictionary string). Not supported.
    ServerKey = 19,
    /// Cumulated HTTP server failures (uint).
    HttpFailCnt = 20,
    /// HTTP server failure rate.
    HttpFailRate = 21,
    /// General purpose tag array (uint elements).
    Gpt = 22,
    /// General purpose counter array (uint elements).
    Gpc = 23,
    /// Event rate array of gpc.
    GpcRate = 24,
    /// Cumulated glitches (uint).
    GlitchCnt = 25,
    /// Glitch rate.
    GlitchRate = 26,
}

const ALL_DATA_TYPES: [DataType; 27] = [
    DataType::ServerId,
    DataType::Gpt0,
    DataType::Gpc0,
    DataType::Gpc0Rate,
    DataType::ConnCnt,
    DataType::ConnRate,
    DataType::ConnCur,
    DataType::SessCnt,
    DataType::SessRate,
    DataType::HttpReqCnt,
    DataType::HttpReqRate,
    DataType::HttpErrCnt,
    DataType::HttpErrRate,
    DataType::BytesInCnt,
    DataType::BytesInRate,
    DataType::BytesOutCnt,
    DataType::BytesOutRate,
    DataType::Gpc1,
    DataType::Gpc1Rate,
    DataType::ServerKey,
    DataType::HttpFailCnt,
    DataType::HttpFailRate,
    DataType::Gpt,
    DataType::Gpc,
    DataType::GpcRate,
    DataType::GlitchCnt,
    DataType::GlitchRate,
];

/// Number of data type ids known to HAProxy 2.1 (`STKTABLE_DATA_TYPES`).
pub const DATA_TYPE_COUNT: u8 = 27;

impl DataType {
    /// The bit index of this type in the define bitfield.
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// The type with bit index `id`, if known.
    pub fn from_id(id: u8) -> Option<Self> {
        ALL_DATA_TYPES.get(usize::from(id)).copied()
    }

    /// Encoding class of this type.
    pub const fn std_type(self) -> StdType {
        match self {
            DataType::ServerId => StdType::Sint,
            DataType::Gpt0
            | DataType::Gpc0
            | DataType::ConnCnt
            | DataType::ConnCur
            | DataType::SessCnt
            | DataType::HttpReqCnt
            | DataType::HttpErrCnt
            | DataType::Gpc1
            | DataType::HttpFailCnt
            | DataType::Gpt
            | DataType::Gpc
            | DataType::GlitchCnt => StdType::Uint,
            DataType::BytesInCnt | DataType::BytesOutCnt => StdType::Ull,
            DataType::Gpc0Rate
            | DataType::ConnRate
            | DataType::SessRate
            | DataType::HttpReqRate
            | DataType::HttpErrRate
            | DataType::BytesInRate
            | DataType::BytesOutRate
            | DataType::Gpc1Rate
            | DataType::HttpFailRate
            | DataType::GpcRate
            | DataType::GlitchRate => StdType::Frqp,
            DataType::ServerKey => StdType::Dict,
        }
    }

    /// Whether the type is an array of elements (gpt, gpc, gpc_rate).
    pub const fn is_array(self) -> bool {
        matches!(self, DataType::Gpt | DataType::Gpc | DataType::GpcRate)
    }

    /// Whether the value belongs to this process only (conn_cur). Peers never apply it.
    pub const fn is_local(self) -> bool {
        matches!(self, DataType::ConnCur)
    }

    /// Name as used in HAProxy's configuration and `show table` output.
    pub const fn name(self) -> &'static str {
        match self {
            DataType::ServerId => "server_id",
            DataType::Gpt0 => "gpt0",
            DataType::Gpc0 => "gpc0",
            DataType::Gpc0Rate => "gpc0_rate",
            DataType::ConnCnt => "conn_cnt",
            DataType::ConnRate => "conn_rate",
            DataType::ConnCur => "conn_cur",
            DataType::SessCnt => "sess_cnt",
            DataType::SessRate => "sess_rate",
            DataType::HttpReqCnt => "http_req_cnt",
            DataType::HttpReqRate => "http_req_rate",
            DataType::HttpErrCnt => "http_err_cnt",
            DataType::HttpErrRate => "http_err_rate",
            DataType::BytesInCnt => "bytes_in_cnt",
            DataType::BytesInRate => "bytes_in_rate",
            DataType::BytesOutCnt => "bytes_out_cnt",
            DataType::BytesOutRate => "bytes_out_rate",
            DataType::Gpc1 => "gpc1",
            DataType::Gpc1Rate => "gpc1_rate",
            DataType::ServerKey => "server_key",
            DataType::HttpFailCnt => "http_fail_cnt",
            DataType::HttpFailRate => "http_fail_rate",
            DataType::Gpt => "gpt",
            DataType::Gpc => "gpc",
            DataType::GpcRate => "gpc_rate",
            DataType::GlitchCnt => "glitch_cnt",
            DataType::GlitchRate => "glitch_rate",
        }
    }
}

/// One value of a data type. Arrays hold several of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scalar {
    /// Signed value (server_id).
    Sint(i32),
    /// Unsigned 32-bit value.
    Uint(u32),
    /// Unsigned 64-bit value.
    Ull(u64),
    /// Frequency counter, with its window start in milliseconds.
    Freq(Freq),
}

impl Scalar {
    /// Zero of the given encoding class.
    pub fn zero(std: StdType) -> Option<Self> {
        match std {
            StdType::Sint => Some(Scalar::Sint(0)),
            StdType::Uint => Some(Scalar::Uint(0)),
            StdType::Ull => Some(Scalar::Ull(0)),
            StdType::Frqp => Some(Scalar::Freq(Freq::default())),
            StdType::Dict => None,
        }
    }

    /// Whether this value has the encoding class `std`.
    pub fn matches(self, std: StdType) -> bool {
        matches!(
            (self, std),
            (Scalar::Sint(_), StdType::Sint)
                | (Scalar::Uint(_), StdType::Uint)
                | (Scalar::Ull(_), StdType::Ull)
                | (Scalar::Freq(_), StdType::Frqp)
        )
    }
}

/// A frequency counter as HAProxy keeps it: the start of the current bucket, the events in the
/// current and previous buckets. Ticks are milliseconds and should be even, as HAProxy
/// rounds them on decode (`& ~1`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Freq {
    /// Start of the current bucket, milliseconds.
    pub tick_ms: u64,
    /// Events in the current bucket.
    pub curr: u32,
    /// Events in the previous bucket.
    pub prev: u32,
}

/// One data type of a table, with its frequency period and array length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataSpec {
    /// The data type.
    pub ty: DataType,
    /// Frequency-counter period in milliseconds (used for frequency types only).
    pub period_ms: u32,
    /// Number of elements (arrays only; scalars use 1).
    pub nbelem: u32,
}

impl DataSpec {
    /// A scalar data type with no period.
    pub fn new(ty: DataType) -> Self {
        Self {
            ty,
            period_ms: 0,
            nbelem: 1,
        }
    }

    /// Sets the frequency-counter period.
    pub fn with_period(mut self, period_ms: u32) -> Self {
        self.period_ms = period_ms;
        self
    }

    /// Sets the number of array elements.
    pub fn with_nbelem(mut self, nbelem: u32) -> Self {
        self.nbelem = nbelem;
        self
    }
}

/// Schema of a stick table as announced to peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableDef {
    /// Table name, the identity shared between peers.
    pub name: String,
    /// Key type.
    pub key_type: KeyType,
    /// Key length in bytes (fixed for every type but string and binary).
    pub key_len: usize,
    /// Entry lifetime without an update, in milliseconds.
    pub expire_ms: u32,
    /// Data types, sorted by wire id, without duplicates.
    pub data: Vec<DataSpec>,
}

impl TableDef {
    /// Validates and builds a definition. Data specs are sorted by wire id.
    pub fn new(
        name: &str,
        key_type: KeyType,
        key_len: usize,
        expire_ms: u32,
        mut data: Vec<DataSpec>,
    ) -> Result<Self, Error> {
        check_name(name.as_bytes())?;
        match key_type.fixed_len() {
            Some(n) if n != key_len => {
                return Err(Error::Config("key length does not fit key type"));
            }
            Some(_) => {}
            None if key_len == 0 || key_len > MAX_KEY_LEN => {
                return Err(Error::Config("key length out of range"));
            }
            None => {}
        }
        if expire_ms == 0 {
            return Err(Error::Config("expire must be at least 1 ms"));
        }
        data.sort_by_key(|d| d.ty);
        for (i, spec) in data.iter().enumerate() {
            if spec.ty.std_type() == StdType::Dict {
                return Err(Error::Config("server_key is not supported"));
            }
            if i > 0 && data[i - 1].ty == spec.ty {
                return Err(Error::Config("duplicate data type"));
            }
            if spec.ty.is_array() {
                if spec.nbelem == 0 || spec.nbelem > MAX_ARRAY_LEN {
                    return Err(Error::Config("array length out of range"));
                }
            } else if spec.nbelem != 1 {
                return Err(Error::Config("scalar data type has one element"));
            }
            if spec.ty.std_type() == StdType::Frqp && spec.period_ms == 0 {
                return Err(Error::Config("frequency counter needs a period"));
            }
        }
        Ok(Self {
            name: name.to_owned(),
            key_type,
            key_len,
            expire_ms,
            data,
        })
    }

    /// Position of `ty` in [`data`](Self::data), if the table stores it.
    pub fn data_index(&self, ty: DataType) -> Option<usize> {
        self.data.iter().position(|d| d.ty == ty)
    }

    /// Checks a key against the key type and length.
    pub fn validate_key(&self, key: &[u8]) -> Result<(), Error> {
        let ok = match self.key_type {
            KeyType::Str => key.len() <= self.key_len,
            KeyType::Bin => key.len() == self.key_len,
            _ => Some(key.len()) == self.key_type.fixed_len(),
        };
        if ok {
            Ok(())
        } else {
            Err(Error::Shape("key length"))
        }
    }

    /// Checks that `values` has one entry per data spec, of the right count and class.
    pub fn validate_values(&self, values: &[Vec<Scalar>]) -> Result<(), Error> {
        if values.len() != self.data.len() {
            return Err(Error::Shape("value count"));
        }
        for (spec, vals) in self.data.iter().zip(values) {
            let want = if spec.ty.is_array() {
                spec.nbelem as usize
            } else {
                1
            };
            if vals.len() != want {
                return Err(Error::Shape("element count"));
            }
            if vals.iter().any(|v| !v.matches(spec.ty.std_type())) {
                return Err(Error::Shape("value type"));
            }
        }
        Ok(())
    }

    /// Zero value for every data type of the table.
    pub fn zero_values(&self) -> Vec<Vec<Scalar>> {
        self.data
            .iter()
            .map(|spec| {
                let zero = Scalar::zero(spec.ty.std_type()).unwrap_or(Scalar::Uint(0));
                vec![
                    zero;
                    if spec.ty.is_array() {
                        spec.nbelem as usize
                    } else {
                        1
                    }
                ]
            })
            .collect()
    }
}

/// A string key as a table of keys of `key_len` bytes keeps it: up to its first NUL, with room for one
/// after it (HAProxy, `peer_treat_updatemsg`). Two strings that are the same here are one entry.
pub fn string_key(key: &[u8], key_len: usize) -> &[u8] {
    let end = key.iter().position(|&b| b == 0).unwrap_or(key.len());
    &key[..end.min(key_len.saturating_sub(1))]
}

/// Table and peer names: 1 to 256 bytes, no spaces, no control characters.
pub(crate) fn check_name(name: &[u8]) -> Result<(), Error> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(Error::Config("name length out of range"));
    }
    if name.iter().any(|&b| b <= b' ' || b == 0x7f) {
        return Err(Error::Config(
            "name contains whitespace or control characters",
        ));
    }
    Ok(())
}
