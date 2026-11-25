//! Stick-table data types: HAProxy's `STKTABLE_DT_*` ids, names and encoding classes.
//!
//! The ids are the enum order in `reference/haproxy/include/haproxy/stick_table-t.h`
//! (lines 37 to 63). They are the bit positions peers use on the wire, so they must not
//! change. `uniproxy-peers` uses the same numbers.

use std::fmt;

/// Number of data types HAProxy 2.1 defines (`STKTABLE_STATIC_DATA_TYPES`).
pub const DATA_TYPE_COUNT: u8 = 27;

/// Encoding class of a data value (HAProxy's `std_t_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdType {
    /// Signed 32-bit integer.
    Sint,
    /// Unsigned 32-bit integer (counters wrap at 2^32, as in HAProxy).
    Uint,
    /// Unsigned 64-bit integer.
    Ull,
    /// Frequency counter (tick, current and previous bucket).
    Frqp,
    /// Dictionary string (`server_key`). Not supported by this crate.
    Dict,
}

/// A stick-table data type. The discriminant is HAProxy's `STKTABLE_DT_*` id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum DataType {
    /// Server id (signed).
    ServerId = 0,
    /// General purpose tag 0.
    Gpt0 = 1,
    /// General purpose counter 0.
    Gpc0 = 2,
    /// Event rate of gpc0.
    Gpc0Rate = 3,
    /// Cumulated connections.
    ConnCnt = 4,
    /// Connection rate.
    ConnRate = 5,
    /// Concurrent connections. Local to the process: peers never apply it.
    ConnCur = 6,
    /// Cumulated sessions.
    SessCnt = 7,
    /// Session rate.
    SessRate = 8,
    /// Cumulated HTTP requests.
    HttpReqCnt = 9,
    /// HTTP request rate.
    HttpReqRate = 10,
    /// Cumulated HTTP errors (4xx).
    HttpErrCnt = 11,
    /// HTTP error rate.
    HttpErrRate = 12,
    /// Cumulated bytes from client to proxy (64-bit).
    BytesInCnt = 13,
    /// Bytes-in rate.
    BytesInRate = 14,
    /// Cumulated bytes from proxy to client (64-bit).
    BytesOutCnt = 15,
    /// Bytes-out rate.
    BytesOutRate = 16,
    /// General purpose counter 1.
    Gpc1 = 17,
    /// Event rate of gpc1.
    Gpc1Rate = 18,
    /// Server key (dictionary string). Not supported.
    ServerKey = 19,
    /// Cumulated HTTP server failures (5xx).
    HttpFailCnt = 20,
    /// HTTP server failure rate.
    HttpFailRate = 21,
    /// General purpose tag array.
    Gpt = 22,
    /// General purpose counter array.
    Gpc = 23,
    /// Event rate array of gpc.
    GpcRate = 24,
    /// Cumulated front glitches.
    GlitchCnt = 25,
    /// Glitch rate.
    GlitchRate = 26,
}

impl DataType {
    /// Every data type, in id order.
    pub const ALL: [DataType; 27] = [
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

    /// The `STKTABLE_DT_*` id (bit index in the peers define message).
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// The type with id `id`, if there is one.
    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.get(usize::from(id)).copied()
    }

    /// Name as used in the configuration and `show table` (`conn_rate`, `gpc0_rate`, ...).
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

    /// The type with configuration name `name`.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|t| t.name() == name)
    }

    /// Encoding class.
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

    /// A frequency counter over a period (`*_rate` and `gpc_rate`).
    pub const fn is_rate(self) -> bool {
        matches!(self.std_type(), StdType::Frqp)
    }

    /// An array of elements (`gpt`, `gpc`, `gpc_rate`). Takes a length in the schema.
    pub const fn is_array(self) -> bool {
        matches!(self, DataType::Gpt | DataType::Gpc | DataType::GpcRate)
    }

    /// Local to the process. Peers never apply it (`conn_cur`).
    pub const fn is_local(self) -> bool {
        matches!(self, DataType::ConnCur)
    }
}

impl fmt::Display for DataType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A value of a data type. The variant follows the type's [`StdType`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value {
    /// Signed 32-bit (`server_id`).
    Sint(i32),
    /// Unsigned 32-bit counter, or a rate (events per period).
    Uint(u32),
    /// Unsigned 64-bit counter (`bytes_*_cnt`).
    Ull(u64),
}

impl Value {
    /// The value as an integer, for comparisons.
    pub fn as_i128(self) -> i128 {
        match self {
            Value::Sint(v) => i128::from(v),
            Value::Uint(v) => i128::from(v),
            Value::Ull(v) => i128::from(v),
        }
    }

    /// Parses a runtime value for `ty`, as `set table ... data.<type> <value>` gives it.
    /// `None` if the text is not a number of the type's class, or is out of range.
    pub fn parse(ty: DataType, text: &str) -> Option<Self> {
        match ty.std_type() {
            StdType::Sint => text.parse().ok().map(Value::Sint),
            StdType::Uint => text.parse().ok().map(Value::Uint),
            StdType::Ull => text.parse().ok().map(Value::Ull),
            StdType::Frqp | StdType::Dict => None,
        }
    }

    /// Whether this variant is the one `std` carries.
    pub(crate) fn matches(self, std: StdType) -> bool {
        matches!(
            (self, std),
            (Value::Sint(_), StdType::Sint)
                | (Value::Uint(_), StdType::Uint)
                | (Value::Ull(_), StdType::Ull)
        )
    }
}
