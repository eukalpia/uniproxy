//! Error types of the stick-table API.

use std::fmt;

use crate::data::DataType;
use crate::schema::KeyType;

/// A schema that HAProxy would refuse, or that this crate cannot store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaError {
    /// The table name is empty.
    EmptyName,
    /// The table name is longer than 256 bytes.
    NameTooLong,
    /// `size` is zero.
    ZeroSize,
    /// `expire` is below 1 ms.
    ZeroExpire,
    /// The key length does not fit the key type.
    BadKeyLen(KeyType),
    /// A data type is listed twice.
    DuplicateData(DataType),
    /// `server_key` (a dictionary string) is not supported.
    ServerKeyUnsupported,
    /// A rate type has no period, or an array has no length.
    MissingArg(DataType),
    /// A scalar type was given an argument.
    UnexpectedArg(DataType),
    /// A period is zero or too long.
    PeriodOutOfRange(DataType),
    /// An array's element count is zero or above 100.
    ArrayLenOutOfRange(DataType),
    /// Two declarations of the same counter that HAProxy refuses to combine.
    Conflict(&'static str),
    /// More cells than an entry can index (65535).
    TooManyCells,
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SchemaError::EmptyName => write!(f, "table name is empty"),
            SchemaError::NameTooLong => write!(f, "table name is longer than 256 bytes"),
            SchemaError::ZeroSize => write!(f, "size must be at least 1"),
            SchemaError::ZeroExpire => write!(f, "expire must be at least 1 ms"),
            SchemaError::BadKeyLen(k) => write!(f, "key length does not fit key type {k:?}"),
            SchemaError::DuplicateData(t) => write!(f, "data type {} listed twice", t.name()),
            SchemaError::ServerKeyUnsupported => write!(f, "server_key is not supported"),
            SchemaError::MissingArg(t) => write!(f, "data type {} needs an argument", t.name()),
            SchemaError::UnexpectedArg(t) => write!(f, "data type {} takes no argument", t.name()),
            SchemaError::PeriodOutOfRange(t) => write!(f, "period of {} is out of range", t.name()),
            SchemaError::ArrayLenOutOfRange(t) => {
                write!(f, "length of {} must be 1 to 100", t.name())
            }
            SchemaError::Conflict(what) => write!(f, "{what} cannot be used together"),
            SchemaError::TooManyCells => write!(f, "too many data types"),
        }
    }
}

impl std::error::Error for SchemaError {}

/// A key that cannot be stored in this table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    /// The key is of another kind than the table's key type (e.g. an IPv6 address in an
    /// ip table, or an integer in a string table).
    WrongType {
        /// The table's key type.
        expected: KeyType,
    },
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::WrongType { expected } => {
                write!(f, "key does not match key type {expected:?}")
            }
        }
    }
}

impl std::error::Error for KeyError {}

/// A table operation that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StickError {
    /// The key is not valid for the table.
    Key(KeyError),
    /// The table is full and cannot make room (nopurge, or only pinned entries).
    Full,
    /// The table does not store this data type.
    NoData(DataType),
    /// Rate types are computed, so they cannot be set.
    NotSettable(DataType),
    /// The value does not have the type's encoding class.
    BadValue(DataType),
    /// The element index is out of range for the array.
    BadIndex(DataType),
}

impl fmt::Display for StickError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StickError::Key(e) => write!(f, "{e}"),
            StickError::Full => write!(f, "table is full"),
            StickError::NoData(t) => write!(f, "table does not store {}", t.name()),
            StickError::NotSettable(t) => write!(f, "{} is a rate and cannot be set", t.name()),
            StickError::BadValue(t) => write!(f, "value does not fit {}", t.name()),
            StickError::BadIndex(t) => write!(f, "index out of range for {}", t.name()),
        }
    }
}

impl std::error::Error for StickError {}

impl From<KeyError> for StickError {
    fn from(e: KeyError) -> Self {
        StickError::Key(e)
    }
}

/// A `show table` filter that does not parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterError {
    /// Not `data.<type>` or `data.<type>(<index>)`, or the type is unknown.
    UnknownField(String),
    /// Not one of `eq ne lt le gt ge`.
    UnknownOp(String),
    /// The value is not an integer.
    BadValue(String),
    /// The arguments are not `field op value` triples.
    Arity,
}

impl fmt::Display for FilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FilterError::UnknownField(s) => write!(f, "unknown data field: {s}"),
            FilterError::UnknownOp(s) => write!(f, "unknown operator: {s}"),
            FilterError::BadValue(s) => write!(f, "not a number: {s}"),
            FilterError::Arity => write!(f, "expected triples of field, operator and value"),
        }
    }
}

impl std::error::Error for FilterError {}
