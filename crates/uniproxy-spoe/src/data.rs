//! Typed data (SPOE.txt 3.1). The type id is the low nibble of the first byte and the flags
//! are the high nibble. Only BOOL uses flags: its value is the first flag bit (0x10).

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::error::Error;
use crate::varint::encode_varint;
use crate::wire::{Reader, put_string};

const T_NULL: u8 = 0;
const T_BOOL: u8 = 1;
const T_INT32: u8 = 2;
const T_UINT32: u8 = 3;
const T_INT64: u8 = 4;
const T_UINT64: u8 = 5;
const T_IPV4: u8 = 6;
const T_IPV6: u8 = 7;
const T_STRING: u8 = 8;
const T_BINARY: u8 = 9;
const FLAG_TRUE: u8 = 0x10;

/// One typed value of a KV item, a message argument or an action argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    /// NULL. As a set-var value HAProxy treats it as an unset.
    Null,
    /// BOOL.
    Bool(bool),
    /// INT32. Sent as the 64-bit two's complement varint, as HAProxy does.
    Int32(i32),
    /// UINT32.
    Uint32(u32),
    /// INT64.
    Int64(i64),
    /// UINT64.
    Uint64(u64),
    /// IPV4, 4 raw octets.
    Ipv4(Ipv4Addr),
    /// IPV6, 16 raw octets.
    Ipv6(Ipv6Addr),
    /// STRING. Not required to be UTF-8.
    String(Vec<u8>),
    /// BINARY.
    Binary(Vec<u8>),
}

impl Data {
    /// Appends the wire encoding of this value to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Data::Null => out.push(T_NULL),
            Data::Bool(value) => out.push(T_BOOL | if *value { FLAG_TRUE } else { 0 }),
            Data::Int32(value) => {
                out.push(T_INT32);
                encode_varint(i64::from(*value) as u64, out);
            }
            Data::Uint32(value) => {
                out.push(T_UINT32);
                encode_varint(u64::from(*value), out);
            }
            Data::Int64(value) => {
                out.push(T_INT64);
                encode_varint(*value as u64, out);
            }
            Data::Uint64(value) => {
                out.push(T_UINT64);
                encode_varint(*value, out);
            }
            Data::Ipv4(addr) => {
                out.push(T_IPV4);
                out.extend_from_slice(&addr.octets());
            }
            Data::Ipv6(addr) => {
                out.push(T_IPV6);
                out.extend_from_slice(&addr.octets());
            }
            Data::String(bytes) => {
                out.push(T_STRING);
                put_string(out, bytes);
            }
            Data::Binary(bytes) => {
                out.push(T_BINARY);
                put_string(out, bytes);
            }
        }
    }

    /// The integer value of an INT32, INT64, UINT32 or UINT64, widened to `i128`.
    pub(crate) fn as_integer(&self) -> Option<i128> {
        match self {
            Data::Int32(v) => Some(i128::from(*v)),
            Data::Uint32(v) => Some(i128::from(*v)),
            Data::Int64(v) => Some(i128::from(*v)),
            Data::Uint64(v) => Some(i128::from(*v)),
            _ => None,
        }
    }
}

/// Decodes one typed value from the start of `input`. Returns the value and the bytes used.
pub fn decode_data(input: &[u8]) -> Result<(Data, usize), Error> {
    let mut r = Reader::new(input);
    let data = decode_from(&mut r)?;
    Ok((data, input.len() - r.remaining()))
}

/// Decodes one typed value from a cursor.
pub(crate) fn decode_from(r: &mut Reader<'_>) -> Result<Data, Error> {
    let tag = r.u8()?;
    let flags = tag & 0xF0;
    match tag & 0x0F {
        T_NULL => Ok(Data::Null),
        // SPOE.txt 3.1: the value is the first flag bit. HAProxy's flt_spoe.c compares the
        // whole flags nibble with 0x10 instead, so the two differ only for non-standard flags.
        T_BOOL => Ok(Data::Bool(flags & FLAG_TRUE != 0)),
        T_INT32 => {
            let raw = r.varint()? as i64;
            let value = i32::try_from(raw).map_err(|_| Error::Malformed("INT32 out of range"))?;
            Ok(Data::Int32(value))
        }
        T_UINT32 => {
            let raw = r.varint()?;
            let value = u32::try_from(raw).map_err(|_| Error::Malformed("UINT32 out of range"))?;
            Ok(Data::Uint32(value))
        }
        T_INT64 => Ok(Data::Int64(r.varint()? as i64)),
        T_UINT64 => Ok(Data::Uint64(r.varint()?)),
        T_IPV4 => {
            let mut octets = [0u8; 4];
            octets.copy_from_slice(r.take(4)?);
            Ok(Data::Ipv4(Ipv4Addr::from(octets)))
        }
        T_IPV6 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(r.take(16)?);
            Ok(Data::Ipv6(Ipv6Addr::from(octets)))
        }
        T_STRING => Ok(Data::String(r.string()?.to_vec())),
        T_BINARY => Ok(Data::Binary(r.string()?.to_vec())),
        _ => Err(Error::Malformed("reserved data type")),
    }
}
