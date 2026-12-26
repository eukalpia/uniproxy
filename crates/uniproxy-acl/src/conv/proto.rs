//! Protocol buffers fields (configuration.txt 7.3.1: `protobuf`, `ungrpc`), decoded as
//! `include/haproxy/protobuf.h` does: a field is looked up by its dotted number path, and the
//! value is returned as bytes (the raw encoding) or as an integer, depending on the field type.
//!
//! Float and double fields are converted with C's float/double to integer conversion, which
//! truncates the value. Out-of-range values are undefined in C; here they saturate.

use std::borrow::Cow;

use super::{Data, PrepEnv, Prepared, Scratch, arg_literal, bytes_of};
use crate::ctx::Ctx;
use crate::sample::{Arg, Kind, Sample};

/// The declared type of a field. `Binary` returns the raw encoding of the field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PbType {
    Binary,
    Int32,
    UInt32,
    Int64,
    UInt64,
    Bool,
    Enum,
    SInt32,
    SInt64,
    Fixed32,
    SFixed32,
    Float,
    Fixed64,
    SFixed64,
    Double,
}

impl PbType {
    fn parse(name: &str) -> Option<PbType> {
        Some(match name {
            "int32" => PbType::Int32,
            "uint32" => PbType::UInt32,
            "sint32" => PbType::SInt32,
            "int64" => PbType::Int64,
            "uint64" => PbType::UInt64,
            "sint64" => PbType::SInt64,
            "bool" => PbType::Bool,
            "enum" => PbType::Enum,
            "fixed32" => PbType::Fixed32,
            "sfixed32" => PbType::SFixed32,
            "float" => PbType::Float,
            "fixed64" => PbType::Fixed64,
            "sfixed64" => PbType::SFixed64,
            "double" => PbType::Double,
            _ => return None,
        })
    }
}

/// The configured field path and type.
#[derive(Debug, Clone)]
pub struct ProtoSpec {
    ids: Vec<u32>,
    ftype: PbType,
}

/// The field number path, dotted (`59.1`). Every component is a decimal number.
fn parse_path(text: &str) -> Result<Vec<u32>, String> {
    if text.is_empty() {
        return Err("the field number is empty".into());
    }
    text.split('.')
        .map(|part| {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("'{text}' is not a dotted list of field numbers"));
            }
            part.parse::<u32>().map_err(|_| format!("field number '{part}' is out of range"))
        })
        .collect()
}

fn prep_spec(args: &[Arg]) -> Result<ProtoSpec, String> {
    let path = arg_literal(args, 0).ok_or("expects a field number")?;
    let ids = parse_path(&path)?;
    let ftype = match arg_literal(args, 1) {
        None => PbType::Binary,
        Some(name) => PbType::parse(&name).ok_or_else(|| format!("Wrong protocol buffer type '{name}'"))?,
    };
    Ok(ProtoSpec { ids, ftype })
}

pub fn prep_protobuf(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    Ok(Data::Proto(Box::new(prep_spec(args)?)))
}

pub fn prep_ungrpc(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    Ok(Data::Proto(Box::new(prep_spec(args)?)))
}

/// The output type of the configured converter: an integer for the numeric field types.
pub fn output_kind(spec: &ProtoSpec) -> Kind {
    if spec.ftype == PbType::Binary { Kind::Bin } else { Kind::Int }
}

/// A decoded value: the raw bytes of the field, or an integer.
#[derive(Debug, PartialEq)]
enum Value<'a> {
    Bin(&'a [u8]),
    Int(i64),
}

/// Decodes the varint at the front of `buf` and advances past it. An empty buffer, a varint cut
/// short, or a varint overflowing 64 bits is rejected.
fn decode_varint(buf: &mut &[u8]) -> Option<u64> {
    if buf.is_empty() {
        return None;
    }
    let mut val = 0u64;
    let mut shift = 0u32;
    while let Some((&b, rest)) = buf.split_first() {
        *buf = rest;
        if shift == 63 && b > 1 {
            return None;
        }
        val |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(val);
        }
        if buf.is_empty() {
            return None;
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
    None
}

/// The number of bytes of the varint at the front of `buf` (its raw encoding), or `None`.
fn varint_len(buf: &[u8]) -> Option<usize> {
    let mut rest = buf;
    decode_varint(&mut rest)?;
    Some(buf.len() - rest.len())
}

/// Stores a field of wire type `wire` whose payload starts at `buf`, as type `ftype`. `vlen` is
/// the length of a length-delimited payload.
fn store(ftype: PbType, wire: u64, buf: &[u8], vlen: u64) -> Option<Value<'_>> {
    match wire {
        // varint
        0 => {
            if ftype == PbType::Binary {
                let n = varint_len(buf)?;
                return Some(Value::Bin(&buf[..n]));
            }
            let mut rest = buf;
            let v = decode_varint(&mut rest)?;
            match ftype {
                PbType::Int32 | PbType::UInt32 | PbType::Int64 | PbType::UInt64 | PbType::Bool | PbType::Enum => {
                    Some(Value::Int(v as i64))
                }
                // zigzag decoding
                PbType::SInt32 | PbType::SInt64 => Some(Value::Int(((v >> 1) as i64) ^ -((v & 1) as i64))),
                _ => None,
            }
        }
        // 64-bit
        1 => {
            let raw: [u8; 8] = buf.get(..8)?.try_into().ok()?;
            match ftype {
                PbType::Binary => Some(Value::Bin(&buf[..8])),
                PbType::Fixed64 | PbType::SFixed64 => Some(Value::Int(i64::from_le_bytes(raw))),
                // A double converted to an integer, as protobuf.h does.
                PbType::Double => Some(Value::Int(f64::from_le_bytes(raw) as u64 as i64)),
                _ => None,
            }
        }
        // length-delimited
        2 => {
            if ftype != PbType::Binary {
                return None;
            }
            let n = usize::try_from(vlen).ok()?;
            Some(Value::Bin(buf.get(..n)?))
        }
        // 32-bit
        5 => {
            let raw: [u8; 4] = buf.get(..4)?.try_into().ok()?;
            match ftype {
                PbType::Binary => Some(Value::Bin(&buf[..4])),
                PbType::Fixed32 => Some(Value::Int(i64::from(u32::from_le_bytes(raw)))),
                PbType::SFixed32 => Some(Value::Int(i64::from(i32::from_le_bytes(raw)))),
                PbType::Float => Some(Value::Int(i64::from(f32::from_le_bytes(raw) as u32))),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Skips the payload of a field of wire type `wire` at the front of `buf`. The group wire types
/// (3, 4) and the reserved ones have no payload to skip, so they fail, as in C.
fn skip(wire: u64, buf: &mut &[u8], vlen: u64) -> Option<()> {
    match wire {
        0 => {
            decode_varint(buf)?;
        }
        1 => *buf = buf.get(8..)?,
        2 => {
            let n = usize::try_from(vlen).ok()?;
            *buf = buf.get(n..)?;
        }
        5 => *buf = buf.get(4..)?,
        _ => return None,
    }
    Some(())
}

/// Finds the field at `ids` in the message `buf` (protobuf.h, protobuf_field_lookup). Each
/// step into a sub-message narrows the search to its payload.
fn lookup<'a>(ids: &[u32], ftype: PbType, buf: &'a [u8]) -> Option<Value<'a>> {
    let mut rest = buf;
    let mut depth = 0;
    while !rest.is_empty() && depth < ids.len() {
        let key = decode_varint(&mut rest)?;
        let wire = key & 7;
        // The field number is an unsigned int in C: the key is truncated to 32 bits.
        let field = (key >> 3) as u32;
        let found = field == ids[depth];
        let mut vlen = 0u64;
        if wire == 2 {
            vlen = decode_varint(&mut rest)?;
            if vlen > rest.len() as u64 {
                return None;
            }
        }
        if found {
            if depth == ids.len() - 1 {
                return store(ftype, wire, rest, vlen);
            }
            if wire != 2 {
                // A scalar where a sub-message is expected: an anomaly, not found.
                return None;
            }
            let n = vlen as usize;
            rest = &rest[..n];
            depth += 1;
            continue;
        }
        skip(wire, &mut rest, vlen)?;
    }
    None
}

/// `ungrpc`: the input is a sequence of gRPC messages (a compressed flag, a 4-byte big-endian
/// length, then the protobuf message). The first uncompressed message that has the field
/// supplies the value. A message is only looked at while more than 5 bytes remain, as in C.
fn grpc_lookup<'a>(ids: &[u32], ftype: PbType, data: &'a [u8]) -> Option<Value<'a>> {
    let mut pos = 0usize;
    while data.len() - pos > 5 {
        let compressed = data[pos];
        if compressed > 1 {
            return None;
        }
        let len = u32::from_be_bytes([data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4]]) as usize;
        pos += 5;
        if data.len() - pos < len {
            return None;
        }
        if compressed == 0
            && let Some(v) = lookup(ids, ftype, &data[pos..pos + len])
        {
            return Some(v);
        }
        pos += len;
    }
    None
}

fn to_sample(v: Option<Value<'_>>) -> Option<Sample<'static>> {
    match v? {
        Value::Bin(b) => Some(Sample::Bin(Cow::Owned(b.to_vec()))),
        Value::Int(i) => Some(Sample::Int(i)),
    }
}

pub fn c_protobuf<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Proto(spec) = &p.data else { return None };
    let data = bytes_of(s)?;
    to_sample(lookup(&spec.ids, spec.ftype, &data))
}

pub fn c_ungrpc<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Proto(spec) = &p.data else { return None };
    let data = bytes_of(s)?;
    to_sample(grpc_lookup(&spec.ids, spec.ftype, &data))
}
