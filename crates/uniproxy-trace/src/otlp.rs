//! `ExportTraceServiceRequest` of OTLP/HTTP in protobuf, written by hand: the few messages of
//! `opentelemetry/proto/{collector/trace,trace,common,resource}/v1` that spans need.

use crate::{Span, Value};

const VARINT: u8 = 0;
const FIXED64: u8 = 1;
const LEN: u8 = 2;
const FIXED32: u8 = 5;

/// `flags` of a span: whether it is known if the parent is remote, and that it is.
const HAS_IS_REMOTE: u32 = 0x100;
const IS_REMOTE: u32 = 0x200;
/// `Status.code`.
const ERROR: u64 = 2;

fn varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn tag(out: &mut Vec<u8>, field: u32, wire: u8) {
    varint(out, u64::from(field << 3 | u32::from(wire)));
}

fn bytes(out: &mut Vec<u8>, field: u32, value: &[u8]) {
    tag(out, field, LEN);
    varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

/// A field that holds a message, which `write` writes.
fn message(out: &mut Vec<u8>, field: u32, write: impl FnOnce(&mut Vec<u8>)) {
    let mut inner = Vec::with_capacity(64);
    write(&mut inner);
    bytes(out, field, &inner);
}

/// A `KeyValue`.
fn attribute(out: &mut Vec<u8>, field: u32, key: &str, value: &Value) {
    message(out, field, |kv| {
        bytes(kv, 1, key.as_bytes());
        message(kv, 2, |any| match value {
            Value::Str(s) => bytes(any, 1, s.as_bytes()),
            Value::Int(n) => {
                tag(any, 3, VARINT);
                varint(any, *n as u64);
            }
        });
    });
}

fn span(out: &mut Vec<u8>, s: &Span) {
    bytes(out, 1, &s.trace_id);
    bytes(out, 2, &s.span_id);
    if let Some(state) = &s.trace_state {
        bytes(out, 3, state.as_bytes());
    }
    if let Some(parent) = &s.parent {
        bytes(out, 4, parent);
    }
    bytes(out, 5, s.name.as_bytes());
    tag(out, 6, VARINT);
    varint(out, s.kind as u64);
    for (field, time) in [(7, s.start), (8, s.end)] {
        tag(out, field, FIXED64);
        out.extend_from_slice(&time.to_le_bytes());
    }
    for (key, value) in &s.attributes {
        attribute(out, 9, key, value);
    }
    if s.failed {
        message(out, 15, |status| {
            tag(status, 3, VARINT);
            varint(status, ERROR);
        });
    }
    let remote = if s.remote_parent { IS_REMOTE } else { 0 };
    tag(out, 16, FIXED32);
    out.extend_from_slice(&(u32::from(s.flags) | HAS_IS_REMOTE | remote).to_le_bytes());
}

/// The body of one export: one resource with these attributes, one scope with all the spans.
pub fn export_request(resource: &[(String, String)], scope: (&str, &str), spans: &[Span]) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + spans.len() * 320);
    message(&mut out, 1, |resource_spans| {
        message(resource_spans, 1, |r| {
            for (key, value) in resource {
                attribute(r, 1, key, &Value::Str(value.clone()));
            }
        });
        message(resource_spans, 2, |scope_spans| {
            message(scope_spans, 1, |s| {
                bytes(s, 1, scope.0.as_bytes());
                bytes(s, 2, scope.1.as_bytes());
            });
            for one in spans {
                message(scope_spans, 2, |out| span(out, one));
            }
        });
    });
    out
}
