//! `limits.http2` and `limits.http2_upstream`. Each value has a bound: above it the value is
//! an error, because a larger one would let a single client make the proxy hold more memory,
//! or give the rapid reset and HPACK attacks room.

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Entry, Node};
use crate::value;

use super::util::{bool_value, fields, get, typed};

pub(super) const HTTP2_KEYS: &[&str] = &[
    "enabled",
    "max_streams",
    "initial_window",
    "max_frame_size",
    "header_table_size",
    "max_total_streams",
    "max_resets_per_second",
    "glitches_threshold",
    "log_errors",
    "connection_window",
    "websocket",
];
pub(super) const HTTP2_UPSTREAM_KEYS: &[&str] = &["max_streams", "initial_window", "connection_window", "glitches_threshold", "max_frame_size"];

/// `limits.http2: { enabled, max_streams, ... }`.
pub(super) fn decode_http2(d: &mut Diags, node: &Node) -> Option<Http2> {
    let entries = fields(d, node, HTTP2_KEYS)?;
    let base = Http2::default();
    let mut ok = true;
    let log_errors = match get(entries, "log_errors") {
        Some(e) => match typed(d, &e.value, value::parse_h2_errors) {
            Some(which) => which,
            None => {
                ok = false;
                base.log_errors
            }
        },
        None => base.log_errors,
    };
    let http2 = Http2 {
        log_errors,
        enabled: flag(d, entries, "enabled", base.enabled, &mut ok),
        websocket: flag(d, entries, "websocket", base.websocket, &mut ok),
        max_streams: count(d, entries, "max_streams", 1, 10_000, base.max_streams, &mut ok),
        initial_window: size(d, entries, "initial_window", 65_535, 1 << 20, base.initial_window, &mut ok),
        max_frame_size: size(d, entries, "max_frame_size", 16_384, 1 << 20, base.max_frame_size, &mut ok),
        header_table_size: size(d, entries, "header_table_size", 0, 64 << 10, base.header_table_size, &mut ok),
        max_total_streams: optional_count(d, entries, "max_total_streams", 1, 10_000_000, &mut ok),
        max_resets_per_second: count(d, entries, "max_resets_per_second", 1, 1000, base.max_resets_per_second, &mut ok),
        glitches_threshold: count(d, entries, "glitches_threshold", 1, 100_000, base.glitches_threshold, &mut ok),
        connection_window: size(d, entries, "connection_window", 64 << 10, 4 << 20, base.connection_window, &mut ok),
    };
    ok.then_some(http2)
}

/// `limits.http2_upstream: { max_streams, initial_window, connection_window, glitches_threshold }`.
pub(super) fn decode_http2_upstream(d: &mut Diags, node: &Node) -> Option<Http2Upstream> {
    let entries = fields(d, node, HTTP2_UPSTREAM_KEYS)?;
    let base = Http2Upstream::default();
    let mut ok = true;
    let up = Http2Upstream {
        max_streams: count(d, entries, "max_streams", 1, 10_000, base.max_streams, &mut ok),
        initial_window: size(d, entries, "initial_window", 65_535, 1 << 20, base.initial_window, &mut ok),
        connection_window: size(d, entries, "connection_window", 64 << 10, 16 << 20, base.connection_window, &mut ok),
        glitches_threshold: count(d, entries, "glitches_threshold", 1, 100_000, base.glitches_threshold, &mut ok),
        max_frame_size: size(d, entries, "max_frame_size", 16_384, (1 << 24) - 1, base.max_frame_size, &mut ok),
    };
    ok.then_some(up)
}

pub(super) fn flag(d: &mut Diags, entries: &[Entry], key: &str, default: bool, ok: &mut bool) -> bool {
    match get(entries, key) {
        Some(e) => bool_value(d, &e.value).unwrap_or_else(|| {
            *ok = false;
            default
        }),
        None => default,
    }
}

pub(super) fn count(d: &mut Diags, entries: &[Entry], key: &str, min: u32, max: u32, default: u32, ok: &mut bool) -> u32 {
    match get(entries, key) {
        Some(e) => typed(d, &e.value, |s| value::parse_count_in(s, key, min, max)).unwrap_or_else(|| {
            *ok = false;
            default
        }),
        None => default,
    }
}

pub(super) fn size(d: &mut Diags, entries: &[Entry], key: &str, min: u64, max: u64, default: u32, ok: &mut bool) -> u32 {
    match get(entries, key) {
        Some(e) => typed(d, &e.value, |s| value::parse_size_between(s, key, min, max)).unwrap_or_else(|| {
            *ok = false;
            default
        }),
        None => default,
    }
}

pub(super) fn optional_count(d: &mut Diags, entries: &[Entry], key: &str, min: u32, max: u32, ok: &mut bool) -> Option<u32> {
    let e = get(entries, key)?;
    let v = typed(d, &e.value, |s| value::parse_count_in(s, key, min, max));
    if v.is_none() {
        *ok = false;
    }
    v
}
