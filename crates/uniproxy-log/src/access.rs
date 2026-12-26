//! Access-log record and its two layouts.

use std::time::{Duration, SystemTime};

use uniproxy_addr::Addr;

use crate::line::{LineBuf, Target};

/// One finished request, or connection of a TCP listener, as the proxy knows it at the end.
#[derive(Debug, Clone, Copy)]
pub struct AccessRecord<'a> {
    /// When it ended.
    pub ts: SystemTime,
    /// Client peer address; that of the listener if it is a unix socket.
    pub client: Addr,
    /// Name of the listener that accepted the request.
    pub frontend: &'a str,
    /// Name of the backend that handled the request, or `-`.
    pub backend: &'a str,
    /// Upstream server address, if one was selected.
    pub server: Option<Addr>,
    /// `None`: a connection of a TCP listener.
    pub request: Option<Request<'a>>,
    /// Bytes received from the client.
    pub bytes_in: u64,
    /// Bytes sent to the client.
    pub bytes_out: u64,
    /// Datagrams from the client and to it. `None`: it was a connection.
    pub datagrams: Option<(u64, u64)>,
    /// Total time from accept to end of response.
    pub duration: Duration,
    /// Two-letter termination state, for example `--` for normal completion.
    pub termination: &'a str,
}

/// What a client has asked for, and the answer.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// Request method.
    pub method: &'a str,
    /// Request target (path and query).
    pub path: &'a str,
    /// Response status code.
    pub status: u16,
}

/// Writes the default layout (without a trailing newline; [`LogHandle::log`](crate::LogHandle::log) adds it):
///
/// ```text
/// <ts> <client> <frontend> <backend>/<server> <status> <bytes_in> <bytes_out> <ms> <termination> "<method> <path>"
/// ```
///
/// Example:
///
/// ```text
/// 2023-11-14T22:13:20.123Z 192.0.2.7:40000 https-in api/10.1.2.3:8080 200 123 4567 12.345 -- "GET /v1/items?id=7"
/// ```
///
/// - `ts`: RFC 3339, UTC, milliseconds, always `Z`.
/// - `client`, `server`: `ip:port`, IPv6 as `[ip]:port`, or `unix:/path`. `server` is `-` when no upstream was chosen.
/// - `frontend`, `backend`, `termination`, `method`, `path`: escaped with
///   [`LineBuf::push_escaped`], so they never contain spaces or control characters.
/// - `ms`: duration in milliseconds with microsecond precision.
/// - Without a request, `status` is `-` and the line ends after `termination`.
pub fn format_default(rec: &AccessRecord<'_>, lb: &mut LineBuf<'_>) {
    lb.push_timestamp(rec.ts);
    lb.push_str(" ");
    lb.push_addr(rec.client);
    lb.push_str(" ");
    lb.push_escaped(rec.frontend);
    lb.push_str(" ");
    lb.push_escaped(rec.backend);
    lb.push_str("/");
    match rec.server {
        Some(s) => lb.push_addr(s),
        None => lb.push_str("-"),
    }
    lb.push_str(" ");
    match rec.request {
        Some(r) => lb.push_u64(u64::from(r.status)),
        None => lb.push_str("-"),
    }
    lb.push_str(" ");
    lb.push_u64(rec.bytes_in);
    lb.push_str(" ");
    lb.push_u64(rec.bytes_out);
    lb.push_str(" ");
    lb.push_millis(rec.duration);
    lb.push_str(" ");
    lb.push_escaped(rec.termination);
    if let Some((up, down)) = rec.datagrams {
        lb.push_str(" ");
        lb.push_u64(up);
        lb.push_str("/");
        lb.push_u64(down);
    }
    if let Some(r) = rec.request {
        lb.push_str(" \"");
        lb.push_escaped(r.method);
        lb.push_str(" ");
        lb.push_escaped(r.path);
        lb.push_str("\"");
    }
}

/// Writes one JSON object (without a trailing newline):
///
/// ```text
/// {"ts":"...","client":"ip:port","frontend":"...","backend":"...","server":"ip:port"|null,
///  "method":"...","path":"...","status":N,"bytes_in":N,"bytes_out":N,"duration_us":N,"termination":"..."}
/// ```
///
/// Without a request there is no `method`, `path` and `status`. A session of datagrams has `datagrams_in` and
/// `datagrams_out` after the bytes.
/// String values are escaped per RFC 8259: `"`, `\`, the short forms `\n \r \t`,
/// other control characters, DEL and the C1 range (U+0080..U+009F) as `\u00XX`.
/// All other text is written as UTF-8.
pub fn format_json(rec: &AccessRecord<'_>, lb: &mut LineBuf<'_>) {
    format_json_with(rec, &[], lb);
}

/// The same with more fields at its end, as [`push_json_field`] writes them.
pub fn format_json_with(rec: &AccessRecord<'_>, more: &[u8], lb: &mut LineBuf<'_>) {
    lb.push_str("{\"ts\":\"");
    lb.push_timestamp(rec.ts);
    lb.push_str("\",\"client\":\"");
    lb.push_addr(rec.client);
    lb.push_str("\",\"frontend\":");
    push_json_str(lb, rec.frontend);
    lb.push_str(",\"backend\":");
    push_json_str(lb, rec.backend);
    lb.push_str(",\"server\":");
    match rec.server {
        Some(s) => {
            lb.push_str("\"");
            lb.push_addr(s);
            lb.push_str("\"");
        }
        None => lb.push_str("null"),
    }
    if let Some(r) = rec.request {
        lb.push_str(",\"method\":");
        push_json_str(lb, r.method);
        lb.push_str(",\"path\":");
        push_json_str(lb, r.path);
        lb.push_str(",\"status\":");
        lb.push_u64(u64::from(r.status));
    }
    lb.push_str(",\"bytes_in\":");
    lb.push_u64(rec.bytes_in);
    lb.push_str(",\"bytes_out\":");
    lb.push_u64(rec.bytes_out);
    if let Some((up, down)) = rec.datagrams {
        lb.push_str(",\"datagrams_in\":");
        lb.push_u64(up);
        lb.push_str(",\"datagrams_out\":");
        lb.push_u64(down);
    }
    lb.push_str(",\"duration_us\":");
    lb.push_u64(rec.duration.as_micros().min(u128::from(u64::MAX)) as u64);
    lb.push_str(",\"termination\":");
    push_json_str(lb, rec.termination);
    lb.put(more);
    lb.push_str("}");
}

/// The names of the fields that a line may have by itself.
pub const JSON_FIELDS: [&str; 14] =
    ["ts", "client", "frontend", "backend", "server", "method", "path", "status", "bytes_in", "bytes_out", "datagrams_in", "datagrams_out", "duration_us", "termination"];

/// Appends `,"name":"value"` to `out`, escaped as [`format_json`] escapes. What is not UTF-8 in the value is
/// shown as U+FFFD.
pub fn push_json_field(out: &mut Vec<u8>, name: &str, value: &[u8]) {
    let mut lb = LineBuf { target: Target::Mem(std::mem::take(out)) };
    lb.push_str(",");
    push_json_str(&mut lb, name);
    lb.push_str(":");
    push_json_str(&mut lb, &String::from_utf8_lossy(value));
    if let Target::Mem(done) = lb.target {
        *out = done;
    }
}

pub(crate) fn push_json_str(lb: &mut LineBuf<'_>, s: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    lb.push_str("\"");
    for c in s.chars() {
        match c {
            '"' => lb.push_str("\\\""),
            '\\' => lb.push_str("\\\\"),
            '\n' => lb.push_str("\\n"),
            '\r' => lb.push_str("\\r"),
            '\t' => lb.push_str("\\t"),
            c if (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32)) => {
                let v = c as u32 as u8;
                let esc = [
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(v >> 4) as usize],
                    HEX[(v & 0xf) as usize],
                ];
                lb.push_str(std::str::from_utf8(&esc).expect("ASCII"));
            }
            c => {
                let mut b = [0u8; 4];
                lb.push_str(c.encode_utf8(&mut b));
            }
        }
    }
    lb.push_str("\"");
}

/// Whether something went wrong with a request or a connection that ended with these
/// `termination` letters after so many `retries`. Not if the proxy has answered by itself (`L`):
/// it was told to. This is what HAProxy's `dontlog-normal` and `log-separate-errors` go by;
/// requests answered with 5xx count too.
pub fn is_anomaly(termination: &str, retries: u32) -> bool {
    match termination.as_bytes().first() {
        None | Some(b'-') => retries > 0,
        Some(b'L') => false,
        Some(_) => true,
    }
}
