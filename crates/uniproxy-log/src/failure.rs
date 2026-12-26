//! Lines about a connection that failed before any request: a TLS handshake or a PROXY header
//! (HAProxy 8.2.5). They use a short fixed layout unless `error-log-format` gives another one.

use std::time::SystemTime;

use uniproxy_addr::Addr;

use crate::access::push_json_str;
use crate::line::LineBuf;
use crate::{Level, LogHandle};

/// One failed connection.
#[derive(Debug, Clone, Copy)]
pub struct FailRecord<'a> {
    /// When it failed.
    pub ts: SystemTime,
    /// Client peer address; that of the listener if it is a unix socket.
    pub client: Addr,
    /// Name of the listener that accepted the connection.
    pub frontend: &'a str,
    /// What went wrong.
    pub message: &'a str,
}

/// Writes the short layout (without a trailing newline):
///
/// ```text
/// <ts> <client> <frontend> <message>
/// ```
///
/// Example: `2023-11-14T22:13:20.123Z 192.0.2.7:40000 https-in Connection error during SSL handshake`
///
/// A control byte of the message is written as `#XX`.
pub fn format_failure_default(rec: &FailRecord<'_>, lb: &mut LineBuf<'_>) {
    lb.push_timestamp(rec.ts);
    lb.push_str(" ");
    lb.push_addr(rec.client);
    lb.push_str(" ");
    lb.push_escaped(rec.frontend);
    lb.push_str(" ");
    lb.push_logline(rec.message.as_bytes());
}

/// Writes one JSON object (without a trailing newline):
///
/// ```text
/// {"ts":"...","client":"ip:port","frontend":"...","message":"..."}
/// ```
///
/// Strings are escaped as in [`format_json`](crate::format_json).
pub fn format_failure_json(rec: &FailRecord<'_>, lb: &mut LineBuf<'_>) {
    lb.push_str("{\"ts\":\"");
    lb.push_timestamp(rec.ts);
    lb.push_str("\",\"client\":\"");
    lb.push_addr(rec.client);
    lb.push_str("\",\"frontend\":");
    push_json_str(lb, rec.frontend);
    lb.push_str(",\"message\":");
    push_json_str(lb, rec.message);
    lb.push_str("}");
}

/// Writes a failure line at `level` in the short layout, or as JSON when `json` is set, with the
/// structured data `sd` for the syslog targets. Like every log call it never waits, and the line is
/// dropped and counted when the ring is full.
pub fn log_failure(log: &LogHandle, level: Level, sd: &[u8], rec: &FailRecord<'_>, json: bool) {
    log.log_sd_at(
        level,
        |lb| lb.push_logline(sd),
        |lb| if json { format_failure_json(rec, lb) } else { format_failure_default(rec, lb) },
    );
}
