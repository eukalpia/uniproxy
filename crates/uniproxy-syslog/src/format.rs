//! Builds the bytes of one log line, byte-exact with HAProxy's `build_log_header`.
//!
//! The result is header plus message, truncated to `len - 1` bytes, without the trailing
//! LF. Transports add the framing they need: LF for datagrams and stdio, a length prefix
//! for TCP, nothing for rings. Because the LF is added afterwards, a line sent with its
//! LF is at most `len` bytes, as HAProxy's `__do_send_log` guarantees.

use crate::directive::LogDirective;
use crate::ident::Ident;
use crate::targets::LogRecord;
use uniproxy_time::{Civil, month_abbr};

use crate::types::{Format, Timestamp};

/// Renders one record for one directive. See the module docs for what is included.
pub fn render_line(directive: &LogDirective, ident: &Ident, rec: &LogRecord<'_>) -> Vec<u8> {
    // Level filtering and sampling happen in LogTargets. Here the level is capped by minlevel.
    // Ordering is numeric, so max() picks the less severe level, as HAProxy's MAX() does.
    let level = rec.level.max(directive.minlevel);
    let facility = directive.facility.value() as u32;
    let offset = i64::from(ident.tz_offset_secs.clamp(-86_399, 86_399));
    let local = Local::new(rec.timestamp, offset);

    let mut out: Vec<u8> = Vec::with_capacity(256 + rec.message.len().min(65535));
    match directive.format {
        Format::Local | Format::Rfc3164 => {
            push_pri(&mut out, facility * 8 + level as u32);
            push_legacy_time(&mut out, &local);
            if directive.format == Format::Rfc3164 {
                match ident.hostname.as_deref() {
                    Some(host) if !host.is_empty() => {
                        out.extend_from_slice(host.as_bytes());
                        out.push(b' ');
                    }
                    _ => out.extend_from_slice(b"localhost "),
                }
            }
            push_tag_and_pid(&mut out, rec, ident);
        }
        Format::Rfc5424 => {
            push_pri(&mut out, facility * 8 + level as u32);
            out.extend_from_slice(b"1 ");
            push_iso_time(&mut out, &local);
            out.push(b' ');
            push_or_nil(
                &mut out,
                ident.hostname.as_deref().filter(|h| !h.is_empty()),
            );
            push_or_nil(&mut out, Some(tag_of(rec, ident)).filter(|t| !t.is_empty()));
            out.extend_from_slice(ident.pid.to_string().as_bytes());
            out.push(b' ');
            // MSGID is always nil.
            out.extend_from_slice(b"- ");
            if rec.sd.is_empty() {
                out.extend_from_slice(b"- ");
            } else {
                out.extend_from_slice(rec.sd);
                out.push(b' ');
            }
        }
        Format::Priority => push_pri(&mut out, facility * 8 + level as u32),
        Format::Short => push_pri(&mut out, level as u32),
        Format::Timed => {
            push_pri(&mut out, level as u32);
            push_iso_time(&mut out, &local);
            out.push(b' ');
        }
        Format::Iso => {
            push_iso_time(&mut out, &local);
            out.push(b' ');
        }
        Format::Raw => {}
    }

    out.extend_from_slice(strip_trailing_lf_nul(rec.message));
    out.truncate(directive.len.saturating_sub(1));
    out
}

fn tag_of<'a>(rec: &LogRecord<'a>, ident: &'a Ident) -> &'a str {
    rec.tag.unwrap_or(ident.tag.as_str())
}

/// HAProxy removes trailing LF and NUL bytes from the message before sending.
fn strip_trailing_lf_nul(msg: &[u8]) -> &[u8] {
    let mut end = msg.len();
    while end > 0 && (msg[end - 1] == b'\n' || msg[end - 1] == 0) {
        end -= 1;
    }
    &msg[..end]
}

fn push_or_nil(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(v) => out.extend_from_slice(v.as_bytes()),
        None => out.push(b'-'),
    }
    out.push(b' ');
}

/// `tag[pid]: `, or nothing at all when the tag is empty.
fn push_tag_and_pid(out: &mut Vec<u8>, rec: &LogRecord<'_>, ident: &Ident) {
    let tag = tag_of(rec, ident);
    if tag.is_empty() {
        return;
    }
    out.extend_from_slice(tag.as_bytes());
    out.push(b'[');
    out.extend_from_slice(ident.pid.to_string().as_bytes());
    out.extend_from_slice(b"]: ");
}

fn push_pri(out: &mut Vec<u8>, pri: u32) {
    out.push(b'<');
    out.extend_from_slice(pri.to_string().as_bytes());
    out.push(b'>');
}

/// Local calendar fields for a timestamp shifted by the configured offset.
struct Local {
    civil: Civil,
    micros: u32,
    offset: i64,
}

impl Local {
    fn new(ts: Timestamp, offset: i64) -> Local {
        Local {
            civil: Civil::at(ts.secs() + offset),
            micros: ts.micros(),
            offset,
        }
    }
}

/// `Jan  2 03:04:05 ` (legacy RFC 3164 timestamp, day space-padded to two columns).
fn push_legacy_time(out: &mut Vec<u8>, t: &Local) {
    let c = &t.civil;
    let text = format!(
        "{} {:>2} {:02}:{:02}:{:02} ",
        month_abbr(c.month),
        c.day,
        c.hour,
        c.minute,
        c.second
    );
    out.extend_from_slice(text.as_bytes());
}

/// `2024-01-02T03:04:05.123456+00:00` (RFC 3339 with microseconds, no trailing space).
fn push_iso_time(out: &mut Vec<u8>, t: &Local) {
    let c = &t.civil;
    let sign = if t.offset < 0 { '-' } else { '+' };
    let abs = t.offset.unsigned_abs();
    let text = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}{}{:02}:{:02}",
        c.year,
        c.month,
        c.day,
        c.hour,
        c.minute,
        c.second,
        t.micros,
        sign,
        abs / 3600,
        abs % 3600 / 60
    );
    out.extend_from_slice(text.as_bytes());
}
