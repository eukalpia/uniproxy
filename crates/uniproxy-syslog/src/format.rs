//! Builds the bytes of one log line, byte-exact with HAProxy's `build_log_header`, except that
//! control bytes of the text (which clients choose) are written as `#HH`, so that none of them
//! can begin a line or a message.
//!
//! The result is header plus message, truncated to `len - 1` bytes, without the trailing
//! LF. Transports add the framing they need: LF for datagrams and stdio, a length prefix
//! for TCP, nothing for rings. Because the LF is added afterwards, a line sent with its
//! LF is at most `len` bytes, as HAProxy's `__do_send_log` guarantees.

use uniproxy_time::{Civil, month_abbr};

use crate::directive::LogDirective;
use crate::ident::Ident;
use crate::message::{Received, ReceivedTime};
use crate::targets::LogRecord;
use crate::types::{Facility, Format, Level, Timestamp};

/// Renders one record for one directive. See the module docs for what is included.
pub fn render_line(directive: &LogDirective, ident: &Ident, rec: &LogRecord<'_>) -> Vec<u8> {
    let pid = ident.pid.to_string();
    let header = Header {
        facility: directive.facility,
        level: rec.level,
        time: ReceivedTime::None,
        host: ident.hostname.as_deref().unwrap_or("").as_bytes(),
        tag: rec.tag.unwrap_or(&ident.tag).as_bytes(),
        pid: pid.as_bytes(),
        msgid: b"",
        sd: rec.sd,
    };
    render(directive, directive.format, &header, &Local::of(rec.timestamp, ident), rec.message)
}

/// Renders a message that somebody sent, `host` in the place of its host name. It keeps the
/// header it came with, in the format of the directive; if the directive does not give one, in
/// the format it came in. `now` stands for a time that it does not say.
pub(crate) fn render_received(directive: &LogDirective, ident: &Ident, got: &Received<'_>, host: &[u8], now: Timestamp) -> Vec<u8> {
    let header = Header {
        facility: got.priority.map_or(directive.facility, |(facility, _)| facility),
        level: got.level(),
        time: got.time,
        host,
        tag: got.tag,
        pid: got.pid,
        msgid: got.msgid,
        sd: got.sd,
    };
    render(directive, format_of(directive, got, host), &header, &Local::of(now, ident), got.text)
}

fn format_of(directive: &LogDirective, got: &Received<'_>, host: &[u8]) -> Format {
    if directive.format_given {
        return directive.format;
    }
    match got.time {
        ReceivedTime::Unknown | ReceivedTime::Iso(_) if !host.is_empty() => Format::Rfc5424,
        _ if !host.is_empty() => Format::Rfc3164,
        _ if !got.tag.is_empty() => Format::Local,
        _ if got.priority.is_some() => Format::Priority,
        _ => Format::Raw,
    }
}

/// Whether a received message tells anything in the format of the directive: its structured data may be all
/// that it has (RFC 5424, 6.4: the text is optional).
pub(crate) fn is_worth_sending(directive: &LogDirective, got: &Received<'_>, host: &[u8]) -> bool {
    !strip_trailing_lf_nul(got.text).is_empty() || (!got.sd.is_empty() && format_of(directive, got, host) == Format::Rfc5424)
}

/// What a header is made of. An empty field: there is none.
struct Header<'a> {
    facility: Facility,
    level: Level,
    /// `None`: the time given with it.
    time: ReceivedTime<'a>,
    host: &'a [u8],
    tag: &'a [u8],
    pid: &'a [u8],
    msgid: &'a [u8],
    sd: &'a [u8],
}

fn render(directive: &LogDirective, format: Format, h: &Header<'_>, now: &Local, message: &[u8]) -> Vec<u8> {
    // Level filtering and sampling happen in LogTargets. Here the level is capped by minlevel.
    // Ordering is numeric, so max() picks the less severe level, as HAProxy's MAX() does.
    let level = h.level.max(directive.minlevel) as u32;
    let priority = u32::from(h.facility.value()) * 8 + level;
    let mut out: Vec<u8> = Vec::with_capacity(256 + message.len().min(65535));
    match format {
        Format::Local | Format::Rfc3164 => {
            push_pri(&mut out, priority);
            push_legacy_time(&mut out, h.time, now);
            if format == Format::Rfc3164 {
                if h.host.is_empty() {
                    out.extend_from_slice(b"localhost");
                } else {
                    push_escaped(&mut out, h.host);
                }
                out.push(b' ');
            }
            // `tag[pid]: `, or nothing at all when there is no tag.
            if !h.tag.is_empty() {
                push_escaped(&mut out, h.tag);
                if !h.pid.is_empty() {
                    out.push(b'[');
                    push_escaped(&mut out, h.pid);
                    out.push(b']');
                }
                out.extend_from_slice(b": ");
            }
        }
        Format::Rfc5424 => {
            push_pri(&mut out, priority);
            out.extend_from_slice(b"1 ");
            match h.time {
                ReceivedTime::Unknown => out.extend_from_slice(b"- "),
                time => push_iso_time(&mut out, time, now),
            }
            for field in [h.host, h.tag, h.pid, h.msgid] {
                if field.is_empty() {
                    out.push(b'-');
                } else {
                    push_field(&mut out, field);
                }
                out.push(b' ');
            }
            // (The values in it are UTF-8.)
            push_escaped(&mut out, if h.sd.is_empty() { b"-" } else { h.sd });
            out.push(b' ');
        }
        Format::Priority => push_pri(&mut out, priority),
        Format::Short => push_pri(&mut out, level),
        Format::Timed => {
            push_pri(&mut out, level);
            push_iso_time(&mut out, h.time, now);
        }
        Format::Iso => push_iso_time(&mut out, h.time, now),
        Format::Raw => {}
    }

    push_escaped(&mut out, strip_trailing_lf_nul(message));
    out.truncate(directive.len.saturating_sub(1));
    out
}

/// Writes `text` with every control byte but a tab as `#` and two hex digits. The text comes from
/// clients (a path, a user agent, a received header), and none of its bytes may begin a line or a
/// message of its own: a receiver would take that for a second message.
pub(crate) fn push_escaped(out: &mut Vec<u8>, text: &[u8]) {
    push_without(out, text, |b| b < 0x20 && b != b'\t' || b == 0x7f);
}

/// A field of the header of RFC 5424, which has visible ASCII only.
fn push_field(out: &mut Vec<u8>, field: &[u8]) {
    push_without(out, field, |b| !b.is_ascii_graphic());
}

fn push_without(out: &mut Vec<u8>, text: &[u8], is_escaped: impl Fn(u8) -> bool) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    // (Without a jump for each byte: lines are long, and nearly none has any.)
    if !text.iter().fold(false, |any, b| any | is_escaped(*b)) {
        return out.extend_from_slice(text);
    }
    for &b in text {
        if is_escaped(b) {
            out.extend_from_slice(&[b'#', HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]);
        } else {
            out.push(b);
        }
    }
}

/// HAProxy removes trailing LF and NUL bytes from the message before sending.
pub(crate) fn strip_trailing_lf_nul(msg: &[u8]) -> &[u8] {
    let mut end = msg.len();
    while end > 0 && (msg[end - 1] == b'\n' || msg[end - 1] == 0) {
        end -= 1;
    }
    &msg[..end]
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
    fn of(ts: Timestamp, ident: &Ident) -> Local {
        let offset = i64::from(ident.tz_offset_secs.clamp(-86_399, 86_399));
        Local {
            civil: Civil::at(ts.secs() + offset),
            micros: ts.micros(),
            offset,
        }
    }
}

/// `Jan  2 03:04:05 ` (legacy RFC 3164 timestamp, day space-padded to two columns).
fn push_legacy_time(out: &mut Vec<u8>, time: ReceivedTime<'_>, now: &Local) {
    let c = &now.civil;
    let text = match time {
        ReceivedTime::Legacy(t) => {
            out.extend_from_slice(t);
            out.push(b' ');
            return;
        }
        ReceivedTime::Iso(t) => {
            let two = |at: usize| (t[at] - b'0') * 10 + (t[at + 1] - b'0');
            let clock = String::from_utf8_lossy(&t[11..19]);
            format!("{} {:>2} {clock} ", month_abbr(u32::from(two(5)).clamp(1, 12)), two(8))
        }
        ReceivedTime::None | ReceivedTime::Unknown => {
            format!("{} {:>2} {:02}:{:02}:{:02} ", month_abbr(c.month), c.day, c.hour, c.minute, c.second)
        }
    };
    out.extend_from_slice(text.as_bytes());
}

/// `2024-01-02T03:04:05.123456+00:00 ` (RFC 3339, our own times with microseconds).
fn push_iso_time(out: &mut Vec<u8>, time: ReceivedTime<'_>, now: &Local) {
    let c = &now.civil;
    let text = match time {
        ReceivedTime::Iso(t) => {
            out.extend_from_slice(t);
            out.push(b' ');
            return;
        }
        ReceivedTime::Legacy(t) => {
            // It says neither the year nor the zone: `-00:00` of RFC 3339 tells that. A month
            // that has not come yet is one of the last year.
            let month = Received::month(t);
            let year = c.year - i64::from(month > c.month);
            let day = (t[4].max(b'0') - b'0') * 10 + (t[5] - b'0');
            let clock = String::from_utf8_lossy(&t[7..]);
            format!("{year:04}-{month:02}-{day:02}T{clock}-00:00 ")
        }
        ReceivedTime::None | ReceivedTime::Unknown => {
            let sign = if now.offset < 0 { '-' } else { '+' };
            let abs = now.offset.unsigned_abs();
            format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}{sign}{:02}:{:02} ",
                c.year,
                c.month,
                c.day,
                c.hour,
                c.minute,
                c.second,
                now.micros,
                abs / 3600,
                abs % 3600 / 60
            )
        }
    };
    out.extend_from_slice(text.as_bytes());
}
