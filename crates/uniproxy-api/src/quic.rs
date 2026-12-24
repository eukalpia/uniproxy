//! `show quic`: the QUIC connections of clients, and how they are written. The words of the
//! command and its texts are those of HAProxy; the columns of `oneline` keep its legend, and what
//! the library does not tell is written as `-`.

use std::fmt::Write;
use std::time::Duration;

use crate::command::Command;
use crate::sess::{SessionRows, age, parse_id};

/// What `show quic` is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicQuery {
    pub format: QuicFormat,
    pub filter: QuicFilter,
}

/// How the connections are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicFormat {
    /// `oneline`, or `full` when one connection is asked for by its id.
    Default,
    Oneline,
    /// One line for each request.
    Stream,
    /// The sections named by a bit set of [`LEVEL_TP`] and the others.
    Levels(u8),
}

/// Which connections are listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicFilter {
    /// The open ones.
    Default,
    /// The open and the closing ones.
    All,
    /// The closing ones.
    Closing,
    /// Backend connections: there is no QUIC to servers, so none are listed.
    Backend,
    /// The one with this id.
    Id(u64),
}

pub const LEVEL_TP: u8 = 1;
pub const LEVEL_SOCK: u8 = 2;
pub const LEVEL_PKTNS: u8 = 4;
pub const LEVEL_CC: u8 = 8;
pub const LEVEL_MUX: u8 = 16;
pub const LEVEL_ALL: u8 = LEVEL_TP | LEVEL_SOCK | LEVEL_PKTNS | LEVEL_CC | LEVEL_MUX;

/// The figures of one QUIC connection, and its requests, for `show quic`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicRow {
    /// `ESTAB`, `HDSHK` or `CLOSE`.
    pub state: &'static str,
    /// Our address that the client talks to.
    pub local: String,
    pub rtt: Duration,
    pub min_rtt: Duration,
    pub cwnd: u64,
    pub mtu: u16,
    pub sent_packets: u64,
    pub lost_packets: u64,
    pub lost_bytes: u64,
    pub congestion_events: u64,
    /// How often the client has gone against the protocol.
    pub glitches: u32,
    /// The requests on the connection, by stream.
    pub requests: Vec<QuicRequest>,
}

/// One request on a QUIC connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicRequest {
    pub stream: u64,
    /// Since when it is served, if that is known.
    pub age: Option<Duration>,
}

/// The lines of `stream` that are written at most; the rest is counted.
const MAX_REQUEST_LINES: usize = 1000;

const USAGE: &str = "Usage: show quic [help|<format>] [<filter>]
Dumps information about QUIC connections. Available output formats:
  oneline    dump a single, netstat-like line per connection (default)
  stream     dump a list of streams, one per line, sorted by connection
  full       dump all known information about each connection
  <levels>*  only dump certain information, defined by a comma-delimited list
             of levels among 'tp', 'sock', 'pktns', 'cc', or 'mux'
  help       display this help
Available output filters:
  all        dump all connections
  clo        dump frontend closing connections
  be         dump backend connections
  <id>       dump only the connection matching this identifier (0x...)
Without any argument, active frontend connections are dumped using the oneline format.
";

const LEGEND: &str = "# conn/frontend                     state   in_flight infl_p lost_p         Local Address           Foreign Address      local & remote CIDs\n";

/// The rest of `show quic`.
pub(crate) fn parse_show(rest: &[&str]) -> Command {
    match query(rest) {
        Ok(Some(q)) => Command::ShowQuic(q),
        Ok(None) => Command::ShowQuicHelp,
        Err(why) => Command::Invalid { message: format!("{why}\n") },
    }
}

/// `None`: `help`.
fn query(rest: &[&str]) -> Result<Option<QuicQuery>, String> {
    let mut words = rest;
    let mut format = QuicFormat::Default;
    if let Some((&first, tail)) = words.split_first() {
        match first {
            "help" => return Ok(None),
            "oneline" => (format, words) = (QuicFormat::Oneline, tail),
            "stream" => (format, words) = (QuicFormat::Stream, tail),
            "full" => (format, words) = (QuicFormat::Levels(LEVEL_ALL), tail),
            _ => {
                if let Some(levels) = levels(first)? {
                    (format, words) = (QuicFormat::Levels(levels), tail);
                }
            }
        }
    }
    let filter = match words {
        [] => QuicFilter::Default,
        [word] => match *word {
            id if id.starts_with("0x") => {
                let id = parse_id(id).ok_or("Invalid quic_conn pointer.")?;
                if format == QuicFormat::Default {
                    format = QuicFormat::Levels(LEVEL_ALL);
                }
                QuicFilter::Id(id)
            }
            "all" => QuicFilter::All,
            "clo" => QuicFilter::Closing,
            "be" => QuicFilter::Backend,
            _ => return Err("Invalid argument, use 'help' for more options.".into()),
        },
        _ => return Err("Invalid argument, use 'help' for more options.".into()),
    };
    Ok(Some(QuicQuery { format, filter }))
}

/// The levels named by a comma-separated list; `None` when the word names no level and is a
/// filter. A list with one unknown name is an error, as in HAProxy.
fn levels(word: &str) -> Result<Option<u8>, String> {
    let mut bits = 0;
    let mut parts = 0;
    for name in word.split(',') {
        parts += 1;
        bits |= match name {
            "tp" => LEVEL_TP,
            "sock" => LEVEL_SOCK,
            "pktns" => LEVEL_PKTNS,
            "cc" => LEVEL_CC,
            "mux" => LEVEL_MUX,
            _ if parts == 1 && !word.contains(',') => return Ok(None),
            _ => return Err("Invalid field, use 'help' for more options.".into()),
        };
    }
    Ok(Some(bits))
}

pub(crate) fn usage() -> &'static str {
    USAGE
}

pub(crate) fn render(query: &QuicQuery, found: &SessionRows) -> String {
    let mut out = String::new();
    let mut lines = 0;
    let mut stream_lines_cut = 0;
    if query.format == QuicFormat::Oneline || query.format == QuicFormat::Default {
        out.push_str(LEGEND);
    }
    for r in &found.rows {
        let Some(q) = &r.quic else { continue };
        match query.format {
            QuicFormat::Stream => {
                for req in &q.requests {
                    if lines == MAX_REQUEST_LINES {
                        stream_lines_cut += 1;
                        continue;
                    }
                    lines += 1;
                    let stream_age = req.age.map_or_else(|| "-".to_string(), age);
                    let _ = writeln!(out, "0x{:x}.{:04}: age={stream_age}", r.id, req.stream);
                }
            }
            QuicFormat::Levels(levels) => levels_block(&mut out, r, q, levels),
            QuicFormat::Oneline | QuicFormat::Default => oneline(&mut out, r, q),
        }
    }
    if stream_lines_cut > 0 {
        let _ = writeln!(out, "# {stream_lines_cut} more requests not shown");
    }
    if found.count > found.rows.len() {
        let _ = writeln!(out, "# {} of {}: the oldest", found.rows.len(), found.count);
    }
    out
}

fn oneline(out: &mut String, r: &crate::sess::SessionRow, q: &QuicRow) {
    let conn = format!("0x{:x}/{}", r.id, r.frontend.chars().take(12).collect::<String>());
    let _ = writeln!(
        out,
        "{conn:<36}{state:<8}{:>9} {:>6} {:>6}   {local:<22} {client:<22} - -",
        "-",
        "-",
        q.lost_packets,
        state = q.state,
        local = q.local,
        client = r.client,
    );
}

fn levels_block(out: &mut String, r: &crate::sess::SessionRow, q: &QuicRow, levels: u8) {
    let _ = writeln!(out, "* 0x{:x}: frontend={} age={}", r.id, r.frontend, age(r.age));
    let _ = writeln!(out, "  st={}", state_word(q.state));
    if levels & LEVEL_SOCK != 0 {
        let _ = writeln!(out, "  local_addr={} foreign_addr={}", q.local, r.client);
    }
    if levels & LEVEL_CC != 0 {
        let _ = writeln!(
            out,
            "  srtt={}us rttmin={}us cwnd={} mtu={} sentpkts={} lostpkts={} lostbytes={} congestion={}",
            q.rtt.as_micros(),
            q.min_rtt.as_micros(),
            q.cwnd,
            q.mtu,
            q.sent_packets,
            q.lost_packets,
            q.lost_bytes,
            q.congestion_events,
        );
    }
    if levels & LEVEL_MUX != 0 {
        let _ = writeln!(out, "  requests={} glitches={}", q.requests.len(), q.glitches);
    }
    out.push('\n');
}

fn state_word(state: &str) -> &'static str {
    match state {
        "CLOSE" => "closing",
        "HDSHK" => "handshake",
        _ => "opened",
    }
}
