//! `show sess` and `shutdown session`: which connections, and how they are written. The keys of a
//! line are those of HAProxy as far as they mean the same here.

use std::fmt::Write;
use std::time::Duration;

use crate::command::{Command, ServerRef};
use crate::parse::{duration, server_ref};
use crate::quic::QuicRow;

/// What `show sess` is asked for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessQuery {
    pub id: Option<u64>,
    /// Only those that are open for longer.
    pub older: Option<Duration>,
    pub of: Option<SessOf>,
}

/// Whose connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessOf {
    Frontend(String),
    Backend(String),
    Server(ServerRef),
}

/// One open connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRow {
    pub id: u64,
    /// `tcpv4`, `tcpv6`, `unix_stream`
    pub proto: &'static str,
    pub client: String,
    pub frontend: String,
    /// The backend and the server that its last request went to.
    pub server: Option<ServerRef>,
    pub age: Duration,
    pub requests: u32,
    /// Set for a QUIC connection: what `show quic` shows of it.
    pub quic: Option<QuicRow>,
}

/// The connections asked for, the oldest first, and how many there are: not all may be given.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionRows {
    pub rows: Vec<SessionRow>,
    pub count: usize,
}

const USAGE: &str = "Usage: show sess [<id> | all | help] [<options>*]
Shows the open connections of clients, the oldest first. Available selectors:
   <id>         show only this connection (0x...)
   all          show all matching connections
   help         show this message
Available options:
   older <age>  only connections older than <age> seconds
   server <b/s> only connections whose last request went to this backend+server
   backend <b>  only connections whose last request went to this backend
   frontend <f> only connections of this frontend
";

/// The rest of `show sess`.
pub(crate) fn parse_show(rest: &[&str]) -> Command {
    match query(rest) {
        Ok(Some(q)) => Command::ShowSess(q),
        Ok(None) => Command::ShowSessHelp,
        Err(why) => Command::Invalid { message: format!("{why}\n") },
    }
}

/// `None`: `help`.
fn query(rest: &[&str]) -> Result<Option<SessQuery>, String> {
    let mut q = SessQuery::default();
    let mut rest = rest.iter().copied();
    let mut first = true;
    while let Some(word) = rest.next() {
        let was_first = std::mem::take(&mut first);
        let of = match word {
            "help" if was_first => return Ok(None),
            "all" if was_first => continue,
            "older" => {
                let age = rest.next().ok_or("Expects a minimum age (in seconds by default).")?;
                q.older = Some(duration(age, 1_000_000).ok_or("Invalid age.")?);
                continue;
            }
            "backend" => SessOf::Backend(rest.next().ok_or("Missing backend name.")?.into()),
            "frontend" => SessOf::Frontend(rest.next().ok_or("Missing frontend name.")?.into()),
            "server" => {
                let name = rest.next().ok_or("Missing server name (<backend>/<server>).")?;
                SessOf::Server(server_ref(name).ok_or("Require 'backend/server'.")?)
            }
            "susp" | "show-uri" => return Err(format!("'show sess' has no '{word}' here.")),
            id if was_first => {
                q.id = Some(parse_id(id).ok_or_else(|| format!("Unsupported option '{id}', try 'show sess help'."))?);
                continue;
            }
            _ => return Err(format!("Unsupported option '{word}', try 'show sess help'.")),
        };
        if q.of.replace(of).is_some() {
            return Err("Only one of backend, frontend or server may be set.".into());
        }
    }
    Ok(Some(q))
}

/// `0x1a`, or decimal.
pub(crate) fn parse_id(word: &str) -> Option<u64> {
    let id = match word.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => word.parse(),
    };
    id.ok().filter(|&id| id != 0)
}

pub(crate) fn usage() -> &'static str {
    USAGE
}

pub(crate) fn render(query: &SessQuery, found: &SessionRows) -> String {
    let mut out = String::new();
    for r in &found.rows {
        let (be, srv) = r.server.as_ref().map_or(("<NONE>", "<none>"), |s| (&s.backend, &s.server));
        let (proto, client, frontend, requests) = (r.proto, &r.client, &r.frontend, r.requests);
        let _ = writeln!(out, "{:#x}: proto={proto} src={client} fe={frontend} be={be} srv={srv} age={} requests={requests}", r.id, age(r.age));
    }
    if query.id.is_some() && found.rows.is_empty() {
        out.push_str("Session not found.\n");
    }
    if found.count > found.rows.len() {
        let _ = writeln!(out, "# {} of {}: the oldest", found.rows.len(), found.count);
    }
    out
}

/// The two largest units: `1h2m`, `3s`.
pub(crate) fn age(age: Duration) -> String {
    let s = age.as_secs();
    match (s / 86_400, s % 86_400 / 3600, s % 3600 / 60, s % 60) {
        (0, 0, 0, s) => format!("{s}s"),
        (0, 0, m, s) => format!("{m}m{s}s"),
        (0, h, m, _) => format!("{h}h{m}m"),
        (d, h, ..) => format!("{d}d{h}h"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_age_has_two_units() {
        let of = |s| age(Duration::from_secs(s));
        assert_eq!([of(0), of(59), of(61), of(3_720), of(90_000)], ["0s", "59s", "1m1s", "1h2m", "1d1h"]);
    }
}
