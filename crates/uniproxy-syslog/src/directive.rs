//! Parsing of the `log` directive: `log <target> [len <length>] [format <format>]
//! [sample <ranges>:<size>] <facility> [<level> [<minlevel>]]`.

use std::path::PathBuf;

use crate::error::{Error, config};
use crate::sample::SampleSpec;
use crate::server::{Family, Server};
use crate::types::{Facility, Format, Level};

/// Default syslog UDP port, used when a target has no port.
pub const DEFAULT_PORT: u16 = 514;
/// Default and minimum/maximum line lengths (`len`).
pub const DEFAULT_LEN: usize = 1024;
pub const MIN_LEN: usize = 80;
pub const MAX_LEN: usize = 65535;

/// Where a log line goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Destination {
    /// UDP datagram to one address (the `udp@`, `udp4@`, `udp6@` and bare `ip:port` forms).
    Udp(Server),
    /// TCP stream with RFC 6587 octet-counting framing. The addresses of a name are tried in order.
    Tcp(Server),
    /// Unix datagram socket path (`unix:/path` or an absolute path such as `/dev/log`).
    Unix(PathBuf),
    /// Standard output, written as LF-terminated lines (`stdout` or `fd@1`).
    Stdout,
    /// Standard error, written as LF-terminated lines (`stderr` or `fd@2`).
    Stderr,
    /// In-memory ring with the given name.
    Ring(String),
}

/// One parsed `log` directive.
#[derive(Debug, Clone)]
pub struct LogDirective {
    /// The target token as written. Used as the name in statistics.
    pub text: String,
    pub destination: Destination,
    /// Maximum line length including the trailing LF, 80..=65535.
    pub len: usize,
    pub format: Format,
    /// The directive says `format`. If it does not, a relayed message keeps its own.
    pub format_given: bool,
    pub sample: Option<SampleSpec>,
    pub facility: Facility,
    /// Messages less severe than this are not sent to this target.
    pub level: Level,
    /// Messages more severe than this are logged at this level instead.
    pub minlevel: Level,
}

impl Destination {
    /// The server that is written to over the network.
    pub fn server(&self) -> Option<&Server> {
        match self {
            Destination::Udp(server) | Destination::Tcp(server) => Some(server),
            _ => None,
        }
    }
}

impl LogDirective {
    /// Parses the arguments after the `log` keyword, e.g.
    /// `"udp@127.0.0.1:514 len 2048 format rfc5424 local0 info notice"`. A name is not looked up here.
    pub fn parse(line: &str) -> Result<LogDirective, Error> {
        let mut tokens = line.split_whitespace();
        let target = tokens.next().ok_or_else(|| config("missing log target"))?;
        if matches!(target, "global" | "to") {
            return Err(config(format!("'{target}' is not a log target")));
        }
        let destination = parse_destination(target)?;
        let rest: Vec<&str> = tokens.collect();
        let mut i = 0;

        let mut len = DEFAULT_LEN;
        if rest.get(i) == Some(&"len") {
            let value = keyword_value(&rest, i, "len")?;
            len = value
                .parse::<usize>()
                .ok()
                .filter(|v| (MIN_LEN..=MAX_LEN).contains(v))
                .ok_or_else(|| {
                    config(format!(
                        "invalid log length '{value}', must be between {MIN_LEN} and {MAX_LEN}"
                    ))
                })?;
            i += 2;
        }

        let (mut format, mut format_given) = (Format::default(), false);
        if rest.get(i) == Some(&"format") {
            format = keyword_value(&rest, i, "format")?.parse()?;
            format_given = true;
            i += 2;
        }

        let mut sample = None;
        if rest.get(i) == Some(&"sample") {
            sample = Some(SampleSpec::parse(keyword_value(&rest, i, "sample")?)?);
            i += 2;
        }

        let facility: Facility = rest
            .get(i)
            .ok_or_else(|| config(format!("expects a facility after the target '{target}'")))?
            .parse()?;
        i += 1;

        let mut level = Level::Debug;
        if let Some(text) = rest.get(i) {
            level = text.parse()?;
            i += 1;
        }
        let mut minlevel = Level::Emerg;
        if let Some(text) = rest.get(i) {
            minlevel = text.parse()?;
            i += 1;
        }
        if i != rest.len() {
            return Err(config(format!(
                "unexpected argument '{}' in log directive",
                rest[i]
            )));
        }

        Ok(LogDirective {
            text: target.to_string(),
            destination,
            len,
            format,
            format_given,
            sample,
            facility,
            level,
            minlevel,
        })
    }
}

fn keyword_value<'a>(rest: &[&'a str], i: usize, keyword: &str) -> Result<&'a str, Error> {
    rest.get(i + 1)
        .copied()
        .ok_or_else(|| config(format!("'{keyword}' expects a value")))
}

fn parse_destination(target: &str) -> Result<Destination, Error> {
    match target {
        "stdout" => return Ok(Destination::Stdout),
        "stderr" => return Ok(Destination::Stderr),
        _ => {}
    }
    if let Some(n) = target.strip_prefix("fd@") {
        return match n {
            "1" => Ok(Destination::Stdout),
            "2" => Ok(Destination::Stderr),
            _ => Err(config(format!(
                "'{target}': only fd@1 and fd@2 are supported (other descriptors need unsafe code)"
            ))),
        };
    }
    if let Some(name) = target.strip_prefix("ring@") {
        if name.is_empty() {
            return Err(config("ring@ needs a name"));
        }
        return Ok(Destination::Ring(name.to_string()));
    }
    if let Some(path) = target.strip_prefix("unix:") {
        return unix_path(path);
    }
    if target.starts_with('/') {
        return unix_path(target);
    }
    type Make = fn(Server) -> Destination;
    for (prefix, make) in [("udp", Destination::Udp as Make), ("tcp", Destination::Tcp)] {
        for (at, family) in [("@", Family::Any), ("4@", Family::V4), ("6@", Family::V6)] {
            if let Some(spec) = target.strip_prefix(prefix).and_then(|rest| rest.strip_prefix(at)) {
                return Server::parse(spec, family).map(make);
            }
        }
    }
    // A bare address: UDP, with port 514 when none is given.
    if target.contains("://") || target.contains('@') {
        return Err(config(format!("unsupported log target '{target}'")));
    }
    Server::parse(target, Family::Any).map(Destination::Udp)
}

fn unix_path(path: &str) -> Result<Destination, Error> {
    if !path.starts_with('/') {
        return Err(config(format!(
            "unix socket path '{path}' must be absolute"
        )));
    }
    Ok(Destination::Unix(PathBuf::from(path)))
}
