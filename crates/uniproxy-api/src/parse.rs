//! Line parser for the runtime command language (management.txt 9.3).
//!
//! Rules taken from `cli.c` (`cli_io_handler_cli` / `cli_parse_request`):
//! * `;` ends a command unless it is escaped with a backslash;
//! * space and tab separate words; a backslash makes the next character literal, so `\ `,
//!   `\;` and `\\` are part of a word, and a backslash before any other character is dropped;
//! * a line may carry a payload: its last word is `<<` (optionally `<<PATTERN`), and the
//!   payload follows on the next lines. The socket layer reads it and calls
//!   [`parse_line_with_payload`].
//!
//! Double quotes are not special, as in HAProxy.

mod maps;
mod server;
mod session;
mod ssl;
mod table;
mod text;

use std::fmt;

use crate::command::{
    AdminState, Command, CounterScope, Format, FrontendCmd, InfoOpts, MapKind, PromptMode,
    RateLimit, ServerCmd, StatOpts, StatTarget,
};
use crate::keywords;
use crate::level::Level;

pub use text::parse_text;

use server::{agent_toggle, health_toggle, parse_set_server, parse_target, server_toggle_state, server_weight};
use session::{parse_severity, parse_timeout_cli};
use ssl::{parse_cert, parse_crt_list};
use table::{parse_filters, parse_set_table, parse_show_table};

/// Hardening limits applied to every line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum length of a line in bytes (default 64 KiB).
    pub max_line_len: usize,
    /// Maximum number of commands on one line (default 256).
    pub max_commands: usize,
    /// Maximum words per command, as `MAX_CLI_ARGS` in HAProxy (default 64).
    pub max_args: usize,
    /// Maximum bytes of one payload, the lines after `<<` (default 64 KiB).
    pub max_payload_len: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_line_len: 64 * 1024,
            max_commands: 256,
            max_args: 64,
            max_payload_len: 64 * 1024,
        }
    }
}

/// Maximum length of a payload pattern after `<<`, as in HAProxy.
const MAX_PAYLOAD_PATTERN: usize = 64;

/// Line-level parse errors. Per-command problems are reported as [`Command::Invalid`] instead,
/// so the other commands on the line still run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    LineTooLong {
        len: usize,
        max: usize,
    },
    TooManyCommands {
        max: usize,
    },
    NewlineInLine,
    /// The line ends with `<<` but no payload was supplied.
    PayloadRequired,
    /// The payload has no end (an empty line, or the pattern after `<<`) before the body ends.
    PayloadNotEnded,
    PayloadTooLong {
        max: usize,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::LineTooLong { len, max } => {
                writeln!(f, "Line too long: {len} bytes, the limit is {max}.")
            }
            ParseError::TooManyCommands { max } => {
                writeln!(
                    f,
                    "Too many commands on one line: at most {max} are accepted."
                )
            }
            ParseError::NewlineInLine => {
                writeln!(f, "A command line must not contain a newline.")
            }
            ParseError::PayloadNotEnded => {
                writeln!(f, "The payload is not ended by an empty line or by its pattern.")
            }
            ParseError::PayloadTooLong { max } => {
                writeln!(f, "Payload too long: the limit is {max} bytes.")
            }
            ParseError::PayloadRequired => {
                writeln!(f, "This command expects a payload after its '<<' marker.")
            }
        }
    }
}

impl std::error::Error for ParseError {}

/// Parses one command line with the default [`Limits`]. A trailing `<<` marker is an error
/// here; use [`parse_line_with_payload`] once the payload has been read.
pub fn parse_line(line: &str) -> Result<Vec<Command>, ParseError> {
    parse_line_with_payload(line, None)
}

/// Parses one command line and, when the line ends with a payload marker, attaches `payload`
/// to the last command.
pub fn parse_line_with_payload(
    line: &str,
    payload: Option<&str>,
) -> Result<Vec<Command>, ParseError> {
    parse_with_limits(line, payload, &Limits::default())
}

/// Like [`parse_line_with_payload`] with explicit limits.
pub fn parse_with_limits(
    line: &str,
    payload: Option<&str>,
    limits: &Limits,
) -> Result<Vec<Command>, ParseError> {
    if line.len() > limits.max_line_len {
        return Err(ParseError::LineTooLong {
            len: line.len(),
            max: limits.max_line_len,
        });
    }
    if line.contains('\n') {
        return Err(ParseError::NewlineInLine);
    }
    let (body, marker) = match payload_marker(line) {
        Some((body, _pattern)) => (body, true),
        None => (line, false),
    };
    if marker && payload.is_none() {
        return Err(ParseError::PayloadRequired);
    }

    let lines = split_commands(body, limits.max_commands)?;
    let count = lines.len();
    let mut out = Vec::with_capacity(count);
    for (idx, words) in lines.into_iter().enumerate() {
        let is_last = idx + 1 == count;
        let pl = if marker && is_last { payload } else { None };
        out.push(build(&words, pl, limits));
    }
    Ok(out)
}

/// If `line` ends with a payload marker (`<<` or `<<PATTERN`, preceded by whitespace), returns
/// the pattern (empty for a bare `<<`, meaning an empty line ends the payload).
pub fn payload_pattern(line: &str) -> Option<&str> {
    payload_marker(line).map(|(_, pattern)| pattern)
}

/// Splits a trailing payload marker off `line`: returns the line without it and the pattern.
fn payload_marker(line: &str) -> Option<(&str, &str)> {
    let t = line.trim_end_matches(['\r', ' ', '\t']);
    let pos = t.rfind("<<")?;
    let before = &t[..pos];
    if !(before.is_empty() || before.ends_with([' ', '\t'])) {
        return None;
    }
    let pattern = &t[pos + 2..];
    if pattern.len() > MAX_PAYLOAD_PATTERN || pattern.contains([' ', '\t', ';', '\\']) {
        return None;
    }
    Some((before, pattern))
}

/// Tokenizes `body` into commands. Each command is its list of unescaped words.
fn split_commands(body: &str, max_commands: usize) -> Result<Vec<Vec<String>>, ParseError> {
    let mut commands: Vec<Vec<String>> = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut chars = body.chars();

    let finish_word = |word: &mut String, in_word: &mut bool, words: &mut Vec<String>| {
        if *in_word {
            words.push(std::mem::take(word));
            *in_word = false;
        }
    };

    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(next) = chars.next() {
                    word.push(next);
                    in_word = true;
                }
            }
            ' ' | '\t' | '\r' => finish_word(&mut word, &mut in_word, &mut words),
            ';' => {
                finish_word(&mut word, &mut in_word, &mut words);
                if !words.is_empty() {
                    commands.push(std::mem::take(&mut words));
                    if commands.len() > max_commands {
                        return Err(ParseError::TooManyCommands { max: max_commands });
                    }
                }
            }
            other => {
                word.push(other);
                in_word = true;
            }
        }
    }
    finish_word(&mut word, &mut in_word, &mut words);
    if !words.is_empty() {
        commands.push(words);
        if commands.len() > max_commands {
            return Err(ParseError::TooManyCommands { max: max_commands });
        }
    }
    Ok(commands)
}

fn invalid(message: impl Into<String>) -> Command {
    let mut message = message.into();
    if !message.ends_with('\n') {
        message.push('\n');
    }
    Command::Invalid { message }
}

/// Builds the command for one word list. `payload` is the payload of the line, if any.
fn build(words: &[String], payload: Option<&str>, limits: &Limits) -> Command {
    if words.len() > limits.max_args {
        return invalid(format!(
            "Too many arguments. Commands must have at most {} arguments.",
            limits.max_args
        ));
    }
    let w: Vec<&str> = words.iter().map(String::as_str).collect();
    match w.as_slice() {
        ["help", rest @ ..] => Command::Help((!rest.is_empty()).then(|| rest.join(" "))),
        ["quit"] => Command::Quit,
        ["echo", rest @ ..] => Command::Echo(rest.join(" ")),
        ["prompt"] => Command::Prompt(None),
        ["prompt", mode] => match *mode {
            "n" => Command::Prompt(Some(PromptMode::NonInteractive)),
            "i" => Command::Prompt(Some(PromptMode::Interactive)),
            "p" => Command::Prompt(Some(PromptMode::Prompt)),
            "timed" => Command::Prompt(Some(PromptMode::Timed)),
            _ => invalid("'prompt' expects one of 'n', 'i', 'p' or 'timed'."),
        },
        ["expert-mode", ..] | ["experimental-mode", ..] => build_mode(&w),
        ["operator"] => Command::SetLevel(Level::Operator),
        ["user"] => Command::SetLevel(Level::User),
        ["show", "cli", "level"] => Command::ShowCliLevel,
        ["show", "cli", "sockets"] => Command::ShowCliSockets,
        ["show", "libs"] => Command::ShowLibs,
        ["set", "timeout", "cli", rest @ ..] => parse_timeout_cli(rest),
        ["set", "timeout", ..] => invalid("'set timeout' only supports 'cli'."),
        ["set", "severity-output", rest @ ..] => parse_severity(rest),
        ["show", "info", opts @ ..] => parse_info(opts),
        ["show", "stat", opts @ ..] => parse_stat(opts),
        ["show", "servers", "state"] => Command::ShowServersState { backend: None },
        ["show", "servers", "state", be] => Command::ShowServersState {
            backend: Some((*be).to_string()),
        },
        ["show", "servers", "conn"] => Command::ShowServersConn { backend: None },
        ["show", "servers", "conn", be] => Command::ShowServersConn {
            backend: Some((*be).to_string()),
        },
        ["show", "servers", "conn", ..] => invalid("'show servers conn' takes at most one backend."),
        ["show", "backend"] => Command::ShowBackend,
        ["show", "sess", args @ ..] => Command::ShowSess {
            args: args.iter().map(|s| (*s).to_string()).collect(),
        },
        ["show", "table", rest @ ..] => parse_show_table(rest),
        ["show", "activity", rest @ ..] => parse_show_activity(rest),
        ["show", "threads"] => Command::ShowThreads,
        ["show", "env", name @ ..] => Command::ShowEnv {
            name: name.first().map(|n| (*n).to_string()),
        },
        ["show", "resolvers"] => Command::ShowResolvers { id: None },
        ["show", "resolvers", id] => Command::ShowResolvers { id: Some((*id).to_string()) },
        [verb @ ("show" | "get" | "add" | "del" | "set" | "clear" | "prepare" | "commit"), "map", rest @ ..] => {
            maps::parse(verb, MapKind::Map, rest, payload)
        }
        [verb @ ("show" | "get" | "add" | "del" | "clear" | "prepare" | "commit"), "acl", rest @ ..] => {
            maps::parse(verb, MapKind::Acl, rest, payload)
        }
        ["show", "ssl", "crt-list", rest @ ..] => parse_crt_list(rest),
        ["show" | "new" | "set" | "commit" | "abort" | "del", "ssl", "cert", rest @ ..] => {
            parse_cert(w[0], rest, payload)
        }
        ["clear", "counters"] => Command::ClearCounters(CounterScope::Default),
        ["clear", "counters", "all"] => Command::ClearCounters(CounterScope::All),
        ["clear", "counters", "server", target, rest @ ..] => match (parse_target(target), rest) {
            (Ok(server), []) => Command::ClearCounters(CounterScope::Server {
                server,
                force: false,
            }),
            (Ok(server), ["force"]) => Command::ClearCounters(CounterScope::Server {
                server,
                force: true,
            }),
            (Ok(_), _) => invalid("'clear counters server' expects <backend>/<server> [force]."),
            (Err(e), _) => e,
        },
        ["clear", "table", name, rest @ ..] => match parse_filters(rest) {
            Ok((filters, key)) => Command::ClearTable {
                name: (*name).into(),
                filters,
                key,
            },
            Err(e) => e,
        },
        ["set", "table", name, rest @ ..] => parse_set_table(name, rest),
        ["disable", "server", target] => server_toggle_state(target, AdminState::Maint),
        ["enable", "server", target] => server_toggle_state(target, AdminState::Ready),
        ["disable", "health", target] => health_toggle(target, false),
        ["enable", "health", target] => health_toggle(target, true),
        ["disable", "agent", target] => agent_toggle(target, false),
        ["enable", "agent", target] => agent_toggle(target, true),
        ["disable", "frontend", name] => Command::Frontend(FrontendCmd::Disable((*name).into())),
        ["enable", "frontend", name] => Command::Frontend(FrontendCmd::Enable((*name).into())),
        ["shutdown", "frontend", name] => Command::Frontend(FrontendCmd::Shutdown((*name).into())),
        ["set", "maxconn", "frontend", name, value] => match parse_u32(value) {
            Ok(v) => Command::Frontend(FrontendCmd::Maxconn {
                name: (*name).into(),
                value: v,
            }),
            Err(e) => e,
        },
        ["set", "maxconn", "server", target, value] => {
            match (parse_target(target), parse_u32(value)) {
                (Ok(target), Ok(value)) => Command::Server(ServerCmd::Maxconn { target, value }),
                (Err(e), _) | (_, Err(e)) => e,
            }
        }
        ["set", "maxconn", "global", value] => match parse_u32(value) {
            Ok(v) => Command::MaxconnGlobal(v),
            Err(e) => e,
        },
        ["set", "rate-limit", setting @ ..] => parse_rate_limit(setting),
        ["set", "weight", target, weight] => server_weight(target, weight),
        ["get", "weight", target] => match parse_target(target) {
            Ok(target) => Command::Server(ServerCmd::GetWeight { target }),
            Err(e) => e,
        },
        ["shutdown", "session", id] => Command::ShutdownSession { id: (*id).into() },
        ["shutdown", "sessions", "server", target] => match parse_target(target) {
            Ok(target) => Command::Server(ServerCmd::ShutdownSessions { target }),
            Err(e) => e,
        },
        ["set", "server", target, attr, rest @ ..] => parse_set_server(target, attr, rest),
        ["set", "server", ..] => {
            invalid("'set server' expects <backend>/<server> and an attribute.")
        }
        ["disable" | "enable", "server", ..] => {
            invalid("'disable server' and 'enable server' expect <backend>/<server>.")
        }
        _ => fallback(words),
    }
}

/// Anything not handled above: documented -> `Unsupported` (named by its literal words),
/// otherwise `Unknown`.
fn fallback(words: &[String]) -> Command {
    let w: Vec<&str> = words.iter().map(String::as_str).collect();
    match keywords::longest_match(&w) {
        Some((name, _)) => Command::Unsupported {
            name: name.to_string(),
        },
        None => Command::Unknown {
            words: words.to_vec(),
        },
    }
}

fn build_mode(w: &[&str]) -> Command {
    let (name, rest) = match w {
        ["expert-mode", rest @ ..] => ("expert-mode", rest),
        ["experimental-mode", rest @ ..] => ("experimental-mode", rest),
        _ => unreachable!("build_mode is only called for the mode keywords"),
    };
    let value = match rest {
        [] => None,
        ["on"] => Some(true),
        ["off"] => Some(false),
        _ => return invalid(format!("'{name}' expects 'on' or 'off'.")),
    };
    if name == "expert-mode" {
        Command::ExpertMode(value)
    } else {
        Command::ExperimentalMode(value)
    }
}

fn parse_info(opts: &[&str]) -> Command {
    let mut o = InfoOpts::default();
    for opt in opts {
        match *opt {
            "typed" => o.format = Format::Typed,
            "json" => o.format = Format::Json,
            "float" => o.float = true,
            "desc" => o.desc = true,
            other => return invalid(format!("'show info': unknown option '{other}'.")),
        }
    }
    Command::ShowInfo(o)
}

fn parse_stat(opts: &[&str]) -> Command {
    let mut o = StatOpts::default();
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            "typed" => o.format = Format::Typed,
            "json" => o.format = Format::Json,
            "desc" => o.desc = true,
            "up" => o.up = true,
            "no-maint" => o.no_maint = true,
            "domain" => match opts.get(i + 1) {
                Some(d) => {
                    o.domain = Some((*d).to_string());
                    i += 1;
                }
                None => return invalid("'show stat domain' expects <resolvers|proxy>."),
            },
            proxy => {
                if o.target.is_some() || i + 2 >= opts.len() {
                    return invalid(
                        "'show stat' expects [{<iid>|<proxy>} <type> <sid>] [typed|json] [desc] [up|no-maint].",
                    );
                }
                let Ok(kind_mask) = opts[i + 1].parse::<i32>() else {
                    return invalid("'show stat': <type> must be an integer.");
                };
                let Ok(sid) = opts[i + 2].parse::<i64>() else {
                    return invalid("'show stat': <sid> must be an integer.");
                };
                o.target = Some(StatTarget {
                    proxy: proxy.to_string(),
                    kind_mask,
                    sid,
                });
                i += 2;
            }
        }
        i += 1;
    }
    Command::ShowStat(o)
}


fn parse_show_activity(rest: &[&str]) -> Command {
    match rest {
        [] => Command::ShowActivity { thread: None },
        [t] => match t.parse::<i64>() {
            Ok(n) => Command::ShowActivity { thread: Some(n) },
            Err(_) => invalid("'show activity' expects -1, 0 or a thread number."),
        },
        _ => invalid("'show activity' takes at most one argument."),
    }
}


fn parse_rate_limit(setting: &[&str]) -> Command {
    let (which, value) = match setting {
        ["connections", "global", v] => (RateLimit::ConnectionsGlobal, *v),
        ["http-compression", "global", v] => (RateLimit::HttpCompressionGlobal, *v),
        ["sessions", "global", v] => (RateLimit::SessionsGlobal, *v),
        ["ssl-sessions", "global", v] => (RateLimit::SslSessionsGlobal, *v),
        _ => {
            return invalid(
                "'set rate-limit' expects connections|http-compression|sessions|ssl-sessions global <value>.",
            );
        }
    };
    match parse_u32(value) {
        Ok(v) => Command::RateLimit {
            setting: which,
            value: v,
        },
        Err(e) => e,
    }
}



fn parse_u32(s: &str) -> Result<u32, Command> {
    s.parse::<u32>()
        .map_err(|_| invalid(format!("Expects a non-negative integer, got '{s}'.")))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_must_be_a_separate_word() {
        assert_eq!(payload_pattern("set ssl cert a<<"), None);
        assert_eq!(payload_pattern("set ssl cert a <<"), Some(""));
    }
}
