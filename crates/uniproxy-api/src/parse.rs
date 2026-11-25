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

use std::fmt;
use std::net::IpAddr;

use crate::command::{
    AdminState, Command, CounterScope, DataFilter, Format, FrontendCmd, HealthState, InfoOpts,
    MapCmd, MapKind, PromptMode, RateLimit, ServerCmd, ServerRef, StatOpts, StatTarget, TableQuery,
    Weight,
};
use crate::keywords;
use crate::level::Level;

/// Hardening limits applied to every line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum length of a line in bytes (default 64 KiB).
    pub max_line_len: usize,
    /// Maximum number of commands on one line (default 256).
    pub max_commands: usize,
    /// Maximum words per command, as `MAX_CLI_ARGS` in HAProxy (default 64).
    pub max_args: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_line_len: 64 * 1024,
            max_commands: 256,
            max_args: 64,
        }
    }
}

/// Maximum length of a payload pattern after `<<`, as in HAProxy.
const MAX_PAYLOAD_PATTERN: usize = 64;

/// Maximum number of `data.<type>` filters in one `show table` (HAProxy's build default).
const MAX_DATA_FILTERS: usize = 4;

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
        ["show", "info", opts @ ..] => parse_info(opts),
        ["show", "stat", opts @ ..] => parse_stat(opts),
        ["show", "servers", "state"] => Command::ShowServersState { backend: None },
        ["show", "servers", "state", be] => Command::ShowServersState {
            backend: Some((*be).to_string()),
        },
        ["show", "backend"] => Command::ShowBackend,
        ["show", "sess", args @ ..] => Command::ShowSess {
            args: args.iter().map(|s| (*s).to_string()).collect(),
        },
        ["show", "table", rest @ ..] => parse_show_table(rest),
        ["show", "activity", rest @ ..] => parse_show_activity(rest),
        ["show", "threads"] => Command::ShowThreads,
        ["show", kind @ ("map" | "acl"), rest @ ..] => parse_map_show(kind, rest),
        ["show", "ssl", "cert"] => Command::ShowSslCert { file: None },
        ["show", "ssl", "cert", file] => Command::ShowSslCert {
            file: Some((*file).into()),
        },
        ["show", "ssl", "crt-list", rest @ ..] => parse_crt_list(rest),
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
        ["clear", kind @ ("map" | "acl"), rest @ ..] => parse_map_clear(kind, rest),
        ["add", kind @ ("map" | "acl"), rest @ ..] => parse_map_add(kind, rest, payload),
        ["del", kind @ ("map" | "acl"), name, key] => Command::Map(MapCmd::Del {
            kind: map_kind(kind),
            name: (*name).into(),
            key: (*key).into(),
        }),
        ["del", kind @ ("map" | "acl"), ..] => {
            invalid(format!("'del {kind}' expects <{kind}> <key>."))
        }
        ["set", "map", name, key, value] => Command::Map(MapCmd::Set {
            kind: MapKind::Map,
            name: (*name).into(),
            key: (*key).into(),
            value: (*value).into(),
        }),
        ["set", "map", ..] => invalid("'set map' expects <map> <key> <value>."),
        ["get", kind @ ("map" | "acl"), name, value] => Command::Map(MapCmd::Get {
            kind: map_kind(kind),
            name: (*name).into(),
            value: (*value).into(),
        }),
        ["get", kind @ ("map" | "acl"), ..] => {
            invalid(format!("'get {kind}' expects <{kind}> <value>."))
        }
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
        ["set", "ssl", "cert", file] => match payload {
            Some(p) => Command::SetSslCert {
                file: (*file).into(),
                payload: p.to_string(),
            },
            None => invalid("'set ssl cert' expects a payload after '<<'."),
        },
        ["commit", "ssl", "cert", file] => Command::CommitSslCert {
            file: (*file).into(),
        },
        ["abort", "ssl", "cert", file] => Command::AbortSslCert {
            file: (*file).into(),
        },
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

/// Parses `data.<type> <op> <value>` and `key <key>` filters, in any order.
fn parse_filters(rest: &[&str]) -> Result<(Vec<DataFilter>, Option<String>), Command> {
    let mut filters = Vec::new();
    let mut key = None;
    let mut i = 0;
    while i < rest.len() {
        let tok = rest[i];
        if let Some(data_type) = tok.strip_prefix("data.") {
            let (Some(op), Some(value)) = (rest.get(i + 1), rest.get(i + 2)) else {
                return Err(invalid(format!("'{tok}' expects <operator> <value>.")));
            };
            if !matches!(*op, "eq" | "ne" | "le" | "ge" | "lt" | "gt") {
                return Err(invalid(format!(
                    "Unknown operator '{op}'. Use eq, ne, le, ge, lt or gt."
                )));
            }
            if data_type.is_empty() {
                return Err(invalid("'data.' needs a data type name."));
            }
            filters.push(DataFilter {
                data_type: data_type.to_string(),
                op: (*op).to_string(),
                value: (*value).to_string(),
            });
            if filters.len() > MAX_DATA_FILTERS {
                return Err(invalid(format!(
                    "Too many data filters: at most {MAX_DATA_FILTERS} are accepted."
                )));
            }
            i += 3;
        } else if tok == "key" {
            let Some(k) = rest.get(i + 1) else {
                return Err(invalid("'key' expects a key value."));
            };
            key = Some((*k).to_string());
            i += 2;
        } else {
            return Err(invalid(format!("Unexpected argument '{tok}'.")));
        }
    }
    Ok((filters, key))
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

fn parse_show_table(rest: &[&str]) -> Command {
    let (name, tail) = match rest.first() {
        Some(&first) if first != "key" && !first.starts_with("data.") => {
            (Some(first.to_string()), &rest[1..])
        }
        _ => (None, rest),
    };
    match parse_filters(tail) {
        Ok((filters, key)) => Command::ShowTable(TableQuery { name, filters, key }),
        Err(e) => e,
    }
}

fn parse_set_table(name: &str, rest: &[&str]) -> Command {
    let (key, pairs) = match rest {
        ["key", key, pairs @ ..] => (*key, pairs),
        ["ptr", ..] => {
            return Command::Unsupported {
                name: "set table ptr".into(),
            };
        }
        _ => return invalid("'set table' expects <table> key <key> [data.<type> <value>]*."),
    };
    if pairs.len() % 2 != 0 {
        return invalid("'set table': every data.<type> needs a value.");
    }
    let mut data = Vec::new();
    for pair in pairs.chunks(2) {
        let Some(dt) = pair[0].strip_prefix("data.") else {
            return invalid(format!(
                "'set table': expected data.<type>, got '{}'.",
                pair[0]
            ));
        };
        data.push((dt.to_string(), pair[1].to_string()));
    }
    Command::SetTable {
        name: name.into(),
        key: key.into(),
        data,
    }
}

fn map_kind(kind: &str) -> MapKind {
    if kind == "acl" {
        MapKind::Acl
    } else {
        MapKind::Map
    }
}

/// Splits an optional `@<ver>` token off the front.
fn take_version<'a>(rest: &'a [&'a str]) -> (Option<String>, &'a [&'a str]) {
    match rest.first() {
        Some(v) if v.starts_with('@') => (Some(v[1..].to_string()), &rest[1..]),
        _ => (None, rest),
    }
}

fn parse_map_show(kind: &str, rest: &[&str]) -> Command {
    let (version, rest) = take_version(rest);
    match rest {
        [] => Command::Map(MapCmd::Show {
            kind: map_kind(kind),
            version,
            name: None,
        }),
        [name] => Command::Map(MapCmd::Show {
            kind: map_kind(kind),
            version,
            name: Some((*name).to_string()),
        }),
        _ => invalid(format!("'show {kind}' expects [@<ver>] [<{kind}>].")),
    }
}

fn parse_map_clear(kind: &str, rest: &[&str]) -> Command {
    let (version, rest) = take_version(rest);
    match rest {
        [name] => Command::Map(MapCmd::Clear {
            kind: map_kind(kind),
            version,
            name: (*name).to_string(),
        }),
        _ => invalid(format!("'clear {kind}' expects [@<ver>] <{kind}>.")),
    }
}

fn parse_map_add(kind: &str, rest: &[&str], payload: Option<&str>) -> Command {
    let (version, rest) = take_version(rest);
    let k = map_kind(kind);
    match (rest, payload) {
        ([name], Some(p)) => Command::Map(MapCmd::AddPayload {
            kind: k,
            version,
            name: (*name).to_string(),
            payload: p.to_string(),
        }),
        ([name, key], None) if k == MapKind::Acl => Command::Map(MapCmd::Add {
            kind: k,
            version,
            name: (*name).to_string(),
            key: (*key).to_string(),
            value: String::new(),
        }),
        ([name, key, value], None) => Command::Map(MapCmd::Add {
            kind: k,
            version,
            name: (*name).to_string(),
            key: (*key).to_string(),
            value: (*value).to_string(),
        }),
        _ if k == MapKind::Acl => invalid("'add acl' expects [@<ver>] <acl> <pattern>."),
        _ => invalid("'add map' expects [@<ver>] <map> <key> <value>, or a payload."),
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

fn parse_crt_list(rest: &[&str]) -> Command {
    let (names_only, rest) = match rest.first() {
        Some(&"-n") => (true, &rest[1..]),
        _ => (false, rest),
    };
    match rest {
        [] => Command::ShowSslCrtList {
            file: None,
            names_only,
        },
        [file] => Command::ShowSslCrtList {
            file: Some((*file).to_string()),
            names_only,
        },
        _ => invalid("'show ssl crt-list' expects [-n] [<filename>]."),
    }
}

fn parse_set_server(target: &str, attr: &str, rest: &[&str]) -> Command {
    let target = match parse_target(target) {
        Ok(t) => t,
        Err(e) => return e,
    };
    match (attr, rest) {
        ("state", [state]) => match *state {
            "ready" => Command::Server(ServerCmd::State {
                target,
                state: AdminState::Ready,
            }),
            "drain" => Command::Server(ServerCmd::State {
                target,
                state: AdminState::Drain,
            }),
            "maint" => Command::Server(ServerCmd::State {
                target,
                state: AdminState::Maint,
            }),
            _ => invalid("'set server <srv> state' expects 'ready', 'drain' and 'maint'."),
        },
        ("state", _) => invalid("'set server <srv> state' expects 'ready', 'drain' and 'maint'."),
        ("weight", [w]) => match parse_weight(w) {
            Ok(weight) => Command::Server(ServerCmd::Weight { target, weight }),
            Err(e) => e,
        },
        ("weight", _) => invalid("'set server <srv> weight' expects <weight>[%]."),
        ("addr", [addr]) => match addr.parse::<IpAddr>() {
            Ok(_) => Command::Server(ServerCmd::Addr {
                target,
                addr: (*addr).to_string(),
                port: None,
            }),
            Err(_) => invalid("set server <b>/<s> addr requires an address and optionally a port."),
        },
        ("addr", [addr, "port", port]) => match (addr.parse::<IpAddr>(), port.parse::<u16>()) {
            (Ok(_), Ok(p)) => Command::Server(ServerCmd::Addr {
                target,
                addr: (*addr).to_string(),
                port: Some(p),
            }),
            _ => invalid("set server <b>/<s> addr requires an address and optionally a port."),
        },
        ("addr", _) => {
            invalid("set server <b>/<s> addr requires an address and optionally a port.")
        }
        ("health", [state]) => match *state {
            "up" => Command::Server(ServerCmd::Health {
                target,
                state: HealthState::Up,
            }),
            "stopping" => Command::Server(ServerCmd::Health {
                target,
                state: HealthState::Stopping,
            }),
            "down" => Command::Server(ServerCmd::Health {
                target,
                state: HealthState::Down,
            }),
            _ => invalid("'set server <srv> health' expects 'up', 'stopping', or 'down'."),
        },
        ("agent", [state]) => match *state {
            "up" => Command::Server(ServerCmd::Agent { target, up: true }),
            "down" => Command::Server(ServerCmd::Agent { target, up: false }),
            _ => invalid("'set server <srv> agent' expects 'up' or 'down'."),
        },
        (
            "agent-addr" | "agent-port" | "agent-send" | "check-addr" | "check-port" | "fqdn"
            | "ssl" | "name",
            _,
        ) => Command::Unsupported {
            name: format!("set server {attr}"),
        },
        _ => invalid(format!("'set server': unknown attribute '{attr}'.")),
    }
}

fn server_toggle_state(target: &str, state: AdminState) -> Command {
    match parse_target(target) {
        Ok(target) => Command::Server(ServerCmd::State { target, state }),
        Err(e) => e,
    }
}

fn health_toggle(target: &str, enabled: bool) -> Command {
    match parse_target(target) {
        Ok(target) => Command::Server(ServerCmd::HealthCheck { target, enabled }),
        Err(e) => e,
    }
}

fn agent_toggle(target: &str, enabled: bool) -> Command {
    match parse_target(target) {
        Ok(target) => Command::Server(ServerCmd::AgentCheck { target, enabled }),
        Err(e) => e,
    }
}

fn server_weight(target: &str, weight: &str) -> Command {
    let target = match parse_target(target) {
        Ok(t) => t,
        Err(e) => return e,
    };
    match parse_weight(weight) {
        Ok(weight) => Command::Server(ServerCmd::Weight { target, weight }),
        Err(e) => e,
    }
}

/// `<backend>/<server>`, both parts non-empty.
fn parse_target(s: &str) -> Result<ServerRef, Command> {
    match s.split_once('/') {
        Some((be, srv)) if !be.is_empty() && !srv.is_empty() => Ok(ServerRef {
            backend: be.to_string(),
            server: srv.to_string(),
        }),
        _ => Err(invalid("Require 'backend/server'.")),
    }
}

fn parse_u32(s: &str) -> Result<u32, Command> {
    s.parse::<u32>()
        .map_err(|_| invalid(format!("Expects a non-negative integer, got '{s}'.")))
}

/// Weight syntax of `server.c` (`server_parse_weight_change_request`): an optional sign and digits
/// (strtol), then either `%` (relative, must not be negative) or nothing (absolute, 0..=256).
fn parse_weight(s: &str) -> Result<Weight, Command> {
    if s.is_empty() {
        return Err(invalid("Require <weight> or <weight%>."));
    }
    let (neg, digits_start) = match s.as_bytes()[0] {
        b'-' => (true, 1),
        b'+' => (false, 1),
        _ => (false, 0),
    };
    let digit_len = s[digits_start..]
        .bytes()
        .take_while(u8::is_ascii_digit)
        .count();
    if digit_len == 0 {
        return Err(invalid("Empty weight string empty or preceded by garbage"));
    }
    let end = digits_start + digit_len;
    let value: i64 = s[digits_start..end].parse::<i64>().unwrap_or(i64::MAX);
    let value = if neg { -value } else { value };
    let rest = &s[end..];

    if rest == "%" {
        if value < 0 {
            return Err(invalid("Relative weight must be positive."));
        }
        return Ok(Weight::Percent(
            u32::try_from(value.min(i64::from(u32::MAX))).unwrap_or(u32::MAX),
        ));
    }
    if !(0..=256).contains(&value) {
        return Err(invalid(
            "Absolute weight can only be between 0 and 256 inclusive.",
        ));
    }
    if !rest.is_empty() {
        return Err(invalid("Trailing garbage in weight string"));
    }
    Ok(Weight::Absolute(value as u32))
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
