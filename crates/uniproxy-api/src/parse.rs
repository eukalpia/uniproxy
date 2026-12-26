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
mod ocsp;
mod server;
mod session;
mod ssl;
mod trust;
mod table;
mod text;

use std::fmt;

use crate::command::{
    AdminState, BackendCmd, Command, CounterScope, ErrorSide, Format, FrontendCmd, InfoOpts, MapKind, PromptChange, PromptMode,
    RateLimit, ServerCmd, ServerRef, StatOpts, StatTarget, WaitCondition,
};
use crate::keywords;
use crate::trust::FileKind;
use crate::level::Level;

pub use text::{parse_text, parse_text_with_limits};

use server::{agent_toggle, health_toggle, parse_set_server, parse_target, server_toggle_state, server_weight};
use session::{parse_severity, parse_timeout_cli};
use ssl::{parse_cert, parse_crt_list, parse_crt_list_add, parse_crt_list_del};
use trust::parse_trust;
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

/// Parses the text of one command, without its payload marker, as [`crate::talk`] cuts them out of a line.
/// `None`: there is no word in it.
pub(crate) fn parse_command(text: &str, payload: Option<&str>, limits: &Limits) -> Result<Option<Command>, ParseError> {
    let commands = split_commands(text, limits.max_commands)?;
    Ok(commands.first().map(|words| build(words, payload, limits)))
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

/// The reply to a command that names no server.
pub(crate) fn no_server() -> Command {
    invalid("Require 'backend/server'.")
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
        ["auth", token] => Command::Auth((*token).into()),
        ["prompt", rest @ ..] => parse_prompt(rest),
        ["expert-mode" | "experimental-mode", _, "-"] | ["operator" | "user", "-"] | ["set", "severity-output", _, "-"] => {
            Command::Glued(Box::new(build(&words[..words.len() - 1], None, limits)))
        }
        ["expert-mode", rest @ ..] => parse_mode("expert-mode", rest).map_or_else(|e| e, Command::ExpertMode),
        ["experimental-mode", rest @ ..] => parse_mode("experimental-mode", rest).map_or_else(|e| e, Command::ExperimentalMode),
        ["operator"] => Command::SetLevel(Level::Operator),
        ["user"] => Command::SetLevel(Level::User),
        ["show", "cli", "level"] => Command::ShowCliLevel,
        ["show", "anon"] => Command::ShowAnon,
        ["dump", "stats-file"] => Command::DumpStatsFile,
        ["set", "anon", "global-key", key] => match key.parse::<u32>() {
            Ok(k) => Command::SetAnonGlobalKey(k),
            Err(_) => invalid("Value out of range (0 to 4294967295 expected)."),
        },
        ["set", "anon", "on"] => Command::SetAnon { on: true, key: None },
        ["set", "anon", "on", key] => match key.parse::<u32>() {
            Ok(k) if k >= 1 => Command::SetAnon { on: true, key: Some(k) },
            _ => invalid("Value out of range (1 to 4294967295 expected)."),
        },
        ["set", "anon", "off"] => Command::SetAnon { on: false, key: None },
        ["set", "anon", "off", _] => invalid("Key can't be added while disabling anonymized mode"),
        ["set", "anon", ..] => invalid("'set anon' only supports :\n   - 'on' [key] to enable the anonymized mode\n   - 'off' to disable the anonymized mode"),
        ["get", "var"] => invalid("Missing process-wide variable identifier."),
        ["get", "var", name] => Command::GetVar { name: (*name).to_string() },
        ["get", "var", ..] => invalid("'get var' takes one variable name."),
        ["set", "var", name, "fmt", words @ ..] if !words.is_empty() => {
            let text = words.join(" ");
            if text.len() > MAX_VAR_TEXT {
                return invalid("The text of 'set var' is too long.");
            }
            Command::SetVar { name: (*name).to_string(), text }
        }
        ["set", "var", _, "fmt"] => invalid("Missing the text of 'set var ... fmt'."),
        // Expressions are evaluated by the rules; the runtime API only sets plain texts.
        ["set", "var", _, "expr", ..] | ["set", "var", _, ..] => Command::Unsupported { name: "set var expr".into() },
        ["show", "cli", "sockets"] => Command::ShowCliSockets,
        ["show", "libs"] => Command::ShowLibs,
        ["show", "filter", rest @ ..] if !rest.is_empty() => match crate::filters::parse(rest) {
            Ok(query) => Command::ShowFilter(query),
            Err(message) => invalid(message),
        },
        ["show", "version"] => Command::ShowVersion,
        ["show", "startup-logs"] => Command::ShowStartupLogs,
        ["show", "schema", "json"] => Command::ShowSchemaJson,
        ["wait", rest @ ..] => parse_wait(rest),
        ["show", "errors", rest @ ..] => parse_show_errors(rest),
        ["show", "events", rest @ ..] => match crate::events::parse(rest) {
            Ok(opts) => Command::ShowEvents(opts),
            Err(message) => invalid(message),
        },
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
        ["show", "sess", rest @ ..] => crate::sess::parse_show(rest),
        ["show", "quic", rest @ ..] => crate::quic::parse_show(rest),
        ["show", "table", rest @ ..] => parse_show_table(rest),
        ["show", "peers", rest @ ..] => parse_show_peers(rest),
        ["show", "vrrp"] => Command::ShowVrrp { section: None },
        ["show", "vrrp", section] => Command::ShowVrrp { section: Some((*section).to_string()) },
        ["show", "vrrp", ..] => invalid("'show vrrp' takes at most one section."),
        ["show", "activity", rest @ ..] => parse_show_activity(rest),
        ["show", "threads"] => Command::ShowThreads,
        ["trace", rest @ ..] => Command::Trace(rest.iter().map(|w| (*w).to_string()).collect()),
        ["show", "trace"] => Command::ShowTrace(None),
        ["show", "trace", source] => Command::ShowTrace(Some((*source).to_string())),
        ["show", "cache"] => Command::ShowCache,
        ["clear", "cache"] => Command::ClearCache { site: None },
        ["clear", "cache", site] => Command::ClearCache { site: Some((*site).to_string()) },
        ["clear", "cache", ..] => invalid("'clear cache' takes at most one site."),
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
        ["show", "ssl", "sni", rest @ ..] => ssl::parse_sni(rest),
        ["show", "ssl", "jwt"] => Command::ShowSslJwt,
        [verb @ ("add" | "del"), "ssl", "jwt", rest @ ..] => match rest {
            [file] => Command::SetSslJwt { file: (*file).to_string(), on: *verb == "add" },
            _ => invalid(format!("'{verb} ssl jwt' expects a filename\n")),
        },
        ["show", "ssl", "ocsp-response", rest @ ..] => ocsp::parse_show(rest),
        ["show", "ssl", "ocsp-updates"] => Command::ShowSslOcspUpdates,
        ["acme", "status"] => Command::AcmeStatus,
        ["acme", "renew", cert] => Command::AcmeRenew { cert: (*cert).to_string() },
        ["acme", "challenge_ready", cert, "domain", domain] => {
            Command::AcmeChallengeReady { cert: (*cert).to_string(), domain: (*domain).to_string() }
        }
        ["set", "ssl", "ocsp-response", rest @ ..] => ocsp::parse_set(rest, payload),
        ["update", "ssl", "ocsp-response", rest @ ..] => ocsp::parse_update(rest),
        ["add", "ssl", "crt-list", rest @ ..] => parse_crt_list_add(rest, payload),
        ["del", "ssl", "crt-list", rest @ ..] => parse_crt_list_del(rest),
        ["show" | "new" | "set" | "commit" | "abort" | "del", "ssl", "cert", rest @ ..] => {
            parse_cert(w[0], rest, payload)
        }
        ["show" | "new" | "set" | "add" | "commit" | "abort" | "del", "ssl", kind @ ("ca-file" | "crl-file"), rest @ ..] => {
            let kind = if *kind == "ca-file" { FileKind::Ca } else { FileKind::Crl };
            parse_trust(kind, w[0], rest, payload)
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
        ["publish", "backend", name] => Command::Backend(BackendCmd::Publish((*name).into())),
        ["unpublish", "backend", name] => Command::Backend(BackendCmd::Unpublish((*name).into())),
        ["enable", "dynamic-cookie", "backend", name] => Command::Backend(BackendCmd::EnableDynamicCookie((*name).into())),
        ["disable", "dynamic-cookie", "backend", name] => Command::Backend(BackendCmd::DisableDynamicCookie((*name).into())),
        ["set", "dynamic-cookie-key", "backend", name, key] => {
            Command::Backend(BackendCmd::SetDynamicCookieKey { backend: (*name).into(), key: (*key).into() })
        }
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
        ["shutdown", "session", id] => match crate::sess::parse_id(id) {
            Some(id) => Command::ShutdownSession { id },
            None => invalid("Session pointer expected (use 'show sess')."),
        },
        ["shutdown", "sessions", "server", target] => match parse_target(target) {
            Ok(target) => Command::Server(ServerCmd::ShutdownSessions { target }),
            Err(e) => e,
        },
        [verb @ ("add" | "del" | "purge"), "server", rest @ ..] => crate::roster::parse(verb, rest),
        ["purge", "all", "servers", backend] => {
            Command::Roster(crate::roster::RosterCmd::PurgeAll { backend: (*backend).into() })
        }
        ["purge", "all", "servers", ..] => invalid("A backend name is expected."),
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
        Some(k) => Command::Unsupported { name: k.name.to_string() },
        None => Command::Unknown {
            words: words.to_vec(),
        },
    }
}

fn parse_mode(name: &str, rest: &[&str]) -> Result<Option<bool>, Command> {
    match rest {
        [] => Ok(None),
        ["on"] => Ok(Some(true)),
        ["off"] => Ok(Some(false)),
        _ => Err(invalid(format!("'{name}' expects 'on' or 'off'."))),
    }
}

/// `prompt [help | n | i | p | timed]*`: the last mode counts.
fn parse_prompt(rest: &[&str]) -> Command {
    let mut change = PromptChange::default();
    for word in rest {
        match *word {
            "n" => change.mode = Some(PromptMode::NonInteractive),
            "i" => change.mode = Some(PromptMode::Interactive),
            "p" => change.mode = Some(PromptMode::Prompt),
            "timed" => change.timed = true,
            "help" => return Command::PromptHelp,
            _ => return invalid(crate::exec::PROMPT_USAGE),
        }
    }
    Command::Prompt(change)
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


/// Longest wait accepted: a client that waits holds a place of the admin endpoint.
const MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// The longest text `set var` takes.
const MAX_VAR_TEXT: usize = 4096;

/// `wait {-h | [-u] <delay> [<condition> [<args>]]}`, as `cli_parse_wait` reads it.
fn parse_wait(rest: &[&str]) -> Command {
    let mut rest = rest;
    if rest.first() == Some(&"-h") {
        return Command::WaitHelp;
    }
    let uninterruptible = rest.first() == Some(&"-u");
    if uninterruptible {
        rest = &rest[1..];
    }
    let Some(delay) = rest.first() else {
        return invalid("Expects a duration in milliseconds.");
    };
    if *delay == "-h" {
        return Command::WaitHelp;
    }
    let Some(delay) = duration(delay, 1_000).filter(|d| !d.is_zero()) else {
        return invalid("Invalid duration.");
    };
    if delay > MAX_WAIT {
        return invalid("'wait' waits at most 60s here.");
    }
    let args = &rest[1..];
    let condition = match args {
        [] => None,
        ["srv-removable" | "srv-unknown", s, ..] => match server_ref(s) {
            Some(r) if args[0] == "srv-removable" => Some(WaitCondition::SrvRemovable(r)),
            Some(r) => Some(WaitCondition::SrvUnknown(r)),
            None => return invalid("Expects a server as <backend>/<server>."),
        },
        ["be-removable" | "be-unknown", b, ..] if args[0] == "be-removable" => {
            Some(WaitCondition::BeRemovable((*b).to_string()))
        }
        ["be-removable" | "be-unknown", b, ..] => Some(WaitCondition::BeUnknown((*b).to_string())),
        ["srv-removable" | "srv-unknown" | "be-removable" | "be-unknown"] => {
            return invalid("Missing server (<backend>/<server>) or backend name.");
        }
        _ => return invalid("Unknown wait condition."),
    };
    Command::Wait { delay, condition, uninterruptible }
}

/// `<number>[us|ms|s|m|h|d]`; without a unit, `unit` is that many microseconds. A number that does
/// not fit is refused.
pub(crate) fn duration(word: &str, unit: u64) -> Option<std::time::Duration> {
    let digits = word.find(|c: char| !c.is_ascii_digit()).unwrap_or(word.len());
    let n: u64 = word[..digits].parse().ok()?;
    let micros = match &word[digits..] {
        "" => n.checked_mul(unit)?,
        "us" => n,
        "ms" => n.checked_mul(1_000)?,
        "s" => n.checked_mul(1_000_000)?,
        "m" => n.checked_mul(60_000_000)?,
        "h" => n.checked_mul(3_600_000_000)?,
        "d" => n.checked_mul(86_400_000_000)?,
        _ => return None,
    };
    Some(std::time::Duration::from_micros(micros))
}

pub(crate) fn server_ref(word: &str) -> Option<ServerRef> {
    // A route's backend is named `<listener>/<route>`, so the server is what follows the last `/`: a
    // name that is given to a server has none. (For the others see `Backend::resolve`.)
    let (backend, server) = word.rsplit_once('/')?;
    (!backend.is_empty() && !server.is_empty())
        .then(|| ServerRef { backend: backend.to_string(), server: server.to_string() })
}

/// `show errors [<proxy>|-1] [request|response]`, in either order, each at most once.
fn parse_show_errors(rest: &[&str]) -> Command {
    let mut proxy = None;
    let mut side = None;
    for word in rest {
        match *word {
            "request" if side.is_none() => side = Some(ErrorSide::Request),
            "response" if side.is_none() => side = Some(ErrorSide::Response),
            "request" | "response" => return invalid("'show errors' takes one of 'request' or 'response'."),
            name if proxy.is_none() => proxy = Some(name.to_string()),
            _ => return invalid("'show errors' takes at most a proxy and a side."),
        }
    }
    let proxy = proxy.filter(|p| p != "-1");
    Command::ShowErrors { proxy, side }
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


/// `show peers [dict|-] [<section>]`: `dict` asks for the dictionary caches, `-` only keeps a
/// section named `dict` apart.
fn parse_show_peers(rest: &[&str]) -> Command {
    let (dict, rest) = match rest.first() {
        Some(&"dict") => (true, &rest[1..]),
        Some(&"-") => (false, &rest[1..]),
        _ => (false, rest),
    };
    match rest {
        [] => Command::ShowPeers { dict, section: None },
        [section] => Command::ShowPeers { dict, section: Some((*section).to_string()) },
        _ => invalid("'show peers' takes at most one section."),
    }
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
