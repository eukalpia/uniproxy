//! The state of one connection on the runtime API: its level, and the modes and settings that the
//! client switched on.

use super::{PROMPT_USAGE, Response};
use crate::command::{Command, PromptChange, PromptMode, Severity};
use crate::level::Level;

/// Per-connection state: the level the socket was opened with, the level the session has
/// lowered to (`operator` / `user`), and the modes the client switched on.
#[derive(Debug, Clone)]
pub struct Session {
    pub(super) socket_level: Level,
    pub(super) level: Level,
    pub(super) expert: bool,
    pub(super) experimental: bool,
    /// More lines may come after this one.
    interactive: bool,
    prompt: bool,
    /// The prompt has the uptime.
    timed: bool,
    pub(super) severity: Severity,
    pub(super) timeout_cli: Option<u32>,
    /// The key of the anonymized mode, when it is on.
    pub(super) anon: Option<u32>,
}

impl Session {
    /// A session opened on a socket with the given level.
    pub fn new(socket_level: Level) -> Self {
        Session {
            socket_level,
            level: socket_level,
            expert: false,
            experimental: false,
            interactive: false,
            prompt: false,
            timed: false,
            severity: Severity::None,
            timeout_cli: None,
            anon: None,
        }
    }

    /// The key of the anonymized mode, if it is on.
    pub fn anon(&self) -> Option<u32> {
        self.anon
    }

    /// The format of feedback, from `set severity-output`.
    pub fn severity(&self) -> Severity {
        self.severity
    }

    /// The format that the socket of this session begins with (`severity-output`).
    pub fn with_severity(self, severity: Severity) -> Self {
        Session { severity, ..self }
    }

    /// The seconds set by `set timeout cli`, if any: how long a connection of a command socket may be silent. A
    /// request over HTTP is bounded by the server's own timeout whatever it says.
    pub fn timeout_cli(&self) -> Option<u32> {
        self.timeout_cli
    }

    /// The current level (never above the socket's level).
    pub fn level(&self) -> Level {
        self.level
    }

    /// The level the socket was opened with.
    pub fn socket_level(&self) -> Level {
        self.socket_level
    }

    /// Whether `expert-mode on` is recorded.
    pub fn expert(&self) -> bool {
        self.expert
    }

    /// Whether `experimental-mode on` is recorded.
    pub fn experimental(&self) -> bool {
        self.experimental
    }

    /// Whether the connection goes on after this line of commands.
    pub fn is_interactive(&self) -> bool {
        self.interactive
    }

    /// Whether a prompt is shown, and whether the uptime is in it.
    pub fn prompt(&self) -> (bool, bool) {
        (self.prompt, self.timed)
    }

    /// `prompt`, as `cli_parse_simple` does it.
    pub(super) fn change_prompt(&mut self, change: PromptChange) {
        self.timed ^= change.timed;
        let mode = match change.mode {
            Some(mode) => mode,
            None if change.timed || !(self.prompt && self.interactive) => PromptMode::Prompt,
            None => PromptMode::NonInteractive,
        };
        self.prompt = mode == PromptMode::Prompt;
        self.interactive = mode != PromptMode::NonInteractive;
    }

    /// `operator` or `user`: what was open to a higher level goes with it.
    pub(super) fn lower_to(&mut self, level: Level) {
        self.level = level;
        self.expert = false;
        self.experimental = false;
    }

    /// Executes a command that is about nothing but the session, if `cmd` is one. Its level has been looked at.
    pub(super) fn run(&mut self, cmd: &Command) -> Option<Response> {
        match cmd {
            Command::Quit => return Some(Response { close: true, ..Response::default() }),
            Command::Echo(text) => return Some(Response::ok(format!("{text}\n"))),
            Command::PromptHelp => return Some(Response::ok(PROMPT_USAGE)),
            Command::ShowCliLevel => return Some(Response::ok(format!("{}\n", self.level.as_str()))),
            Command::ExpertMode(v) => return Some(mode("expert-mode", *v, &mut self.expert)),
            Command::ExperimentalMode(v) => return Some(mode("experimental-mode", *v, &mut self.experimental)),
            Command::Prompt(change) => self.change_prompt(*change),
            // Lowering is always allowed; raising has been refused by whoever looked at the level.
            Command::SetLevel(target) => self.lower_to(*target),
            Command::SetTimeoutCli(secs) => self.timeout_cli = Some(*secs),
            Command::SetSeverity(s) => self.severity = *s,
            _ => return None,
        }
        Some(Response::ok(""))
    }
}

fn mode(name: &str, set: Option<bool>, on: &mut bool) -> Response {
    let Some(set) = set else {
        return Response::ok(format!("{name} is {}\n", if *on { "ON" } else { "OFF" }));
    };
    *on = set;
    Response::ok("")
}
