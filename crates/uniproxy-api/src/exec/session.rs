//! The state of one connection on the runtime API: its level, and the modes and settings that the
//! client switched on.

use crate::command::{PromptMode, Severity};
use crate::level::Level;

/// Per-connection state: the level the socket was opened with, the level the session has
/// lowered to (`operator` / `user`), and the modes the client switched on.
#[derive(Debug, Clone)]
pub struct Session {
    pub(super) socket_level: Level,
    pub(super) level: Level,
    pub(super) expert: bool,
    pub(super) experimental: bool,
    pub(super) prompt: Option<PromptMode>,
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
            prompt: None,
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

    /// The seconds set by `set timeout cli`, if any. Recorded for the session; a request to the
    /// runtime API is bounded by the server's own timeout whatever it says.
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

    /// The last prompt mode selected with `prompt`.
    pub fn prompt(&self) -> Option<PromptMode> {
        self.prompt
    }
}
