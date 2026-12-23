//! The words of a session: `set timeout cli` and `set severity-output`.

use crate::command::{Command, Severity};

use super::invalid;

/// `set timeout cli <seconds>`: a whole number of at least 1, as HAProxy takes it.
pub(super) fn parse_timeout_cli(rest: &[&str]) -> Command {
    match rest {
        [] => invalid("Expects an integer value."),
        [v] => match v.parse::<u32>() {
            Ok(n) if n >= 1 => Command::SetTimeoutCli(n),
            _ => invalid("Invalid timeout value."),
        },
        _ => invalid("'set timeout cli' takes one value."),
    }
}

pub(super) fn parse_severity(rest: &[&str]) -> Command {
    match rest {
        ["none"] => Command::SetSeverity(Severity::None),
        ["number"] => Command::SetSeverity(Severity::Number),
        ["string"] => Command::SetSeverity(Severity::String),
        _ => invalid("one of 'none', 'number', 'string' is a required argument"),
    }
}
