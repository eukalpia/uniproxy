//! Severity prefixes for feedback (`set severity-output`): HAProxy puts `[ERR]: ` or `[6]: ` in
//! front of messages of commands and errors, but not in the output of `show`; an error
//! of a `show` has one too.

use crate::command::{Command, Severity};
use crate::exec::{Response, Session};

/// Syslog names, as HAProxy prints them for `set severity-output string`.
const LOG_LEVELS: [&str; 8] = ["EMERG", "ALERT", "CRIT", "ERR", "WARNING", "NOTICE", "INFO", "DEBUG"];

/// Commands whose text is data for a tool to read, not feedback. (A few that show one line are feedback for HAProxy.)
fn is_output(cmd: &Command) -> bool {
    const ONE_LINE: [&str; 3] = ["show version", "show cli level", "show anon"];
    cmd.keyword().is_some_and(|k| k.starts_with("show ") && !ONE_LINE.contains(&k.as_str()) || matches!(k.as_str(), "get map" | "get acl" | "dump stats-file"))
}

/// The level of an answer: 3 of an error, and 6 of what is only said.
fn level(cmd: &Command, reply: &Response) -> usize {
    match cmd {
        // With them HAProxy shows its help.
        Command::Unknown { .. } => 6,
        _ if reply.error => 3,
        _ => 6,
    }
}

/// Adds the prefix that the session asks for to the text of a reply.
pub(super) fn prefix(cmd: &Command, session: &Session, reply: &mut Response) {
    if session.severity == Severity::None || reply.text.is_empty() || (is_output(cmd) && !reply.error) {
        return;
    }
    let level = level(cmd, reply);
    let tag = match session.severity {
        Severity::String => LOG_LEVELS[level].to_string(),
        _ => level.to_string(),
    };
    reply.text = format!("[{tag}]: {}", reply.text);
}
