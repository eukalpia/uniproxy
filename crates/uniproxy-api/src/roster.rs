//! The commands that change which servers there are: `add server`, `del server`, `purge server`
//! and `purge all servers`. The texts are HAProxy's.

use crate::backend::{Backend, not_implemented};
use crate::command::{Command, ServerRef};
use crate::exec::Response;
use crate::parse::{no_server, server_ref};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RosterCmd {
    /// `add server help`: the keywords that a new server may have.
    Help,
    /// `add server <backend>/<server> <address> [<keyword>...]`.
    Add { server: ServerRef, words: Vec<String> },
    /// `del server <backend>/<server>`.
    Del(ServerRef),
    /// `purge server <backend>/<server>`: as soon as nothing uses it.
    Purge(ServerRef),
    /// `purge all servers <backend>`.
    PurgeAll { backend: String },
}

impl RosterCmd {
    /// The documented keyword.
    pub fn keyword(&self) -> &'static str {
        match self {
            RosterCmd::Help | RosterCmd::Add { .. } => "add server",
            RosterCmd::Del(_) => "del server",
            RosterCmd::Purge(_) => "purge server",
            RosterCmd::PurgeAll { .. } => "purge all servers",
        }
    }
}

/// What `purge all servers` has done.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Purged {
    pub removed: usize,
    /// They go as soon as nothing uses them.
    pub scheduled: usize,
    /// Something of the configuration names them.
    pub skipped: usize,
}

/// The servers of the backends, for those who change them.
pub trait Roster {
    /// The keywords that [`Roster::add`] knows.
    fn keywords(&self) -> Vec<&'static str>;

    /// Adds a server with these words: its address and the keywords. What it returns are warnings.
    fn add(&mut self, server: &ServerRef, words: &[String]) -> Result<Vec<String>, String>;

    /// Removes a server that nothing uses.
    fn del(&mut self, server: &ServerRef) -> Result<(), String>;

    /// Removes a server, now or as soon as nothing uses it. Returns whether it is gone.
    fn purge(&mut self, server: &ServerRef) -> Result<bool, String>;

    fn purge_all(&mut self, backend: &str) -> Result<Purged, String>;
}

/// Parses what follows `add server`, `del server` and `purge server`.
pub(crate) fn parse(verb: &str, words: &[&str]) -> Command {
    if let ("add", ["help", ..]) = (verb, words) {
        return Command::Roster(RosterCmd::Help);
    }
    let Some((server, rest)) = words.split_first().and_then(|(target, rest)| Some((server_ref(target)?, rest))) else {
        return no_server();
    };
    match (verb, rest) {
        ("add", _) => Command::Roster(RosterCmd::Add { server, words: rest.iter().map(|w| (*w).to_owned()).collect() }),
        ("del", []) => Command::Roster(RosterCmd::Del(server)),
        ("purge", []) => Command::Roster(RosterCmd::Purge(server)),
        _ => Command::Invalid { message: format!("'{verb} server' expects <backend>/<server> and nothing else.\n") },
    }
}

pub(crate) fn run(cmd: &RosterCmd, backend: &mut dyn Backend) -> Response {
    let resolved = match cmd {
        RosterCmd::Del(server) | RosterCmd::Purge(server) => Some(backend.resolve(server)),
        _ => None,
    };
    let Some(roster) = backend.roster() else { return Response::err(not_implemented(cmd.keyword())) };
    let done = match cmd {
        RosterCmd::Help => Ok(std::iter::once("List of keywords supported for dynamic server:\n".to_owned()).chain(roster.keywords().iter().map(|k| format!("{k}\n"))).collect()),
        RosterCmd::Add { server, words } => roster.add(server, words).map(|warnings| {
            let told: String = warnings.iter().map(|w| format!("warning: {w}\n")).collect();
            format!("{told}New server registered.\n")
        }),
        RosterCmd::Del(server) => roster.del(resolved.as_ref().unwrap_or(server)).map(|()| "Server deleted.\n".into()),
        RosterCmd::Purge(server) => {
            roster.purge(resolved.as_ref().unwrap_or(server)).map(|gone| if gone { "Server deleted.\n".into() } else { "Server scheduled for purge.\n".into() })
        }
        RosterCmd::PurgeAll { backend } => roster.purge_all(backend).map(|p| {
            format!("Servers backend iteration performed: {} removed, {} scheduled, {} skipped.\n", p.removed, p.scheduled, p.skipped)
        }),
    };
    match done {
        Ok(text) => Response::ok(text),
        Err(why) => Response::err(format!("{}\n", why.trim_end())),
    }
}
