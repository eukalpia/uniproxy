//! Commands on maps and on the pattern lists of ACLs: `<verb> map|acl [@<ver>] <name> …`.

use super::invalid;
use crate::command::{Command, MapCmd, MapEntry, MapKind};

/// `verb` is the first word, `rest` is what follows `map` or `acl`.
pub(super) fn parse(verb: &str, kind: MapKind, rest: &[&str], payload: Option<&str>) -> Command {
    let what = kind.name();
    let (version, rest) = match rest.split_first() {
        Some((first, others)) if first.starts_with('@') => match first[1..].parse::<u32>() {
            Ok(v) => (Some(v), others),
            Err(_) => return invalid("The version is a number: @<ver>."),
        },
        _ => (None, rest),
    };
    let name = |n: &&str| (*n).to_owned();
    let command = match (verb, version, rest, payload) {
        ("show", _, [], _) if version.is_none() => MapCmd::List { kind },
        ("show", _, [n], _) => MapCmd::Show { kind, version, name: name(n) },
        ("get", None, [n, value], _) => MapCmd::Get { kind, name: name(n), value: (*value).into() },
        ("clear", _, [n], _) => MapCmd::Clear { kind, version, name: name(n) },
        ("prepare", None, [n], _) => MapCmd::Prepare { kind, name: name(n) },
        ("commit", Some(version), [n], _) => MapCmd::Commit { kind, version, name: name(n) },
        ("del", None, [n, entry], _) => MapCmd::Del { kind, name: name(n), entry: entry_of(entry) },
        ("set", None, [n, entry, value], _) if kind == MapKind::Map => {
            MapCmd::Set { name: name(n), entry: entry_of(entry), value: (*value).into() }
        }
        ("add", _, [n], Some(lines)) => MapCmd::Add { kind, version, name: name(n), entries: entries(kind, lines) },
        ("add", _, [n, key], None) if kind == MapKind::Acl => {
            MapCmd::Add { kind, version, name: name(n), entries: vec![((*key).into(), String::new())] }
        }
        ("add", _, [n, key, value], None) if kind == MapKind::Map => {
            MapCmd::Add { kind, version, name: name(n), entries: vec![((*key).into(), (*value).into())] }
        }
        _ => {
            return invalid(match verb {
                "show" => format!("'show {what}' expects [[@<ver>] <{what}>]."),
                "get" => format!("'get {what}' expects <{what}> <value>."),
                "clear" => format!("'clear {what}' expects [@<ver>] <{what}>."),
                "prepare" => format!("'prepare {what}' expects <{what}>."),
                "commit" => format!("'commit {what}' expects @<ver> <{what}>."),
                "del" => format!("'del {what}' expects <{what}> <key>, or #<ref> for the key."),
                "set" => "'set map' expects <map> <key> <value>, or #<ref> for the key.".to_owned(),
                _ if kind == MapKind::Acl => "'add acl' expects [@<ver>] <acl> <pattern>, or a payload.".to_owned(),
                _ => "'add map' expects [@<ver>] <map> <key> <value>, or a payload.".to_owned(),
            });
        }
    };
    Command::Map(command)
}

/// `#0x…` names one entry, as `show map` prints it; everything else is a key.
fn entry_of(text: &str) -> MapEntry {
    match text.strip_prefix("#0x").and_then(|hex| u64::from_str_radix(hex, 16).ok()) {
        Some(id) => MapEntry::Id(id),
        None => MapEntry::Key(text.to_owned()),
    }
}

/// The entries of a payload, one on each line. In a map the first word is the key, and the rest
/// is the value.
fn entries(kind: MapKind, lines: &str) -> Vec<(String, String)> {
    let entry = |line: &str| match line.split_once([' ', '\t']) {
        Some((key, value)) if kind == MapKind::Map => (key.to_owned(), value.trim().to_owned()),
        _ => (line.to_owned(), String::new()),
    };
    lines.lines().map(str::trim).filter(|l| !l.is_empty()).map(entry).collect()
}
