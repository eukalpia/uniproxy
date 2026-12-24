//! `show|new|set|add|commit|abort|del ssl ca-file` and `... ssl crl-file` (management.txt 9.3).

use super::invalid;
use crate::command::{Command, Secret, TrustOp};
use crate::trust::FileKind;

/// `verb` is the first word; `rest` is what follows the kind of file.
pub(super) fn parse_trust(kind: FileKind, verb: &str, rest: &[&str], payload: Option<&str>) -> Command {
    let word = kind.word();
    let op = match (verb, rest) {
        ("show", []) => TrustOp::Show { file: None },
        ("show", [file]) => TrustOp::Show { file: Some((*file).to_string()) },
        ("new", [file]) => TrustOp::New((*file).to_string()),
        ("set" | "add", [file]) => match payload {
            Some(p) => TrustOp::Set { file: (*file).to_string(), payload: Secret(p.to_string()), add: verb == "add" },
            None => return invalid(format!("'{verb} ssl {word}' expects a filename and CAs as a payload\n")),
        },
        ("commit", [file]) => TrustOp::Commit((*file).to_string()),
        ("abort", [file]) => TrustOp::Abort((*file).to_string()),
        ("del", [file]) => TrustOp::Del((*file).to_string()),
        ("new" | "commit" | "abort" | "del", _) => return invalid(format!("'{verb} ssl {word}' expects a filename\n")),
        _ => return invalid(format!("'{verb} ssl {word}': unexpected arguments.")),
    };
    Command::TrustFile { kind, op }
}
