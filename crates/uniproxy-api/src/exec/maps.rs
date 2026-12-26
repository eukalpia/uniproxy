//! Maps and the pattern lists of ACLs.

use super::{Response, with_newline};
use crate::backend::{Backend, MapTable};
use crate::command::{MapCmd, MapKind};

/// Entries that are fetched at a time.
const PAGE: usize = 1024;

pub(super) fn run(cmd: &MapCmd, backend: &mut dyn Backend) -> Response {
    let (kind, name) = match cmd {
        MapCmd::List { kind } => return Response::ok(list(*kind, backend)),
        MapCmd::Set { name, .. } => (MapKind::Map, name),
        MapCmd::Show { kind, name, .. }
        | MapCmd::Get { kind, name, .. }
        | MapCmd::Add { kind, name, .. }
        | MapCmd::Del { kind, name, .. }
        | MapCmd::Clear { kind, name, .. }
        | MapCmd::Prepare { kind, name }
        | MapCmd::Commit { kind, name, .. } => (*kind, name),
    };
    let Some(map) = backend.map(kind, name) else {
        return Response::err(match kind {
            MapKind::Map => "Unknown map identifier. Please use #<id> or <file>.\n",
            MapKind::Acl => "Unknown ACL identifier. Please use #<id> or <file>.\n",
        });
    };
    let done = |r: Result<(), String>| match r {
        Ok(()) => Response::ok(""),
        Err(e) => Response::err(with_newline(e)),
    };
    let found = |there: bool| done(if there { Ok(()) } else { Err("Key not found.".into()) });
    match cmd {
        MapCmd::List { .. } => Response::ok(""),
        MapCmd::Show { version, .. } => match show(kind, *version, &*map) {
            Some(text) => Response::ok(text),
            None => Response::err("There is no such version.\n"),
        },
        MapCmd::Get { value, .. } => Response::ok(get(kind, value, &*map)),
        MapCmd::Add { version, entries, .. } => done(map.add(*version, entries)),
        MapCmd::Del { entry, .. } => found(map.del(entry)),
        MapCmd::Set { entry, value, .. } => found(map.set(entry, value)),
        MapCmd::Clear { version, .. } => done(map.clear(*version)),
        MapCmd::Prepare { .. } => match map.prepare() {
            Ok(version) => Response::ok(format!("New version created: {version}\n")),
            Err(e) => done(Err(e)),
        },
        MapCmd::Commit { version, .. } => done(map.commit(*version)),
    }
}

fn list(kind: MapKind, backend: &dyn Backend) -> String {
    let mut out = String::from("# id (file) description\n");
    for m in backend.maps(kind) {
        let source = if m.name.starts_with("virt@") { "a virtual" } else { "a" };
        out.push_str(&format!(
            "{} ({}) {source} file used by {}. curr_ver={} next_ver={} entry_cnt={}\n",
            m.id,
            printable(m.name.as_bytes()),
            kind.name(),
            m.version,
            m.last_version,
            m.entries
        ));
    }
    out
}

fn show(kind: MapKind, version: Option<u32>, map: &dyn MapTable) -> Option<String> {
    let (mut out, mut from) = (String::new(), Some(0));
    while let Some(at) = from {
        let (entries, next) = map.page(version, at, PAGE)?;
        for e in entries {
            let mut line = format!("0x{:x} {}", e.id, printable(&e.key));
            if kind == MapKind::Map {
                line.push(' ');
                line.push_str(&printable(&e.value));
            }
            line.push('\n');
            if out.len() + line.len() > super::MAX_SHOW_BYTES {
                out.push_str(&format!("# output truncated at {} bytes\n", super::MAX_SHOW_BYTES));
                return Some(out);
            }
            out.push_str(&line);
        }
        from = next;
    }
    Some(out)
}

/// One line for each way in which the list is matched.
fn get(kind: MapKind, value: &str, map: &dyn MapTable) -> String {
    let mut out = String::new();
    for m in map.lookup(value) {
        let case = if m.icase { "insensitive" } else { "sensitive" };
        out.push_str(&format!("type={}, case={case}", m.method));
        let (hit, key) = match kind {
            MapKind::Map => ("found", "key"),
            MapKind::Acl => ("match", "pattern"),
        };
        match m.entry {
            None => out.push_str(&format!(", {hit}=no")),
            Some(e) => {
                let index = if m.indexed { "tree" } else { "list" };
                out.push_str(&format!(", {hit}=yes, idx={index}, {key}=\"{}\"", printable(&e.key)));
                if kind == MapKind::Map {
                    out.push_str(&format!(", value=\"{}\", type=\"str\"", printable(&e.value)));
                }
            }
        }
        out.push('\n');
    }
    out
}

/// Rules can put what clients send into a list. It must not look like other lines of the
/// answer, nor control the terminal it is shown on.
fn printable(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for c in String::from_utf8_lossy(bytes).chars() {
        match c.is_control() {
            true => out.push_str(&format!("\\x{:02x}", c as u32)),
            false => out.push(c),
        }
    }
    out
}
