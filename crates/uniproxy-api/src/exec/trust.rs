//! `show|new|set|add|commit|abort|del ssl ca-file` and `... ssl crl-file`: the files of the backend.

use super::{Response, with_newline};
use crate::backend::{Backend, not_implemented};
use crate::command::TrustOp;
use crate::trust::{FileKind, TrustFiles, render_info, render_list};

/// Runs one command on the CA or CRL files. Its text, or its error, is the reply.
pub(super) fn run(backend: &mut dyn Backend, kind: FileKind, op: &TrustOp) -> Response {
    let what = match op {
        TrustOp::Show { .. } => format!("show ssl {}", kind.word()),
        TrustOp::New(_) => format!("new ssl {}", kind.word()),
        TrustOp::Set { add: false, .. } => format!("set ssl {}", kind.word()),
        TrustOp::Set { add: true, .. } => format!("add ssl {}", kind.word()),
        TrustOp::Commit(_) => format!("commit ssl {}", kind.word()),
        TrustOp::Abort(_) => format!("abort ssl {}", kind.word()),
        TrustOp::Del(_) => format!("del ssl {}", kind.word()),
    };
    let Some(files) = backend.trust_files() else {
        return Response::err(not_implemented(&what));
    };
    let changed = match op {
        TrustOp::Show { file } => return show(files, kind, file.as_deref()),
        TrustOp::New(name) => files.new_file(kind, name),
        TrustOp::Set { file, payload, add } => files.set(kind, file, &payload.0, *add),
        TrustOp::Commit(name) => files.commit(kind, name),
        TrustOp::Abort(name) => files.abort(kind, name),
        TrustOp::Del(name) => files.del(kind, name),
    };
    match changed {
        Ok(text) => Response::ok(with_newline(text)),
        Err(text) => Response::err(with_newline(text)),
    }
}

/// `show ssl ca-file` (the list), `show ssl ca-file [*]<name>[:<index>]`.
fn show(files: &mut dyn TrustFiles, kind: FileKind, file: Option<&str>) -> Response {
    let Some(file) = file else {
        return Response::ok(render_list(&files.list(kind), kind));
    };
    let (rest, index) = match file.rsplit_once(':') {
        Some((name, index)) if !index.is_empty() && index.bytes().all(|b| b.is_ascii_digit()) => {
            (name, index.parse::<usize>().ok())
        }
        _ => (file, None),
    };
    let (name, transaction) = match rest.strip_prefix('*') {
        Some(name) => (name, true),
        None => (rest, false),
    };
    let name = name.strip_prefix('\\').filter(|n| n.starts_with('*')).unwrap_or(name);
    match files.show(kind, name, transaction) {
        Some(info) => Response::ok(render_info(rest, &info, index)),
        None => Response::err(format!("Can't display the {}: Not found!\n", kind.label())),
    }
}
