//! `show|new|set|commit|abort|del ssl cert`: the certificate files of the backend.

use super::{Response, with_newline};
use crate::backend::{Backend, not_implemented};
use crate::certs::{CertFiles, render_info, render_list};

/// `show ssl cert` (no file: the list) and `show ssl cert [*]<file>`.
pub(super) fn show(file: Option<&str>, backend: &mut dyn Backend) -> Response {
    let Some(certs) = backend.certs() else {
        return Response::err(not_implemented("show ssl cert"));
    };
    let Some(file) = file else {
        return Response::ok(render_list(&certs.list()));
    };
    let (name, transaction) = match file.strip_prefix('*') {
        Some(name) => (name, true),
        None => (file, false),
    };
    match certs.show(name, transaction) {
        Some(info) => Response::ok(render_info(file, &info)),
        None => Response::err("Can't display the certificate: Not found or the certificate is a bundle!\n"),
    }
}

/// Runs one change on the certificate files. Its text, or its error, is the reply.
pub(super) fn change(
    backend: &mut dyn Backend,
    what: &str,
    op: impl FnOnce(&mut dyn CertFiles) -> Result<String, String>,
) -> Response {
    let Some(certs) = backend.certs() else {
        return Response::err(not_implemented(what));
    };
    match op(certs) {
        Ok(text) => Response::ok(with_newline(text)),
        Err(text) => Response::err(with_newline(text)),
    }
}
