//! `show ssl ocsp-response`, `set ssl ocsp-response`, `update ssl ocsp-response` and
//! `show ssl ocsp-updates`: the stapled responses of the backend.

use super::{Response, with_newline};
use crate::backend::{Backend, not_implemented};
use crate::ocsp::{OcspFormat, render_list, render_one, render_updates};

/// `show ssl ocsp-response [<format>] [<id|path>]`.
pub(super) fn show(backend: &mut dyn Backend, format: OcspFormat, target: Option<&str>) -> Response {
    let Some(files) = backend.ocsp() else {
        return Response::err(not_implemented("show ssl ocsp-response"));
    };
    let entries = files.entries();
    match target {
        None => Response::ok(render_list(&entries)),
        Some(target) => match render_one(&entries, format, target) {
            Some(text) => Response::ok(text),
            None => Response::err("Certificate ID or path does not match any certificate.\n"),
        },
    }
}

/// `show ssl ocsp-updates`.
pub(super) fn updates(backend: &mut dyn Backend) -> Response {
    let Some(files) = backend.ocsp() else {
        return Response::err(not_implemented("show ssl ocsp-updates"));
    };
    Response::ok(render_updates(&files.entries()))
}

/// `set ssl ocsp-response`: the line breaks of the payload are removed first, as HAProxy does.
pub(super) fn set(backend: &mut dyn Backend, response: &str) -> Response {
    let Some(files) = backend.ocsp() else {
        return Response::err(not_implemented("set ssl ocsp-response"));
    };
    let compact: String = response.chars().filter(|c| *c != '\r' && *c != '\n').collect();
    match files.set(&compact) {
        Ok(text) => Response::ok(with_newline(text)),
        Err(text) => Response::err(with_newline(text)),
    }
}

/// `update ssl ocsp-response <file>`: the update task makes the request; see `show ssl ocsp-updates`.
pub(super) fn update(backend: &mut dyn Backend, file: &str) -> Response {
    let Some(files) = backend.ocsp() else {
        return Response::err(not_implemented("update ssl ocsp-response"));
    };
    match files.ask_update(file) {
        Ok(text) => Response::ok(with_newline(text)),
        Err(text) => Response::err(with_newline(text)),
    }
}
