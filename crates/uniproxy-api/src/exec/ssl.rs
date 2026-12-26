//! `show|new|set|commit|abort|del ssl cert` and the crt-list commands: the certificate files of the
//! backend, and the lines of its crt-list files.

use super::{Response, with_newline};
use crate::backend::{Backend, not_implemented};
use crate::certs::{CertFiles, render_info, render_list};
use crate::crt_lists::CrtListFiles;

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
        // `\\*.example.com.pem` on the command line is a file whose name begins with the asterisk.
        None => (file.strip_prefix('\\').filter(|rest| rest.starts_with('*')).unwrap_or(file), false),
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

/// `show ssl jwt`: the names, under a header, as HAProxy prints them.
pub(super) fn show_jwt(backend: &mut dyn Backend) -> Response {
    let names = backend.certs().map(|c| c.jwt()).unwrap_or_default();
    Response::ok(std::iter::once("# filename".to_owned()).chain(names).map(|name| name + "\n").collect::<String>())
}

/// `show ssl crt-list [-n] [<file>]`: the files, or the lines of one.
pub(super) fn show_crt_list(backend: &mut dyn Backend, file: Option<&str>, numbered: bool) -> Response {
    let Some(lines) = backend.crt_lists() else {
        return match file {
            None => Response::ok(String::new()),
            Some(_) => Response::err("didn't find the specified filename\n".to_string()),
        };
    };
    match file {
        None => Response::ok(with_newline(lines.files().join("\n"))),
        Some(file) => match lines.lines(file, numbered) {
            Some(rows) => Response::ok(with_newline(rows.join("\n"))),
            None => Response::err("didn't find the specified filename\n".to_string()),
        },
    }
}

/// Runs one change on the crt-list lines. Its text, or its error, is the reply.
pub(super) fn crt_list_change(
    backend: &mut dyn Backend,
    what: &str,
    op: impl FnOnce(&mut dyn CrtListFiles) -> Result<String, String>,
) -> Response {
    let Some(lines) = backend.crt_lists() else {
        return Response::err(not_implemented(what));
    };
    match op(lines) {
        Ok(text) => Response::ok(with_newline(text)),
        Err(text) => Response::err(with_newline(text)),
    }
}

/// `show ssl sni`: one tab-separated row per name, with a header, as HAProxy prints it.
pub(super) fn show_sni(backend: &mut dyn Backend) -> Response {
    let rows = backend.crt_lists().map(|l| l.sni()).unwrap_or_default();
    let mut out = String::from("# Frontend/Bind\tSNI\tNegative Filter\tType\tFilename\tNotAfter\tNotBefore\n");
    for r in rows {
        let negative = if r.negative.is_empty() { "-" } else { r.negative.as_str() };
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            r.frontend, r.sni, negative, r.kind, r.filename, r.not_after, r.not_before
        ));
    }
    Response::ok(out)
}
