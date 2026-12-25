//! `acme status`, `acme renew` and `acme challenge_ready`: the backend's ACME control.

use super::{Response, with_newline};
use crate::acme::render_status;
use crate::backend::{Backend, not_implemented};

/// `acme status`: the header and one line per certificate.
pub(super) fn status(backend: &mut dyn Backend) -> Response {
    let Some(ctl) = backend.acme() else {
        return Response::err(not_implemented("acme status"));
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    Response::ok(render_status(&ctl.rows(), now))
}

/// `acme renew <certificate>`.
pub(super) fn renew(backend: &mut dyn Backend, cert: &str) -> Response {
    let Some(ctl) = backend.acme() else {
        return Response::err(not_implemented("acme renew"));
    };
    match ctl.renew(cert) {
        Ok(text) => Response::ok(with_newline(text)),
        Err(text) => Response::err(with_newline(text)),
    }
}

/// `acme challenge_ready <certificate> domain <domain>`.
pub(super) fn challenge_ready(backend: &mut dyn Backend, cert: &str, domain: &str) -> Response {
    let Some(ctl) = backend.acme() else {
        return Response::err(not_implemented("acme challenge_ready"));
    };
    match ctl.challenge_ready(cert, domain) {
        Ok(text) => Response::ok(with_newline(text)),
        Err(text) => Response::err(with_newline(text)),
    }
}
