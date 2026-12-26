//! `show|new|set|commit|abort|del ssl cert` and the crt-list commands: the certificate files of the
//! backend, and the lines of its crt-list files.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
pub(super) fn show_sni(backend: &mut dyn Backend, frontend: Option<&str>, expired: Option<Duration>) -> Response {
    if frontend.is_some_and(|name| backend.frontend(name).is_none()) {
        return Response::err("Couldn't find the specified frontend!\n");
    }
    let mut rows = backend.crt_lists().map(|l| l.sni()).unwrap_or_default();
    if let Some(name) = frontend {
        rows.retain(|r| r.frontend.strip_prefix(name).is_some_and(|rest| rest.starts_with('/')));
    }
    if let Some(later) = expired {
        let then = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().saturating_add(later).as_secs();
        // (One whose time cannot be read is shown: somebody should look at it.)
        rows.retain(|r| seconds(&r.not_after).is_none_or(|end| i128::from(then) > i128::from(end)));
    }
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

/// The seconds since 1970 of `Jun 13 13:37:21 2024 GMT`, as OpenSSL writes the times of a certificate.
fn seconds(time: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let [month, day, clock, year, "GMT"] = time.split_whitespace().collect::<Vec<_>>()[..] else { return None };
    let month = MONTHS.iter().position(|m| *m == month)? as i64;
    let (day, year): (i64, i64) = (day.parse().ok()?, year.parse().ok()?);
    let clock: Vec<i64> = clock.split(':').map(|n| n.parse().ok()).collect::<Option<_>>()?;
    let [h, m, s] = clock[..] else { return None };
    if !(1..=31).contains(&day) || !(0..=9999).contains(&year) || !(0..24).contains(&h) || !(0..60).contains(&m) || !(0..=60).contains(&s) {
        return None;
    }
    // Years that begin in March, so that the day that is there every fourth year is the last one.
    let (year, month) = if month < 2 { (year - 1, month + 10) } else { (year, month - 2) };
    let days = 365 * year + year.div_euclid(4) - year.div_euclid(100) + year.div_euclid(400) + (153 * month + 2) / 5 + day - 1 - 719_468;
    Some(days * 86_400 + h * 3600 + m * 60 + s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_times_of_certificates_are_read() {
        for (text, secs) in [
            ("Jan  1 00:00:00 1970 GMT", 0),
            ("Jun 13 13:37:21 2024 GMT", 1_718_285_841),
            ("Feb 29 23:59:59 2024 GMT", 1_709_251_199),
            ("Mar  1 00:00:00 2100 GMT", 4_107_542_400),
            ("Dec 31 23:59:59 9999 GMT", 253_402_300_799),
        ] {
            assert_eq!(seconds(text), Some(secs), "{text}");
        }
        for bad in ["", "Jun 13 13:37 2024 GMT", "Moo 13 13:37:21 2024 GMT", "Jun 32 13:37:21 2024 GMT", "Jun 13 13:37:21 99999999999 GMT", "Jun 13 13:37:21 2024"] {
            assert_eq!(seconds(bad), None, "{bad}");
        }
    }
}
