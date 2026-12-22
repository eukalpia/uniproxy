//! What a response status adds to an entry: HAProxy's `http_err_status_codes` and
//! `http_fail_status_codes`.

use uniproxy_stick::StickEntry;

/// Counts a response status for one entry. 4xx is `http_err`. 5xx is `http_fail`, except 501 and
/// 505, which HAProxy leaves out because the client caused them (`http_fail_status_codes`).
pub(super) fn count_status(entry: &StickEntry, status: u16, now_ms: u64) {
    match status {
        400..=499 => entry.on_http_err(now_ms),
        500..=599 if status != 501 && status != 505 => entry.on_http_fail(now_ms),
        _ => {}
    }
}
