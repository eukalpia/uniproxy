//! What a response status adds to an entry: HAProxy's `http_err_status_codes` and
//! `http_fail_status_codes`, set by `http-err-codes` and `http-fail-codes` (`http_err_codes` and
//! `http_fail_codes` of the configuration).

use std::sync::atomic::{AtomicU64, Ordering};

use uniproxy_config::model::{DEFAULT_ERR_CODES, DEFAULT_FAIL_CODES, HttpCodes, StatusCodes};
use uniproxy_stick::StickEntry;

/// The two sets, one word per 64 codes, read on every response: plain atomics, no lock.
static ERR: [AtomicU64; 8] = words(DEFAULT_ERR_CODES);
static FAIL: [AtomicU64; 8] = words(DEFAULT_FAIL_CODES);

const fn words(codes: StatusCodes) -> [AtomicU64; 8] {
    let mut out = [const { AtomicU64::new(0) }; 8];
    let mut i = 0;
    while i < 8 {
        out[i] = AtomicU64::new(codes.0[i]);
        i += 1;
    }
    out
}

/// Sets the codes of the process. Called when the configuration is loaded.
pub fn set_codes(codes: HttpCodes) {
    for (slot, word) in ERR.iter().zip(codes.err.0) {
        slot.store(word, Ordering::Relaxed);
    }
    for (slot, word) in FAIL.iter().zip(codes.fail.0) {
        slot.store(word, Ordering::Relaxed);
    }
}

/// Whether `status` is in one of the sets (`words`).
fn has(words: &[AtomicU64; 8], status: u16) -> bool {
    let i = usize::from(status.wrapping_sub(100));
    words.get(i >> 6).is_some_and(|w| (w.load(Ordering::Relaxed) >> (i & 63)) & 1 == 1)
}

/// Whether a response with `status` is an error and whether it is a failure.
pub fn classify(status: u16) -> (bool, bool) {
    (has(&ERR, status), has(&FAIL, status))
}

/// Counts a response status for one entry. An error and a failure are counted independently, as
/// HAProxy does: a code may be in both sets.
pub fn count_status(entry: &StickEntry, status: u16, now_ms: u64) {
    let (err, fail) = classify(status);
    if err {
        entry.on_http_err(now_ms);
    }
    if fail {
        entry.on_http_fail(now_ms);
    }
}
