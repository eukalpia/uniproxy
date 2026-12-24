//! `http-err-codes` and `http-fail-codes` as the process counts them. The sets are process-wide,
//! so the tests of this program take turns.

use std::sync::{Mutex, MutexGuard, PoisonError};

use uniproxy_config::model::{HttpCodes, StatusCodes};
use uniproxy_core::stick::count::{classify, set_codes};

static TURN: Mutex<()> = Mutex::new(());

fn turn() -> MutexGuard<'static, ()> {
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Sets both sets from their words, each applied in order from nothing.
fn with(err: &str, fail: &str) {
    let of = |words: &str| {
        let mut c = StatusCodes::EMPTY;
        words.split_whitespace().for_each(|w| c.apply(w).unwrap());
        c
    };
    set_codes(HttpCodes { err: of(err), fail: of(fail) });
}

#[test]
fn the_defaults_count_4xx_as_errors_and_5xx_as_failures_but_not_501_and_505() {
    let _t = turn();
    set_codes(HttpCodes::default());
    assert_eq!(classify(404), (true, false));
    assert_eq!(classify(503), (false, true));
    assert_eq!(classify(501), (false, false));
    assert_eq!(classify(505), (false, false));
    assert_eq!(classify(200), (false, false));
    assert_eq!(classify(0), (false, false));
}

#[test]
fn a_code_is_taken_out_of_errors_and_put_into_them_by_the_settings() {
    let _t = turn();
    with("400-499 -404 +503", "500-599 -500");
    assert_eq!(classify(404), (false, false));
    assert_eq!(classify(503), (true, true));
    assert_eq!(classify(500), (false, false));
    assert_eq!(classify(502), (false, true));
    set_codes(HttpCodes::default());
}

#[test]
fn a_status_can_be_an_error_and_a_failure_at_once() {
    let _t = turn();
    with("400-599", "500-599");
    assert_eq!(classify(502), (true, true));
    set_codes(HttpCodes::default());
}
