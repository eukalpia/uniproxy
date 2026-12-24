//! `http_err_codes` and `http_fail_codes`: HAProxy's `http-err-codes` and `http-fail-codes`.

use uniproxy_config::from_yaml;
use uniproxy_config::model::{DEFAULT_ERR_CODES, DEFAULT_FAIL_CODES, StatusCodes};

const SITE: &str = "sites:\n  a.com:\n    to: a:1\n";

fn codes_of(arg: &str) -> StatusCodes {
    let mut c = StatusCodes::EMPTY;
    c.apply(arg).unwrap();
    c
}

fn listed(c: &StatusCodes) -> Vec<u16> {
    (100..=599).filter(|&s| c.contains(s)).collect()
}

#[test]
fn the_defaults_are_haproxys() {
    assert!(DEFAULT_ERR_CODES.contains(400) && DEFAULT_ERR_CODES.contains(499) && !DEFAULT_ERR_CODES.contains(500));
    assert!(DEFAULT_FAIL_CODES.contains(500) && DEFAULT_FAIL_CODES.contains(599));
    assert!(!DEFAULT_FAIL_CODES.contains(501) && !DEFAULT_FAIL_CODES.contains(505) && !DEFAULT_FAIL_CODES.contains(499));
    let c = from_yaml(SITE, "t.yaml").unwrap();
    assert_eq!(c.http_codes.err, DEFAULT_ERR_CODES);
    assert_eq!(c.http_codes.fail, DEFAULT_FAIL_CODES);
}

#[test]
fn a_replacement_lists_exactly_its_ranges() {
    let c = codes_of("400,402-444,446-480,490");
    assert!(c.contains(400) && !c.contains(401) && c.contains(402) && c.contains(444) && !c.contains(445) && c.contains(490));
    assert!(!c.contains(481) && !c.contains(491));
}

#[test]
fn signs_add_and_remove_from_the_set_they_are_given_to() {
    let mut c = StatusCodes::EMPTY.with_range(400, 499);
    c.apply("-450").unwrap();
    c.apply("+500").unwrap();
    assert!(!c.contains(450) && c.contains(449) && c.contains(451) && c.contains(500));
    c.apply("-450-459").unwrap();
    assert!(!c.contains(455) && c.contains(460));
}

#[test]
fn a_range_with_a_sign_keeps_the_rest_of_the_set() {
    let mut c = DEFAULT_ERR_CODES;
    c.apply("+501,505").unwrap();
    assert!(c.contains(400) && c.contains(501) && c.contains(505) && !c.contains(500));
}

#[test]
fn the_bounds_and_the_order_are_checked() {
    for bad in ["99", "600", "5-4", "400-", "-", "+", "", "4a", "400,,401", "400 500", "1-600", "0x190"] {
        let mut c = StatusCodes::EMPTY;
        assert!(c.apply(bad).is_err(), "{bad:?} must be refused");
    }
    // A refused argument changes nothing.
    let mut c = DEFAULT_ERR_CODES;
    assert!(c.apply("600").is_err());
    assert_eq!(c, DEFAULT_ERR_CODES);
}

#[test]
fn the_codes_outside_the_bitmap_are_not_in_it() {
    let c = DEFAULT_FAIL_CODES;
    for s in [0u16, 99, 600, 1000, u16::MAX] {
        assert!(!c.contains(s), "{s}");
    }
    assert_eq!(listed(&codes_of("100-101,599")), vec![100, 101, 599]);
}

#[test]
fn the_configuration_applies_its_words_in_order_from_the_default() {
    let c = from_yaml(&format!("http_err_codes: \"400-499 -450 +500\"\n{SITE}"), "t.yaml").unwrap();
    assert!(!c.http_codes.err.contains(450) && c.http_codes.err.contains(500) && c.http_codes.err.contains(401));
    let c = from_yaml(&format!("http_fail_codes: \"+403\"\n{SITE}"), "t.yaml").unwrap();
    assert!(c.http_codes.fail.contains(403) && c.http_codes.fail.contains(500) && !c.http_codes.fail.contains(501));
}

#[test]
fn a_bad_word_is_an_error_at_its_place() {
    let errs = from_yaml(&format!("http_err_codes: \"400-499 999\"\n{SITE}"), "t.yaml").unwrap_err();
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].line, 1);
}
