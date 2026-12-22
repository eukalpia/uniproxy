//! Pure parsers behind the health-check options: status lists, hex and escaped strings.

use uniproxy_config::health_parse::{parse_escaped, parse_hex, parse_status_list, validate_regex};

#[test]
fn status_list_takes_single_codes_and_ranges() {
    assert_eq!(parse_status_list("200").unwrap(), vec![(200, 200)]);
    assert_eq!(parse_status_list("200-299").unwrap(), vec![(200, 299)]);
    assert_eq!(parse_status_list("200-299, 301 ,404").unwrap(), vec![(200, 299), (301, 301), (404, 404)]);
}

#[test]
fn status_list_rejects_bad_codes_and_reversed_ranges() {
    for bad in ["", "abc", "99", "1000", "300-200", "200-", "200,,201", "200-299-300"] {
        assert!(parse_status_list(bad).is_err(), "{bad:?} must be rejected");
    }
}

#[test]
fn hex_ignores_spaces_and_needs_even_digits() {
    assert_eq!(parse_hex("00 ff 0A").unwrap(), vec![0x00, 0xff, 0x0a]);
    assert_eq!(parse_hex("").unwrap(), Vec::<u8>::new());
    assert!(parse_hex("abc").is_err());
    assert!(parse_hex("zz").is_err());
}

#[test]
fn escapes_follow_tcp_check_send() {
    assert_eq!(parse_escaped(r"PING\r\n").unwrap(), b"PING\r\n".to_vec());
    assert_eq!(parse_escaped(r"\x41\\").unwrap(), b"A\\".to_vec());
    assert!(parse_escaped(r"\q").is_err());
    assert!(parse_escaped(r"\x4").is_err());
}

#[test]
fn regex_validation_reports_bad_patterns() {
    assert!(validate_regex("^2[0-9]{2}[ \\r]").is_ok());
    assert!(validate_regex("(").is_err());
}
