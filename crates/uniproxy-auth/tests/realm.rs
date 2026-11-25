//! `WWW-Authenticate` challenge construction (RFC 7235 quoted-string).

use uniproxy_auth::{Realm, www_authenticate};

#[test]
fn plain_realm_is_quoted() {
    let realm = Realm::new("Restricted Area").unwrap();
    assert_eq!(www_authenticate(&realm), r#"Basic realm="Restricted Area""#);
}

#[test]
fn quotes_and_backslashes_are_escaped() {
    let realm = Realm::new(r#"a"b\c"#).unwrap();
    assert_eq!(www_authenticate(&realm), r#"Basic realm="a\"b\\c""#);
}

#[test]
fn horizontal_tab_is_allowed_in_quoted_string() {
    let realm = Realm::new("a\tb").unwrap();
    assert_eq!(www_authenticate(&realm), "Basic realm=\"a\tb\"");
}

#[test]
fn cr_lf_and_other_control_characters_are_config_errors() {
    for bad in ["a\rb", "a\nb", "a\r\nSet-Cookie: x", "nul\0byte", "del\x7f"] {
        assert!(Realm::new(bad).is_err(), "{bad:?} must be refused");
    }
}

#[test]
fn empty_realm_is_a_config_error() {
    assert!(Realm::new("").is_err());
}

#[test]
fn non_ascii_realm_is_allowed() {
    let realm = Realm::new("Zugang für Kunden").unwrap();
    assert_eq!(
        www_authenticate(&realm),
        "Basic realm=\"Zugang für Kunden\""
    );
}
