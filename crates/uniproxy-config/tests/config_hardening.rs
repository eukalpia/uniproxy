//! Values that the decoder must refuse, and values that it must keep, and what a debug print of
//! the configuration may show.

use uniproxy_config::from_yaml;
use uniproxy_config::model::{ApiConfig, UserPassword};

const SITE: &str = "sites:\n  a.com:\n    to: a:1\n";

fn errors(src: &str) -> Vec<String> {
    match from_yaml(src, "config.yaml") {
        Ok(_) => Vec::new(),
        Err(list) => list.iter().map(|e| e.to_string()).collect(),
    }
}

#[test]
fn header_table_size_zero_is_a_legal_size() {
    // RFC 7541: a table of zero bytes is allowed; the range of the key starts at 0.
    let src = format!("{SITE}limits:\n  http2:\n    header_table_size: 0b\n");
    let config = from_yaml(&src, "config.yaml").expect("accepted");
    assert_eq!(config.limits.http2.header_table_size, 0);
}

#[test]
fn a_stick_table_length_is_not_cut_to_32_bits() {
    // 2^32 + 1 used to become 1 with `as u32`.
    let src = format!("{SITE}stick_tables:\n  t:\n    type: integer\n    size: 4\n    expire: 1m\n    len: 4294967297\n");
    let errs = errors(&src);
    assert!(errs.iter().any(|e| e.contains("len слишком большой")), "{errs:?}");
}

#[test]
fn a_path_with_a_control_character_is_refused() {
    let src = format!("{SITE}tls:\n  default_cert: \"/etc/a\\nb.pem\"\n");
    let errs = errors(&src);
    assert!(errs.iter().any(|e| e.contains("управляющих символов")), "{errs:?}");
}

#[test]
fn a_debug_print_does_not_show_the_token_or_a_plain_password() {
    let api = ApiConfig { token: Some("s3cret-token".into()) };
    assert!(!format!("{api:?}").contains("s3cret-token"), "{api:?}");
    let plain = UserPassword::Insecure("hunter2".into());
    assert!(!format!("{plain:?}").contains("hunter2"), "{plain:?}");
}

fn admin_names(names: &str) -> String {
    format!("{SITE}listen:\n  admin:\n    address: 127.0.0.1:9090\n    names: {names}\n")
}

#[test]
fn listen_admin_names_are_kept_in_lower_case() {
    let config = from_yaml(&admin_names("[Admin.Example.COM]"), "config.yaml").expect("accepted");
    assert_eq!(config.listen.admin_names, vec!["admin.example.com".to_string()]);
}

#[test]
fn a_name_with_a_slash_colon_or_space_is_a_configuration_error() {
    for bad in ["[\"a/b\"]", "[\"a:9090\"]", "[\"a b\"]"] {
        let errs = errors(&admin_names(bad));
        assert!(errs.iter().any(|e| e.contains("не годится")), "{bad}: {errs:?}");
    }
}
