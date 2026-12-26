//! Values that the decoder must refuse, and values that it must keep, and what a debug print of
//! the configuration may show.

use uniproxy_config::from_yaml;
use uniproxy_config::model::{ApiConfig, CookieMode, CookiePersist, UserPassword};
use uniproxy_config::value;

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
    let api = ApiConfig { token: Some("s3cret-token".into()), ..ApiConfig::default() };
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

#[test]
fn huge_durations_are_rejected_so_deadlines_never_overflow() {
    // 10^15 ms is ~31,700 years: adding it to Instant::now() panics on macOS.
    assert!(value::parse_duration("1000000000000000ms").is_err());
    assert!(value::parse_duration("10000000h").is_err());
    // Reasonable long lifetimes (e.g. 1 year) remain valid and safe to add to Instant::now().
    let year = value::parse_duration("8760h").expect("one year is valid");
    let _ = std::time::Instant::now() + year;
}

#[test]
fn dynamic_cookie_key_is_redacted_in_debug_output() {
    let cookie = CookiePersist {
        name: "SRV".into(),
        mode: CookieMode::Insert,
        preserve: false,
        indirect: false,
        nocache: false,
        httponly: false,
        secure: false,
        domains: Vec::new(),
        attrs: Vec::new(),
        postonly: false,
        maxidle: None,
        maxlife: None,
        dynamic_cookie_key: Some("my-dynamic-cookie-secret".into()),
    };
    let dbg = format!("{cookie:?}");
    assert!(!dbg.contains("my-dynamic-cookie-secret"), "{dbg}");
}

#[test]
fn control_characters_are_refused_in_all_paths_urls_and_interfaces() {
    let cases: &[(&str, String)] = &[
        ("backend_tls.ca", "sites:\n  a.com:\n    to: a:1\n    backend_tls:\n      ca: \"/etc/ca\\x00.pem\"\n".into()),
        ("files.root", "sites:\n  a.com:\n    files: \"/srv/www\\nfoo\"\n".into()),
        ("server_state.file", format!("{SITE}server_state:\n  file: \"/var/state\\n.txt\"\n")),
        ("stats_file", format!("{SITE}stats_file: \"/var/stats\\r.txt\"\n")),
        ("run.chroot", format!("{SITE}run:\n  chroot: \"/var/empty\\n\"\n")),
        ("run.pidfile", format!("{SITE}run:\n  pidfile: \"/var/run/u\\x00.pid\"\n")),
        ("log.access", format!("{SITE}log:\n  access: \"/var/log/a\\nb.log\"\n")),
        ("peers.tls", format!("{SITE}peers:\n  p:\n    localpeer: a\n    tls:\n      cert: \"/a\\nb.pem\"\n      key: \"/a.key\"\n      ca: \"/ca.pem\"\n    members:\n      a:\n        address: 127.0.0.1:10000\n")),
        ("client_auth.ca", "sites:\n  a.com:\n    to: a:1\n    tls:\n      cert: /a.pem\n      key: /a.key\n    client_auth:\n      ca: \"/etc/ca\\n.pem\"\n      verify: required\n".into()),
        ("ocsp.proxy", format!("{SITE}tls:\n  ocsp:\n    proxy: \"http://127.0.0.1:8080\\r\\nX: 1\"\n")),
        ("tls.acme_ca", format!("{SITE}tls:\n  acme_ca: \"https://ca.example\\x00/dir\"\n")),
        ("tls.storage", format!("{SITE}tls:\n  storage: \"/var/lib/u\\n\"\n")),
        ("listen.interface", format!("{SITE}listen:\n  http:\n    address: \":80\"\n    interface: \"eth0\\x00\"\n")),
        ("redirect.to", "sites:\n  a.com:\n    redirect:\n      to: \"https://example.com/\\x00\"\n".into()),
    ];
    for (label, src) in cases {
        let errs = errors(src);
        assert!(!errs.is_empty(), "{label}: expected control-character rejection");
    }
}

#[test]
fn reserved_framing_and_host_headers_are_refused_for_send_name_and_unique_id() {
    for hdr in [
        "Host",
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
        "Keep-Alive",
        "Proxy-Connection",
        "TE",
        "Trailer",
        "Upgrade",
    ] {
        let send_name = format!("sites:\n  a.com:\n    to: a:1\n    options:\n      send_name_header: {hdr}\n");
        assert!(!errors(&send_name).is_empty(), "send_name_header accepted {hdr}");
        let unique_id = format!("sites:\n  a.com:\n    to: a:1\n    unique_id:\n      format: \"%ci\"\n      header: {hdr}\n");
        assert!(!errors(&unique_id).is_empty(), "unique_id.header accepted {hdr}");
    }
}

/// What cannot be meant is an error with its place, and not taken in silence.
#[test]
fn contradictions_and_missing_halves_are_errors() {
    let of = |yaml: &str| uniproxy_config::from_yaml(yaml, "t.yaml").err().map(|e| e.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n")).unwrap_or_default();
    let server = |more: &str| of(&format!("sites:\n  a.test:\n    to:\n      - {{ {more} }}\n"));
    assert!(server("addr: \"https://app\", tls: false").contains("противоречит"));
    assert!(server("addr: \"h2://app\", http2: false").contains("противоречит"));
    assert_eq!(server("addr: \"https://app\", tls: true, http2: false"), "");
    let app = |more: &str| of(&format!("fastcgi_apps:\n  php:\n    docroot: /srv\n    {more}\nsites:\n  a.test:\n    to: 127.0.0.1:9000\n    fastcgi: php\n"));
    assert!(app("set_param: [{ name: PHP_ADMIN_VALUE }]").contains("value"));
    assert!(app("set_param: [{ value: x }]").contains("name"));
    assert!(app("pass_header: [{ if: \"{ src 10.0.0.0/8 }\" }]").contains("name"));
    assert_eq!(app("set_param: [{ name: A, value: b }]"), "");
    let cookie = of("sites:\n  a.test:\n    to: 127.0.0.1:1\n    cookie: { name: S, dynamic: true, dynamic_cookie_key: \"\" }\n");
    assert!(cookie.contains("пуст"), "{cookie}");
    let files = of("sites:\n  a.test:\n    routes:\n      - { files: /srv, server_state: off }\n");
    assert!(files.contains("server_state"), "{files}");
}

