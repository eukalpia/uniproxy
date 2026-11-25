//! `group` / `user ... groups` directives and `user_in_groups`.

use uniproxy_auth::Userlist;

const HAPROXY_L1: &[&str] = &[
    "group G1 users tiger,scott",
    "group G2 users xdb,scott",
    "user tiger insecure-password 'tiger-pw'",
    "user scott insecure-password 'elgato'",
    "user xdb insecure-password 'hello'",
];

const HAPROXY_L2: &[&str] = &[
    "group G1",
    "group G2",
    "user tiger insecure-password 'tiger-pw' groups G1",
    "user scott insecure-password 'elgato' groups G1,G2",
    "user xdb insecure-password 'hello' groups G2",
];

#[test]
fn group_membership_from_group_lines() {
    let list = Userlist::parse(HAPROXY_L1.iter().copied()).unwrap();
    assert!(list.user_in_groups("tiger", &["G1"]));
    assert!(!list.user_in_groups("tiger", &["G2"]));
    assert!(list.user_in_groups("scott", &["G2"]));
    assert!(list.user_in_groups("xdb", &["G9", "G2"]));
}

#[test]
fn both_haproxy_example_forms_are_functionally_identical() {
    let a = Userlist::parse(HAPROXY_L1.iter().copied()).unwrap();
    let b = Userlist::parse(HAPROXY_L2.iter().copied()).unwrap();
    for user in ["tiger", "scott", "xdb"] {
        for group in ["G1", "G2"] {
            assert_eq!(
                a.user_in_groups(user, &[group]),
                b.user_in_groups(user, &[group]),
                "{user} in {group}"
            );
        }
    }
}

#[test]
fn any_of_the_listed_groups_is_enough() {
    let list = Userlist::parse(HAPROXY_L2.iter().copied()).unwrap();
    assert!(list.user_in_groups("tiger", &["G7", "G1"]));
    assert!(!list.user_in_groups("tiger", &["G7", "G8"]));
    assert!(!list.user_in_groups("tiger", &[]));
}

#[test]
fn unknown_user_or_group_is_not_a_member() {
    let list = Userlist::parse(HAPROXY_L1.iter().copied()).unwrap();
    assert!(!list.user_in_groups("nobody", &["G1"]));
    assert!(!list.user_in_groups("tiger", &["NOPE"]));
}

#[test]
fn user_in_groups_does_not_check_the_password() {
    // Membership is a directory lookup. Authentication is check(), and the caller
    // calls both (as HAProxy's http_auth_group does).
    let list = Userlist::parse(HAPROXY_L2.iter().copied()).unwrap();
    assert!(list.user_in_groups("tiger", &["G1"]));
    assert_eq!(list.check(None), None);
}

#[test]
fn group_referencing_an_unknown_user_is_a_config_error() {
    let err =
        Userlist::parse(["group G1 users ghost", "user tiger insecure-password 'x'"]).unwrap_err();
    assert!(err.to_string().contains("no such user"), "got: {err}");
}

#[test]
fn user_referencing_an_unknown_group_is_a_config_error() {
    let err = Userlist::parse(["user tiger insecure-password 'x' groups NOPE"]).unwrap_err();
    assert!(err.to_string().contains("no such group"), "got: {err}");
}

#[test]
fn duplicate_user_and_group_are_config_errors() {
    assert!(
        Userlist::parse([
            "user a insecure-password 'x'",
            "user a insecure-password 'y'"
        ])
        .is_err()
    );
    assert!(Userlist::parse(["group G", "group G"]).is_err());
}

#[test]
fn user_without_a_password_is_a_config_error() {
    let err = Userlist::parse(["user tiger groups G1", "group G1"]).unwrap_err();
    assert!(err.to_string().contains("password"), "got: {err}");
}

#[test]
fn unknown_directive_is_a_config_error_with_its_line_number() {
    let err = Userlist::parse(["# comment", "", "frobnicate x"]).unwrap_err();
    assert_eq!(err.line(), Some(3));
}

#[test]
fn quoting_follows_haproxy_style() {
    let list = Userlist::parse([
        "user a insecure-password \"with space\"",
        "user c insecure-password \"q\\\"uote\"  # trailing comment",
    ])
    .unwrap();
    let header = |c: &str| format!("Basic {}", base64_of(c));
    assert_eq!(
        list.check(Some(header("a:with space").as_bytes())),
        Some("a")
    );
    assert_eq!(list.check(Some(header("c:q\"uote").as_bytes())), Some("c"));
}

fn base64_of(s: &str) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = s.as_bytes();
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}
