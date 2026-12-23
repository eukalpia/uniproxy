//! Секции `userlist` → `userlists`, и ссылки `http_auth(...)` на них.

use crate::common;

use common::*;

fn texts(v: &[uniproxy_config::model::RuleText]) -> Vec<&str> {
    v.iter().map(|r| r.text.as_str()).collect()
}
use uniproxy_config::model::UserPassword;
use uniproxy_import::Severity;

const HASH: &str = "$5$abcdefgh$7wqRNL1mqQh8mDZ.0ZI5hy4AoT9y.NtNbQ7Ld4U0M9A";

fn src(extra: &str) -> String {
    format!(
        "userlist ops\n\
        \x20   group staff users alice,bob\n\
        \x20   user alice password {HASH} groups admins\n\
        \x20   user bob password {HASH}\n\
        {extra}\
frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   acl h hdr(host) -i a.example.com\n\
        \x20   use_backend app if h\n\
backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n"
    )
}

#[test]
fn users_become_userlists_with_hash_and_group_membership_merged() {
    let (cfg, _) = ok(&src(""));
    assert_eq!(cfg.userlists.len(), 1);
    let ul = &cfg.userlists[0];
    assert_eq!(ul.name, "ops");
    let alice = ul.users.iter().find(|u| u.name == "alice").unwrap();
    assert_eq!(alice.password, UserPassword::Hash(HASH.into()));
    assert_eq!(alice.groups, ["admins", "staff"]);
    let bob = ul.users.iter().find(|u| u.name == "bob").unwrap();
    assert_eq!(bob.groups, ["staff"]);
}

#[test]
fn insecure_password_maps_with_warning() {
    let extra = "    user carol insecure-password s3cret\n";
    let s = src(extra).replace(
        "    group staff users alice,bob\n",
        "    group staff users alice,bob,carol\n",
    );
    let (cfg, d) = ok(&s);
    let carol = cfg.userlists[0]
        .users
        .iter()
        .find(|u| u.name == "carol")
        .unwrap();
    assert_eq!(carol.password, UserPassword::Insecure("s3cret".into()));
    assert!(
        d.iter()
            .any(|x| x.severity == Severity::Warning && x.line == 5),
        "{d:#?}"
    );
}

#[test]
fn group_member_that_is_not_declared_is_error() {
    let s = src("").replace("users alice,bob", "users alice,ghost");
    let d = fail(&s);
    assert!(
        d.iter()
            .any(|x| x.severity == Severity::Error && x.line == 2),
        "{d:#?}"
    );
}

#[test]
fn duplicate_user_in_one_list_is_error() {
    let extra = format!("    user bob password {HASH}\n");
    let d = fail(&src(&extra));
    assert!(
        d.iter()
            .any(|x| x.severity == Severity::Error && x.line == 5),
        "{d:#?}"
    );
}

#[test]
fn auth_rule_referencing_declared_userlist_is_kept_verbatim() {
    let s = src("").replace(
        "    use_backend app if h\n",
        "    http-request auth realm admin if { http_auth(ops) }\n    use_backend app if h\n",
    );
    let (cfg, _) = ok(&s);
    assert_eq!(
        texts(&site(&cfg, "a.example.com").http_request),
        ["auth realm admin if { http_auth(ops) }"]
    );
}

#[test]
fn auth_rule_referencing_missing_userlist_is_error_with_line() {
    let s = src("").replace(
        "    use_backend app if h\n",
        "    http-request auth realm admin if { http_auth(nope) }\n    use_backend app if h\n",
    );
    let d = fail(&s);
    assert!(
        d.iter()
            .any(|x| x.severity == Severity::Error && x.line == 9),
        "{d:#?}"
    );
}
