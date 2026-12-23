//! `user`/`uid`, `group`/`gid`, `ulimit-n`, `fd-hard-limit`, `strict-limits` become the `run`
//! block; `noreuseport` and `tune.maxaccept` are named as not carried over.

use crate::common;
use common::*;

fn with_global(lines: &[&str]) -> String {
    let mut s = String::from("global\n");
    for l in lines {
        s.push_str("    ");
        s.push_str(l);
        s.push('\n');
    }
    s.push_str("defaults\n    mode http\nfrontend web\n    bind :8080\n    default_backend app\nbackend app\n    server s1 10.0.0.1:8080\n");
    s
}

#[test]
fn user_and_group_become_the_account_of_the_process() {
    let (cfg, _) = ok(&with_global(&["user uniproxy", "group web"]));
    assert_eq!(cfg.run.user.as_deref(), Some("uniproxy"));
    assert_eq!(cfg.run.group.as_deref(), Some("web"));
}

#[test]
fn uid_and_gid_take_numbers() {
    let (cfg, _) = ok(&with_global(&["uid 1000", "gid 1001"]));
    assert_eq!(cfg.run.user.as_deref(), Some("1000"));
    assert_eq!(cfg.run.group.as_deref(), Some("1001"));
}

#[test]
fn a_bad_account_name_is_an_error_at_its_line() {
    let d = fail(&with_global(&["user \"bad name!\""]));
    assert!(has_error(&d, 2, "user: неверное имя"), "{d:#?}");
}

#[test]
fn ulimit_n_fd_hard_limit_and_strict_limits_come_across() {
    let (cfg, _) = ok(&with_global(&["ulimit-n 65536", "fd-hard-limit 131072", "strict-limits"]));
    assert_eq!(cfg.run.max_open_files, Some(65_536));
    assert_eq!(cfg.run.open_files_hard, Some(131_072));
    assert!(cfg.run.strict_limits);
}

#[test]
fn noreuseport_and_tune_maxaccept_are_named_as_not_carried_over() {
    let (_, d) = ok(&with_global(&["noreuseport", "tune.maxaccept 64"]));
    assert!(has_warning(&d, 2, "noreuseport"), "{d:#?}");
    assert!(has_warning(&d, 3, "tune.maxaccept"), "{d:#?}");
}
