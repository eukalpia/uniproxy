//! `user`/`uid`, `group`/`gid`, `ulimit-n`, `fd-hard-limit`, `strict-limits` become the `run`
//! block; `noreuseport` and `tune.maxaccept` are named as not carried over.

use crate::common;
use std::time::Duration;

use common::*;
use uniproxy_config::model::CloseSpread;
use uniproxy_import::Severity;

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
fn the_times_of_a_soft_stop_come_across() {
    let run = |lines: &[&str]| ok(&with_global(lines)).0.run;
    let r = run(&["hard-stop-after 90s", "close-spread-time 1m"]);
    assert_eq!((r.hard_stop_after, r.close_spread), (Duration::from_secs(90), CloseSpread::Over(Duration::from_secs(60))));
    // Without a unit: milliseconds.
    let r = run(&["close-spread-time 5000"]);
    assert_eq!((r.hard_stop_after, r.close_spread), (Duration::from_secs(30), CloseSpread::Over(Duration::from_secs(5))));
    assert_eq!(run(&["close-spread-time infinite"]).close_spread, CloseSpread::Never);
    // HAProxy accepts any two times, and waits without end when nothing is said about it.
    for lines in [&["hard-stop-after 10s", "close-spread-time 60s"][..], &["close-spread-time 60s"][..]] {
        let (cfg, d) = ok(&with_global(lines));
        assert_eq!((cfg.run.hard_stop_after, cfg.run.close_spread), (Duration::from_secs(61), CloseSpread::Over(Duration::from_secs(60))));
        assert!(has_warning(&d, lines.len() + 1, "close-spread-time"), "{d:#?}");
    }
    assert!(has_error(&fail(&with_global(&["close-spread-time often"])), 2, "close-spread-time"));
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

#[test]
fn prealloc_fd_and_no_memory_trimming_are_warnings_not_errors() {
    let src = with_global(&["prealloc-fd 1", "no-memory-trimming"]);
    let (_, d) = ok(&src);
    let warned = |kw: &str| d.iter().any(|x| x.severity == Severity::Warning && x.message.contains(kw));
    assert!(warned("prealloc-fd"), "{d:#?}");
    assert!(warned("no-memory-trimming"), "{d:#?}");
}
