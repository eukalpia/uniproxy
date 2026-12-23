//! `wait` over HTTP: the delay, the conditions that are checked again while waiting, the texts,
//! and the level it needs.

use std::time::{Duration, Instant};

use crate::api_more::{TOKEN, api, with_rig};

#[test]
fn wait_sleeps_for_the_delay_and_says_done() {
    let (said, took) = with_rig(|r| {
        let began = Instant::now();
        let said = api(r.admin, "wait 120ms", Some(TOKEN));
        (said, began.elapsed())
    });
    assert_eq!(said, "Done.\n");
    assert!(took >= Duration::from_millis(120), "{took:?}");
}

#[test]
fn wait_conditions_are_checked_with_haproxy_texts() {
    let out = with_rig(|r| {
        let name = r.server.clone();
        vec![
            api(r.admin, "wait 100ms be-unknown no-such-backend", Some(TOKEN)),
            api(r.admin, "wait 100ms be-removable a.test", Some(TOKEN)),
            api(r.admin, "wait 100ms srv-removable a.test/nowhere", Some(TOKEN)),
            api(r.admin, &format!("wait 100ms srv-removable {name}"), Some(TOKEN)),
            api(r.admin, &format!("wait 100ms srv-unknown {name}"), Some(TOKEN)),
            api(r.admin, "wait -h", Some(TOKEN)),
        ]
    });
    assert_eq!(out[0], "Done.\n");
    assert_eq!(out[1], "Failed. This backend cannot be removed at runtime.\n");
    assert_eq!(out[2], "Failed. No such server.\n");
    assert_eq!(out[3], "Failed. Only servers in maintenance mode can be deleted.\n");
    assert_eq!(out[4], "Failed. Server not scheduled for purge.\n");
    assert!(out[5].starts_with("Usage: wait {-h|[-u] <duration>}"), "{}", out[5]);
}

#[test]
fn wait_needs_admin_and_refuses_bad_delays_and_long_ones() {
    let out = with_rig(|r| {
        vec![
            api(r.admin, "wait 10ms", None),
            api(r.admin, "wait 0", Some(TOKEN)),
            api(r.admin, "wait 2h", Some(TOKEN)),
            api(r.admin, "wait -u 1x", Some(TOKEN)),
        ]
    });
    assert_eq!(out[0], "Permission denied\n");
    assert_eq!(out[1], "Invalid duration.\n");
    assert_eq!(out[2], "'wait' waits at most 60s here.\n");
    assert_eq!(out[3], "Invalid duration.\n");
}
