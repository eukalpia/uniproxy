//! Startup resync planner: teach from the old local process first (5 s), then request a full
//! resync from connected remote peers, then consider ourselves up to date. Follows section III
//! of `reference/haproxy/doc/peers-v2.0.txt` and `PEER_RESYNC_TIMEOUT` (5000 ms) in peers.c.

use uniproxy_peers::resync::{ResyncAction, ResyncPlanner};

#[test]
fn without_an_old_process_it_goes_straight_to_remote_peers() {
    let mut p = ResyncPlanner::new(0, false);
    assert_eq!(p.on_tick(0, &[]), ResyncAction::Wait);
    assert_eq!(p.on_tick(100, &[3, 4]), ResyncAction::RequestFrom(3));
    // Waits for the answer; does not ask twice.
    assert_eq!(p.on_tick(200, &[3, 4]), ResyncAction::Wait);
}

#[test]
fn old_process_teaches_within_five_seconds_and_that_finishes_resync() {
    let mut p = ResyncPlanner::new(0, true);
    assert_eq!(p.on_tick(4_999, &[]), ResyncAction::Wait);
    p.on_local_result(4_999, false);
    assert!(p.is_done());
    assert_eq!(p.on_tick(5_000, &[1]), ResyncAction::Done);
}

#[test]
fn local_partial_waits_five_more_seconds_for_another_local_teacher() {
    let mut p = ResyncPlanner::new(0, true);
    p.on_local_result(1_000, true);
    assert!(!p.is_done());
    assert_eq!(p.on_tick(5_999, &[]), ResyncAction::Wait);
    // 1000 + 5000: the wait ends, and the remote path starts.
    assert_eq!(p.on_tick(6_000, &[7]), ResyncAction::RequestFrom(7));
}

#[test]
fn no_local_teacher_and_no_remote_peer_means_up_to_date_after_timeout() {
    let mut p = ResyncPlanner::new(0, true);
    assert_eq!(p.on_tick(5_000, &[]), ResyncAction::Wait); // now remote phase, deadline 10 000
    assert_eq!(p.on_tick(9_999, &[]), ResyncAction::Wait);
    assert_eq!(p.on_tick(10_000, &[]), ResyncAction::Done);
    assert!(p.is_done());
}

#[test]
fn remote_partial_moves_on_to_another_peer() {
    let mut p = ResyncPlanner::new(0, false);
    assert_eq!(p.on_tick(0, &[1, 2]), ResyncAction::RequestFrom(1));
    p.on_remote_result(1, true);
    assert!(!p.is_done());
    assert_eq!(p.on_tick(10, &[1, 2]), ResyncAction::RequestFrom(2));
    p.on_remote_result(2, false);
    assert!(p.is_done());
}

#[test]
fn losing_the_chosen_peer_picks_another() {
    let mut p = ResyncPlanner::new(0, false);
    assert_eq!(p.on_tick(0, &[1, 2]), ResyncAction::RequestFrom(1));
    p.on_remote_lost(1);
    assert_eq!(p.on_tick(1, &[1, 2]), ResyncAction::RequestFrom(2));
}

#[test]
fn a_finished_remote_resync_ends_the_plan() {
    let mut p = ResyncPlanner::new(0, false);
    assert_eq!(p.on_tick(0, &[5]), ResyncAction::RequestFrom(5));
    p.on_remote_result(5, false);
    assert!(p.is_done());
    assert_eq!(p.on_tick(1, &[5]), ResyncAction::Done);
}

#[test]
fn reconnect_delay_is_fifty_to_two_thousand_fifty_ms() {
    use uniproxy_peers::timing::reconnect_delay_ms;
    // peers.c: 50 + ha_random() % 2000.
    assert_eq!(reconnect_delay_ms(0), 50);
    assert_eq!(reconnect_delay_ms(1999), 2049);
    assert_eq!(reconnect_delay_ms(2000), 50);
}

#[test]
fn timing_constants_match_peers_c() {
    use uniproxy_peers::timing::*;
    assert_eq!(RESYNC_TIMEOUT_MS, 5_000);
    assert_eq!(PEER_RECONNECT_TIMEOUT_MS, 5_000);
    assert_eq!(LOCAL_RECONNECT_TIMEOUT_MS, 500);
    assert_eq!(HEARTBEAT_INTERVAL_MS, 3_000);
}
