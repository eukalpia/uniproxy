//! The identifiers of the listener (`so_id`, `so_name`) and of the processes (`worker_id`,
//! `master_id`), as configuration.txt 7.3.2 and 7.3.3 describe them.

use crate::fetch_common::{int, run, text};
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::fact::Fact;
use uniproxy_acl::fetch::{set_master_id, set_worker_id, uuid_v7};
use uniproxy_acl::sample::Sample;

#[test]
fn so_id_and_so_name_are_those_of_the_listener() {
    let c = TestCtx {
        facts: vec![(Fact::ListenerId, Sample::Int(2)), (Fact::ListenerName, Sample::Str(b"front".to_vec().into()))],
        ..TestCtx::default()
    };
    assert_eq!(int(run("so_id", &c, &[])), Some(2));
    assert_eq!(text(run("so_name", &c, &[])).as_deref(), Some("front"));
}

#[test]
fn so_name_is_absent_for_a_listener_without_a_name() {
    // HAProxy's so_name fails when the bind line has no name; so_id still has the number.
    let c = TestCtx { facts: vec![(Fact::ListenerId, Sample::Int(1))], ..TestCtx::default() };
    assert_eq!(int(run("so_id", &c, &[])), Some(1));
    assert_eq!(text(run("so_name", &c, &[])), None);
}

#[test]
fn so_id_is_absent_outside_a_listener() {
    // A context with no listener (a check, a timer event) gives no number.
    assert_eq!(int(run("so_id", &TestCtx::default(), &[])), None);
}

#[test]
fn worker_and_master_ids_are_the_ones_the_process_was_given() {
    let c = TestCtx::default();
    // No other test sets these: the process has no master and no worker id yet.
    assert_eq!(text(run("master_id", &c, &[])), None);
    assert_eq!(text(run("worker_id", &c, &[])), None);
    set_master_id("master-1".into());
    set_worker_id("worker-1".into());
    // The first call counts.
    set_master_id("master-2".into());
    assert_eq!(text(run("master_id", &c, &[])).as_deref(), Some("master-1"));
    assert_eq!(text(run("worker_id", &c, &[])).as_deref(), Some("worker-1"));
}

#[test]
fn uuid_v7_text_has_the_version_and_variant_of_rfc_9562() {
    let id = uuid_v7().expect("a clock");
    let b = id.as_bytes();
    assert_eq!(b.len(), 36, "{id}");
    assert_eq!(b[14], b'7', "{id}");
    assert!(matches!(b[19], b'8' | b'9' | b'a' | b'b'), "{id}");
    assert_eq!(id.matches('-').count(), 4);
}
