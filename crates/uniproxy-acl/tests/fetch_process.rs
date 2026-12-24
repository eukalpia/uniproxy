//! Process-level fetches (7.3.2): `proc`, `tgroup`, `hostname`, `uptime`, `stopping` and the
//! build and priority constants.

use crate::fetch_common::{boolean, int, run, text};
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::fetch::{Process, set_process};

#[test]
fn constants_for_one_process_and_one_thread_group() {
    let c = TestCtx::default();
    assert_eq!(int(run("proc", &c, &[])), Some(1));
    assert_eq!(int(run("tgroup", &c, &[])), Some(0));
    assert_eq!(int(run("prio_class", &c, &[])), Some(0));
    assert_eq!(int(run("prio_offset", &c, &[])), Some(0));
}

#[test]
fn hostname_is_the_system_name() {
    let name = text(run("hostname", &TestCtx::default(), &[])).expect("a name");
    assert!(!name.is_empty() && !name.contains(['\n', '\0']), "{name:?}");
}

#[test]
fn what_the_program_says_of_itself() {
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    static STOPS: AtomicBool = AtomicBool::new(false);
    let c = TestCtx::default();
    // No other test tells about the process.
    assert_eq!(int(run("uptime", &c, &[])), None);
    assert_eq!(boolean(run("stopping", &c, &[])), Some(false));
    let started = std::time::Instant::now() - std::time::Duration::from_secs(90);
    assert_eq!(boolean(run("h2_enabled", &c, &[])), Some(true));
    assert_eq!(boolean(run("quic_enabled", &c, &[])), Some(false));
    set_process(Process { started, stopping: || STOPS.load(Relaxed), h2: false, quic: true });
    assert_eq!(boolean(run("h2_enabled", &c, &[])), Some(false));
    assert_eq!(boolean(run("quic_enabled", &c, &[])), Some(true));
    assert!((90..150).contains(&int(run("uptime", &c, &[])).unwrap()));
    assert_eq!(boolean(run("stopping", &c, &[])), Some(false));
    STOPS.store(true, Relaxed);
    assert_eq!(boolean(run("stopping", &c, &[])), Some(true));
}
