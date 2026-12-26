//! Options of one server: `disabled`, `track`.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use uniproxy_core::lb::{AdminState, Addrs, Algo, Meant, Pool, Server, ServerSpec};

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn spec(port: u16, disabled: bool) -> ServerSpec {
    ServerSpec { disabled, ..ServerSpec::new(Addrs::named(format!("s{port}"), vec![addr(port)])) }
}

fn client() -> IpAddr {
    IpAddr::from([10, 0, 0, 1])
}

#[test]
fn a_disabled_server_gets_nothing_until_it_is_enabled() {
    let pool = Pool::with_limits(vec![spec(7001, true), spec(7002, false)], Algo::RoundRobin);
    let picker = pool.picker(0);
    let s = pool.servers();
    assert_eq!(s[0].admin_state(), AdminState::Maint);
    assert!(!s[0].usable());
    for _ in 0..10 {
        assert_eq!(picker.pick(client(), &[]).expect("the other server").index(), 1);
    }
    assert!(picker.find(Meant::Number(s[0].number()), &[], false).is_none(), "not even for a request that is meant for it");

    // `enable server` in the runtime API sets the state to ready.
    s[0].set_admin_state(AdminState::Ready);
    assert!(s[0].usable());
    let picked: Vec<usize> = (0..10).map(|_| picker.pick(client(), &[]).unwrap().index()).collect();
    assert!(picked.contains(&0), "{picked:?}");
}

/// A pool with one server per port, all of them `up`.
fn pool(ports: &[u16]) -> Arc<Pool> {
    Pool::with_limits(ports.iter().map(|&p| spec(p, false)).collect(), Algo::RoundRobin)
}

#[test]
fn a_tracking_server_follows_the_state_of_the_one_it_tracks() {
    let target = pool(&[7101]);
    let tracker = pool(&[7102]);
    let (t, k) = (target.servers()[0].clone(), tracker.servers()[0].clone());
    k.track(&t);
    assert!(k.is_tracking());
    assert!(!k.checks_enabled(), "a tracking server runs no checks of its own");
    t.set_up(true);
    assert!(k.is_up());

    t.set_up(false);
    assert!(!k.is_up(), "the tracked server went down");
    assert!(!k.usable());
    t.set_up(true);
    assert!(k.is_up(), "and back up");
}

#[test]
fn the_state_passes_through_a_chain_and_maintenance_is_inherited() {
    let a = pool(&[7201]);
    let b = pool(&[7202]);
    let c = pool(&[7203]);
    let (sa, sb, sc) = (a.servers()[0].clone(), b.servers()[0].clone(), c.servers()[0].clone());
    sb.track(&sc);
    sa.track(&sb);
    sc.set_up(true);
    assert!(sa.is_up());

    sc.set_up(false);
    assert!(!sb.is_up() && !sa.is_up(), "the end of the chain goes down, and so does every link");
    sc.set_up(true);
    assert!(sa.is_up());

    // What the operator says of the tracked server holds for its trackers, on top of what was
    // said of them.
    sc.set_admin_state(AdminState::Maint);
    assert!(!sb.takes_its_own() && !sa.takes_its_own());
    sc.set_admin_state(AdminState::Drain);
    assert!(!sa.usable() && sa.takes_its_own(), "a tracker drains too");
    sa.set_admin_state(AdminState::Maint);
    assert_eq!((sa.admin_state(), sb.admin_state()), (AdminState::Maint, AdminState::Drain));
    sc.set_admin_state(AdminState::Ready);
    assert_eq!((sa.admin_state(), sb.admin_state()), (AdminState::Maint, AdminState::Ready));
}

#[test]
fn a_tracker_is_not_started_by_the_checks_of_its_own_pool() {
    let target = pool(&[7301]);
    let tracker = pool(&[7302]);
    let t = target.servers()[0].clone();
    let k: &Arc<Server> = &tracker.servers()[0];
    t.set_up(false);
    k.track(&t);
    assert!(!k.is_up(), "the tracked server starts down, so does its tracker");
    k.set_checks_enabled(true);
    assert!(!k.checks_enabled());
}

/// Checks and operators change the tracked server from several threads; whatever comes last is
/// what the tracker is left with.
#[test]
fn a_tracker_is_never_left_behind() {
    let (target, tracker) = (pool(&[7401]), pool(&[7402]));
    let (t, k) = (target.servers()[0].clone(), tracker.servers()[0].clone());
    k.track(&t);
    for round in 0..300 {
        std::thread::scope(|s| {
            for up in [true, false, true] {
                let t = &t;
                s.spawn(move || t.set_up(up));
            }
        });
        assert_eq!(k.is_up(), t.is_up(), "round {round}");
    }
}

/// A tracked server changes while somebody asks to have it removed. (It is not: another one tracks it.)
#[test]
fn a_change_of_a_tracked_server_and_its_removal_do_not_wait_for_each_other() {
    let spec = |i, cut_backups_when_back| ServerSpec { cut_backups_when_back, ..ServerSpec::new(addr(i)) };
    let p = Pool::with_limits(vec![spec(1, false), spec(2, true)], Algo::RoundRobin);
    let (tracked, follower) = (p.servers()[0].clone(), p.servers()[1].clone());
    follower.track(&tracked);
    let (done, over) = std::sync::mpsc::channel();
    let until = std::time::Instant::now() + std::time::Duration::from_millis(500);
    let changes = { let (t, done) = (tracked.clone(), done.clone()); move || {
        while std::time::Instant::now() < until {
            t.set_up(false);
            t.set_up(true);
        }
        let _ = done.send(());
    } };
    let removes = move || {
        while std::time::Instant::now() < until {
            assert!(p.remove(&tracked).is_err());
        }
        let _ = done.send(());
    };
    // Not joined: if they hang, they hang for ever.
    std::thread::spawn(changes);
    std::thread::spawn(removes);
    for _ in 0..2 {
        over.recv_timeout(std::time::Duration::from_secs(10)).expect("both have come to an end");
    }
}
