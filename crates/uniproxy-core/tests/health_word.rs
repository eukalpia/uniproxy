//! What the operator says of a server and what its checks find: the checks go on from the operator's
//! word, and begin anew for a server that is back from maintenance or at another address.

use std::cell::Cell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_config::model::{HealthCheck, InitState};
use uniproxy_core::health::CheckParams;
use uniproxy_core::lb::{Addrs, AdminState, Algo, Pool, Server, ServerSpec};
use uniproxy_rt::{self as rt, TcpListener};

use crate::support::check_all;

const HOUR: Duration = Duration::from_secs(3600);

/// A check that the connection is, `every` so often.
fn connects(every: Duration, rise: u32, fall: u32) -> CheckParams {
    let tcp = HealthCheck { kind: uniproxy_config::model::CheckKind::Tcp, every, rise, fall, ..HealthCheck::default() };
    CheckParams::compile(&tcp, &uniproxy_acl::cond::AclSet::new()).unwrap()
}

async fn until(what: &str, holds: impl Fn() -> bool) {
    let started = Instant::now();
    while !holds() {
        assert!(started.elapsed() < Duration::from_secs(5), "never: {what}");
        rt::sleep(Duration::from_millis(1)).await;
    }
}

/// A server that takes connections, counts them and says nothing, while the task lives.
fn listens() -> (SocketAddr, Rc<Cell<u32>>, rt::JoinHandle) {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let (addr, taken) = (l.local_addr().unwrap(), Rc::new(Cell::new(0)));
    let count = taken.clone();
    let task = rt::spawn(async move {
        let mut open = Vec::new();
        while let Ok((stream, _)) = l.accept().await {
            open.push(stream);
            count.set(count.get() + 1);
        }
    });
    (addr, taken, task)
}

/// Nobody has this port.
fn nobody() -> SocketAddr {
    ([127, 0, 0, 1], 1).into()
}

fn pool_of(spec: ServerSpec) -> (Arc<Pool>, Arc<Server>) {
    let pool = Pool::with_limits(vec![spec], Algo::RoundRobin);
    let server = pool.servers()[0].clone();
    (pool, server)
}

#[test]
fn a_dead_server_that_is_said_to_be_up_goes_down_again() {
    rt::block_on(async {
        let (pool, s) = pool_of(ServerSpec::new(nobody()));
        rt::spawn(check_all(&pool, connects(Duration::from_millis(5), 1, 2)));
        until("down at first", || !s.is_up()).await;
        s.set_up(true);
        assert!(s.is_up());
        until("down again, as its checks find it", || !s.is_up()).await;
    });
}

#[test]
fn a_good_server_that_is_said_to_be_down_comes_back() {
    rt::block_on(async {
        let (addr, taken, _task) = listens();
        let (pool, s) = pool_of(ServerSpec::new(addr));
        rt::spawn(check_all(&pool, connects(Duration::from_millis(5), 2, 2)));
        until("a check", || taken.get() > 0).await;
        s.set_up(false);
        assert!(!s.is_up());
        let before = taken.get();
        until("up again", || s.is_up()).await;
        assert!(taken.get() >= before + 1, "after `rise` checks, not at once");
    });
}

/// `health stopping` lasts until a check has passed, as in HAProxy.
#[test]
fn a_check_that_passes_ends_stopping() {
    rt::block_on(async {
        let (addr, _, _task) = listens();
        let (pool, s) = pool_of(ServerSpec::new(addr));
        rt::spawn(check_all(&pool, connects(Duration::from_millis(5), 1, 2)));
        s.set_stopping(true);
        assert!(s.is_up() && !s.usable());
        until("no longer stopping", || s.usable()).await;
    });
}

fn slow(addr: SocketAddr) -> ServerSpec {
    ServerSpec { weight: 100, slowstart: Some(Duration::from_secs(60)), ..ServerSpec::new(addr) }
}

#[test]
fn a_server_back_from_maintenance_starts_slowly() {
    let (_pool, s) = pool_of(slow(nobody()));
    assert_eq!(s.effective_weight(), 100);
    s.set_admin_state(AdminState::Maint);
    s.set_admin_state(AdminState::Ready);
    assert!(s.effective_weight() < 10, "{}", s.effective_weight());
    // Out of a drain it is as warm as before.
    let (_pool, s) = pool_of(slow(nobody()));
    s.set_admin_state(AdminState::Drain);
    s.set_admin_state(AdminState::Ready);
    assert_eq!(s.effective_weight(), 100);
}

/// The first check comes at once, and one that fails is enough: nobody knows yet whether it is there.
#[test]
fn a_server_back_from_maintenance_has_to_pass_the_first_check() {
    rt::block_on(async {
        let (addr, taken, task) = listens();
        let (pool, s) = pool_of(ServerSpec::new(addr));
        rt::spawn(check_all(&pool, connects(HOUR, 2, 3)));
        until("the first check", || taken.get() == 1).await;
        s.set_admin_state(AdminState::Maint);
        s.set_admin_state(AdminState::Ready);
        until("a check that is not due for an hour", || taken.get() == 2).await;
        assert!(s.is_up());

        s.set_admin_state(AdminState::Maint);
        task.abort();
        s.set_admin_state(AdminState::Ready);
        assert!(s.is_up(), "up until the check says otherwise");
        until("down after one check", || !s.is_up()).await;
        // And if it was down before, it gets another chance, as in HAProxy.
        s.set_admin_state(AdminState::Maint);
        s.set_admin_state(AdminState::Ready);
        assert!(s.is_up());
        until("down after one check", || !s.is_up()).await;
    });
}

#[test]
fn a_server_that_must_be_checked_first_is_checked_first_after_maintenance_too() {
    rt::block_on(async {
        let (addr, taken, _task) = listens();
        let (pool, s) = pool_of(ServerSpec::new(addr));
        let check = CheckParams { init_state: InitState::Down, ..connects(HOUR, 2, 3) };
        rt::spawn(check_all(&pool, check));
        until("up after the first check", || taken.get() == 1 && s.is_up()).await;
        s.set_admin_state(AdminState::Maint);
        s.set_admin_state(AdminState::Ready);
        assert!(!s.is_up());
        until("up after one check", || s.is_up()).await;
    });
}

/// Another container has the place now: what is known of the one before says nothing of it.
#[test]
fn a_server_at_another_address_is_checked_at_once() {
    rt::block_on(async {
        let (first, taken, _task) = listens();
        let (pool, s) = pool_of(ServerSpec { addrs: Addrs::named("app:80", vec![first]), ..slow(first) });
        rt::spawn(check_all(&pool, connects(HOUR, 2, 3)));
        until("the first check", || taken.get() == 1).await;
        s.move_to(vec![nobody()]);
        assert!(s.is_up() && s.effective_weight() < 10, "{}", s.effective_weight());
        until("down after one check", || !s.is_up()).await;

        let (second, taken, _task) = listens();
        s.move_to(vec![second]);
        assert!(!s.is_up(), "one that was down gets no requests before it has passed a check");
        until("up after one check", || s.is_up()).await;
        assert_eq!(taken.get(), 1);
        // The same address again, or one more: nothing has moved.
        s.move_to(vec![second, first]);
        rt::sleep(Duration::from_millis(30)).await;
        assert_eq!(taken.get(), 1);
    });
}

/// The answer to a check that began before the maintenance says nothing of the server after it.
#[test]
fn a_check_from_before_the_maintenance_does_not_count() {
    rt::block_on(async {
        // It takes connections and says nothing: the check of its greeting fails after 60 ms.
        let (silent, asked, _task) = listens();
        let (pool, s) = pool_of(ServerSpec::new(silent));
        let wait = HealthCheck {
            kind: uniproxy_config::model::CheckKind::Smtp,
            every: HOUR,
            timeout: Duration::from_millis(60),
            rise: 1,
            fall: 1,
            ..HealthCheck::default()
        };
        rt::spawn(check_all(&pool, CheckParams::compile(&wait, &uniproxy_acl::cond::AclSet::new()).unwrap()));
        until("the first check is on its way", || asked.get() == 1).await;
        s.set_admin_state(AdminState::Maint);
        s.set_admin_state(AdminState::Ready);
        until("the check of the server as it is now", || asked.get() == 2).await;
        assert!(s.is_up(), "the first check has failed by now, but it was of the server before");
        until("down by its own check", || !s.is_up()).await;
    });
}
