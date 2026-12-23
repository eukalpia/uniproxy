//! Servers that come and go while the proxy runs.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use uniproxy_core::health::{CheckParams, check_server};
use uniproxy_core::lb::{AdminState, Algo, HashMethod, HashOptions, Meant, Picker, Pool, PoolOptions, Server, ServerSpec, Stays};
use uniproxy_rt as rt;

use crate::health::fast_params;

fn addr(i: u16) -> SocketAddr {
    SocketAddr::from(([10, 0, 0, 1], 8000 + i))
}

fn client() -> IpAddr {
    IpAddr::from([192, 0, 2, 1])
}

fn named(name: &str, i: u16) -> ServerSpec {
    ServerSpec { name: Some(name.to_owned()), ..ServerSpec::new(addr(i)) }
}

fn pool(names: &[&str], algo: Algo) -> Arc<Pool> {
    Pool::with_limits(names.iter().zip(0..).map(|(name, i)| named(name, i)).collect(), algo)
}

fn ids(pool: &Pool) -> Vec<(String, u32)> {
    pool.servers().iter().map(|s| (s.name().to_owned(), s.id())).collect()
}

fn picked(picker: &Picker) -> String {
    picker.pick(client(), &[]).expect("a server").server().name().to_owned()
}

fn retire(pool: &Pool, name: &str) {
    let server = pool.server_named(name).unwrap();
    server.set_admin_state(AdminState::Maint);
    pool.remove(&server).unwrap();
}

#[test]
fn a_new_server_waits_in_maintenance_with_its_checks_off() {
    let pool = pool(&["a"], Algo::RoundRobin);
    let picker = pool.picker(0);
    let b = pool.add(named("b", 7)).unwrap();
    assert_eq!((b.admin_state(), b.checks_enabled(), b.agent_enabled(), b.id()), (AdminState::Maint, false, false, 2));
    assert!((0..10).all(|_| picked(&picker) == "a"), "nobody has enabled it");
    b.set_admin_state(AdminState::Ready);
    assert!((0..10).any(|_| picked(&picker) == "b"), "a picker from before it came sends to it");
}

#[test]
fn names_are_unique_and_the_first_free_id_is_taken() {
    let pool = pool(&["a", "b", "c"], Algo::RoundRobin);
    let taken = pool.add(named("b", 9)).err().expect("the name is in use");
    assert_eq!(taken.to_string(), "Already exists a server with the same name in backend.");
    retire(&pool, "b");
    assert!(pool.server_named("b").is_none());
    assert_eq!(pool.add(named("d", 4)).unwrap().id(), 2, "that of b");
    assert_eq!(pool.add(named("b", 5)).unwrap().id(), 4);
    assert_eq!(ids(&pool), [("a", 1), ("d", 2), ("c", 3), ("b", 4)].map(|(name, id)| (name.to_owned(), id)));
    assert_eq!(pool.server(3).unwrap().name(), "c");
    assert!(pool.server(5).is_none());
}

#[test]
fn a_server_goes_only_when_nothing_needs_it() {
    let pool = pool(&["a", "b", "c"], Algo::RoundRobin);
    let picker = pool.picker(0);
    let [a, b, c] = &*pool.servers() else { panic!() };
    assert_eq!(pool.remove(a), Err(Stays::NotInMaintenance));

    let lease = picker.wait_free(a);
    a.set_admin_state(AdminState::Maint);
    assert_eq!(pool.remove(a), Err(Stays::InUse));
    drop(lease);
    assert_eq!(pool.remove(a), Ok(()));
    assert_eq!(pool.remove(a), Err(Stays::Gone), "twice");
    assert!(a.is_gone());

    c.track(b);
    b.set_admin_state(AdminState::Maint);
    assert_eq!(pool.remove(b), Err(Stays::Named), "c tracks it");
    c.set_admin_state(AdminState::Maint);
    assert_eq!(pool.remove(c), Ok(()));
    b.keep();
    assert_eq!(pool.remove(b), Err(Stays::Named), "a rule names it");
}

trait WaitFree {
    fn wait_free(&self, server: &Server) -> uniproxy_core::lb::Lease;
}

impl WaitFree for Picker {
    /// A place on that very server.
    fn wait_free(&self, server: &Server) -> uniproxy_core::lb::Lease {
        self.pick_again(server.number(), &[]).expect("it has room")
    }
}

/// Who holds a place gives it back to the server that it is on, wherever that is in the list now.
#[test]
fn a_place_belongs_to_its_server_and_not_to_a_position() {
    let pool = pool(&["a", "b"], Algo::LeastConn);
    let picker = pool.picker(0);
    let b = pool.server_named("b").unwrap();
    let on_b = picker.wait_free(&b);
    retire(&pool, "a");
    let c = pool.add(named("c", 3)).unwrap();
    c.set_admin_state(AdminState::Ready);
    assert_eq!((b.active(), c.active()), (1, 0));
    assert_eq!(picked(&picker), "c", "b has a request already");
    drop(on_b);
    assert_eq!((b.active(), c.active()), (0, 0));
    assert_eq!(picker.find(Meant::Number(b.number()), &[], false).unwrap().name(), "b");
}

#[test]
fn hashed_clients_stay_where_they_are_when_another_server_goes() {
    for method in [HashMethod::Rendezvous, HashMethod::Consistent] {
        let specs = ["a", "b", "c", "d"].iter().zip(0..).map(|(name, i)| named(name, i)).collect();
        let hash = HashOptions { method, balance_factor: None };
        let pool = Pool::with_options(specs, Algo::Hash, PoolOptions { hash, ..PoolOptions::default() });
        let picker = pool.picker(0);
        let of_all = || -> HashMap<u64, String> {
            let of = |key: u64| rt::block_on(picker.pick_wait_keyed(client(), Some(key.wrapping_mul(0x9e37_79b9_7f4a_7c15)), &[], Duration::ZERO));
            (0..500).map(|key| (key, of(key).unwrap().server().name().to_owned())).collect()
        };
        let before = of_all();
        retire(&pool, "b");
        let after = of_all();
        assert!(after.values().all(|name| name != "b"));
        assert!(before.iter().all(|(key, name)| name == "b" || after[key] == *name), "{method:?}: others have moved too");
        let b = pool.add(named("b", 1)).unwrap();
        b.set_admin_state(AdminState::Ready);
        assert_eq!(of_all(), before, "{method:?}: the same server is back, and so are its clients");
    }
}

/// Threads pick while servers come and go: every place is given back, and nobody is sent to a
/// server that has gone.
#[test]
fn many_threads_pick_while_the_list_changes() {
    let pool = pool(&["a", "b"], Algo::RoundRobin);
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let pickers: Vec<_> = (0..4)
            .map(|thread| {
                let (pool, stop) = (&pool, &stop);
                scope.spawn(move || {
                    let picker = pool.picker(thread);
                    let mut served = 0u64;
                    while !stop.load(Ordering::Relaxed) {
                        let lease = picker.pick(client(), &[]).expect("a is always there");
                        assert!(lease.server().active() > 0);
                        served += 1;
                    }
                    served
                })
            })
            .collect();
        for round in 0..200 {
            let c = pool.add(named("c", 100 + round)).unwrap();
            c.set_admin_state(AdminState::Ready);
            std::thread::yield_now();
            c.set_admin_state(AdminState::Maint);
            let by = Instant::now() + Duration::from_secs(10);
            while let Err(why) = pool.remove(&c) {
                assert_eq!(why, Stays::InUse);
                assert!(Instant::now() < by, "{} requests never end", c.active());
            }
        }
        stop.store(true, Ordering::Relaxed);
        assert!(pickers.into_iter().all(|p| p.join().unwrap() > 0));
    });
    assert!(pool.servers().iter().all(|s| s.active() == 0));
    assert_eq!(ids(&pool).len(), 2);
}

/// The checks of a server that is gone end, and nothing keeps it in memory.
#[test]
fn a_server_that_is_gone_is_forgotten() {
    rt::block_on(async {
        let pool = pool(&["a"], Algo::RoundRobin);
        let b = pool.add(ServerSpec { name: Some("b".into()), ..ServerSpec::new(SocketAddr::from(([127, 0, 0, 1], 1))) }).unwrap();
        let every = Duration::from_millis(5);
        check_server(&b, &CheckParams { every, ..fast_params() }, Duration::ZERO);
        b.set_checks_enabled(true);
        b.set_admin_state(AdminState::Ready);
        let by = Instant::now() + Duration::from_secs(5);
        while b.is_up() {
            assert!(Instant::now() < by, "it was never checked");
            rt::sleep(every).await;
        }
        b.set_admin_state(AdminState::Maint);
        pool.remove(&b).unwrap();
        while Arc::strong_count(&b) > 1 {
            assert!(Instant::now() < by, "somebody still has it");
            rt::sleep(every).await;
        }
    });
}
