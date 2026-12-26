//! The hash tables of `map-based` and `consistent`: one for all threads, and none is built where
//! requests would have to wait for it.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_core::hashing::MapTable;
use uniproxy_core::lb::{AdminState, Algo, HashMethod, HashOptions, Picker, Pool, PoolOptions, ServerSpec};
use uniproxy_rt as rt;

fn spec(i: usize, weight: u16) -> ServerSpec {
    ServerSpec { weight, ..ServerSpec::new(SocketAddr::from(([10, 0, (i >> 8) as u8, i as u8], 80))) }
}

fn pool(specs: Vec<ServerSpec>, method: HashMethod) -> Arc<Pool> {
    Pool::with_options(specs, Algo::Hash, PoolOptions { hash: HashOptions { method, balance_factor: None, key: Default::default(), affinity: Default::default() }, ..PoolOptions::default() })
}

fn pick(picker: &Picker, key: u64) -> usize {
    let client = IpAddr::from([192, 0, 2, 1]);
    rt::block_on(picker.pick_wait_keyed(client, Some(key), &[], Duration::from_secs(5))).unwrap().index()
}

fn keys() -> impl Iterator<Item = u64> {
    (0..500u64).map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 16)
}

fn all(picker: &Picker) -> Vec<usize> {
    keys().map(|key| pick(picker, key)).collect()
}

fn until(what: &str, mut holds: impl FnMut() -> bool) {
    let started = Instant::now();
    while !holds() {
        assert!(started.elapsed() < Duration::from_secs(30), "never: {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn all_threads_share_a_table() {
    for method in [HashMethod::MapBased, HashMethod::Consistent] {
        let p = pool((0..5).map(|i| spec(i, 1 + i as u16)).collect(), method);
        let pickers: Vec<Picker> = (0..8).map(|i| p.picker(i)).collect();
        for changes in 0..3u16 {
            let first = all(&pickers[0]);
            assert!(pickers.iter().all(|picker| all(picker) == first), "{method:?}");
            assert_eq!(p.tables_built(), 1 + usize::from(changes), "{method:?}");
            p.servers()[0].set_weight(10 + changes);
        }
    }
}

/// So many that a table takes some hundred milliseconds in a build for tests.
const SERVERS: usize = 440;

/// Weights that have no common divisor: the table has a slot for each unit of weight of each server.
fn many(slowstart: Option<Duration>) -> Vec<ServerSpec> {
    (0..SERVERS).map(|i| ServerSpec { slowstart, ..spec(i, 201 + (i % 50) as u16) }).collect()
}

/// While the table for a change is being built, requests go on with the one before, and to no server that
/// is down.
#[test]
fn nobody_waits_for_a_large_table() {
    let started = Instant::now();
    MapTable::build(&many(None).iter().map(|s| s.weight).collect::<Vec<_>>(), &[true; SERVERS]);
    let one_build = started.elapsed();

    let p = pool(many(None), HashMethod::MapBased);
    let picker = p.picker(0);
    let before = all(&picker);
    let down = before[0];
    p.servers()[down].set_up(false);
    let mut longest = Duration::ZERO;
    for key in keys() {
        let started = Instant::now();
        assert_ne!(pick(&picker, key), down);
        longest = longest.max(started.elapsed());
    }
    assert!(longest < one_build / 2, "a request took {longest:?}, a table {one_build:?}");

    until("the new table", || {
        pick(&picker, 1);
        p.tables_built() == 2
    });
    // It is the table that a pool has which never had that server up.
    let same = pool(many(None), HashMethod::MapBased);
    same.servers()[down].set_up(false);
    let other = same.picker(1);
    until("its new table", || {
        pick(&other, 1);
        same.tables_built() == 2
    });
    assert_eq!(all(&picker), all(&other));
}

/// The balancer goes on when all servers of the table it has are down, and with servers that come and go.
#[test]
fn a_table_that_is_out_of_date_does_no_harm() {
    let specs = || many(None).into_iter().enumerate().map(|(i, s)| ServerSpec { backup: i >= SERVERS / 2, ..s }).collect();
    for method in [HashMethod::MapBased, HashMethod::Consistent] {
        let p = pool(specs(), method);
        let picker = p.picker(0);
        assert!(all(&picker).iter().all(|&i| i < SERVERS / 2));
        p.servers().iter().filter(|s| !s.backup).for_each(|s| s.set_up(false));
        assert!(all(&picker).iter().all(|&i| i >= SERVERS / 2), "{method:?}: the backups are there at once");

        // The places of the servers in the list are others now.
        let gone = p.servers()[0].clone();
        gone.set_admin_state(AdminState::Maint);
        p.remove(&gone).unwrap();
        let servers = p.servers();
        assert!(all(&picker).iter().all(|&i| servers[i].usable()), "{method:?}");
        let new = p.add(spec(1000, 256)).unwrap();
        new.set_admin_state(AdminState::Ready);
        until("the new server gets its share", || {
            let servers = p.servers();
            let got = all(&picker);
            assert!(got.iter().all(|&i| servers[i].usable()), "{method:?}");
            got.iter().all(|&i| Arc::ptr_eq(&servers[i], &new))
        });
    }
}

/// Servers that come back one after the other, each with a slowstart, do not keep a processor busy.
#[test]
fn a_slowstart_costs_few_large_tables() {
    let p = pool(many(Some(Duration::from_millis(400))), HashMethod::Consistent);
    let picker = p.picker(0);
    for s in p.servers().iter().take(100) {
        s.set_up(false);
        s.set_up(true);
        pick(&picker, 1);
        std::thread::sleep(Duration::from_millis(2));
    }
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(500) {
        pick(&picker, 1);
        std::thread::sleep(Duration::from_millis(1));
    }
    until("all weights are what they were", || p.servers().iter().all(|s| s.effective_weight() == s.weight()));
    let same = all(&pool(many(None), HashMethod::Consistent).picker(0));
    until("the table of the full weights", || all(&picker) == same);
    assert!(p.tables_built() < 60, "{} tables for 100 servers", p.tables_built());
}
