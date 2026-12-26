//! The counters that rules read of a pool.

use std::net::IpAddr;
use std::sync::Arc;

use uniproxy_core::lb::{AdminState, Algo, Pool, PoolOptions, ServerSpec};

fn server(port: u16) -> ServerSpec {
    ServerSpec::new(std::net::SocketAddr::from(([127, 0, 0, 1], port)))
}

fn pool(servers: Vec<ServerSpec>, allbackups: bool) -> Arc<Pool> {
    Pool::with_options(servers, Algo::RoundRobin, PoolOptions { allbackups, ..PoolOptions::default() })
}

fn all(p: &Pool, names: &[&str]) -> Vec<Option<i64>> {
    names.iter().map(|n| p.counter(n)).collect()
}

#[test]
fn a_pool_counts_the_servers_that_get_requests() {
    let backup = |port| ServerSpec { backup: true, ..server(port) };
    for (allbackups, spare) in [(true, 2), (false, 1)] {
        let p = pool(vec![server(1), server(2), backup(3), backup(4)], allbackups);
        assert_eq!(p.counter("nbsrv"), Some(2));
        p.servers()[0].set_admin_state(AdminState::Drain);
        assert_eq!(p.counter("nbsrv"), Some(1));
        p.servers()[1].set_up(false);
        assert_eq!(p.counter("nbsrv"), Some(spare), "only the backups are left");
        p.servers()[2].set_up(false);
        p.servers()[3].set_up(false);
        assert_eq!(p.counter("nbsrv"), Some(0));
    }
}

#[test]
fn free_places_are_counted_unless_a_server_has_no_limit() {
    let limited = |port, most, maxqueue| ServerSpec { max_connections: Some(most), maxqueue, ..server(port) };
    let names = ["be_conn", "be_conn_free", "connslots", "queue", "avg_queue"];
    let p = pool(vec![limited(1, 3, 5), limited(2, 4, 6)], true);
    let lease = p.picker(0).pick(IpAddr::from([192, 0, 2, 1]), &[]).expect("a server");
    assert_eq!(all(&p, &names), [Some(1), Some(6), Some(6 + 11), Some(0), Some(0)]);
    let s = &p.servers()[lease.index()];
    assert_eq!(s.counter("srv_conn"), Some(1));
    assert_eq!(s.counter("srv_conn_free"), Some(i64::from(s.max_connections()) - 1));
    drop(lease);
    p.servers()[0].set_up(false);
    assert_eq!(all(&p, &names[..3]), [Some(0), Some(4), Some(10)], "a server that is down has no places");

    let p = pool(vec![limited(1, 3, 0), limited(2, 4, 6)], true);
    assert_eq!(all(&p, &names[1..3]), [Some(7), Some(-1)], "any number may wait");
    let p = pool(vec![limited(1, 3, 5), server(2)], true);
    assert_eq!(all(&p, &names[1..3]), [Some(-1), Some(-1)]);
    // `set maxconn server` takes any number.
    let p = pool(vec![limited(1, 3, 5), limited(2, 4, 6)], true);
    p.servers().iter().for_each(|s| s.set_max_connections(u32::MAX));
    let most = i64::from(u32::MAX);
    assert_eq!(all(&p, &["be_conn_free", "connslots"]), [Some(2 * most), Some(2 * most + 11)]);
}

#[test]
fn every_server_of_a_pool_has_a_name_of_its_own() {
    let named = |name: &str, port| ServerSpec { name: Some(name.to_owned()), ..server(port) };
    let p = pool(vec![server(80), named("app", 80), server(80), named("app_2", 81), named("app", 81), named("app", 82)], true);
    let servers = p.servers();
    let names: Vec<_> = servers.iter().map(|s| s.name()).collect();
    assert_eq!(names, ["127.0.0.1:80", "app", "127.0.0.1:80_2", "app_2", "app_3", "app_4"]);
    assert!(p.servers().iter().all(|s| s.host().starts_with("127.0.0.1:")));
    assert_eq!(p.server_named("app_3").map(|s| s.id()), Some(5));
}

#[test]
fn a_server_is_found_by_its_name() {
    let p = pool(vec![server(80), server(81)], true);
    assert_eq!(p.server_named("127.0.0.1:81").map(|s| s.id()), Some(2));
    let s = &p.servers()[1];
    s.set_weight(7);
    s.set_up(false);
    let seen: Vec<_> = ["srv_is_up", "srv_iweight", "srv_uweight", "srv_weight", "srv_queue"].iter().map(|n| s.counter(n)).collect();
    assert_eq!(seen, [Some(0), Some(1), Some(7), Some(7), Some(0)]);
    assert!(p.server_named("127.0.0.1:82").is_none());
    assert!(s.counter("be_conn").is_none() && p.counter("srv_conn").is_none());
}
