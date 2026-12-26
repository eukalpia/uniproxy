//! Dynamic cookies: the id of a server is HAProxy's hash of the key and its address, and it
//! follows the key and the switch of its backend while the proxy runs.

use std::net::SocketAddr;
use std::sync::Arc;

use uniproxy_core::lb::{Algo, DynamicCookies, Pool, PoolOptions, ServerSpec, hash_of};

fn spec(addr: &str, derived: &str) -> ServerSpec {
    ServerSpec { cookie: Some(derived.into()), dynamic: true, ..ServerSpec::new(addr.parse::<SocketAddr>().unwrap()) }
}

#[test]
fn the_id_is_the_xxh64_of_key_address_and_port_as_haproxy_computes_it() {
    // The reference values come from the xxh64sum tool on the same bytes: the key, the address
    // (4 or 16 bytes) and the port as four bytes in network order.
    assert_eq!(format!("{:016x}", hash_of(b"secret", "10.0.0.1:8080".parse().unwrap())), "c21c74e6897c9561");
    assert_eq!(format!("{:016x}", hash_of(b"secret", "[2001:db8::1]:443".parse().unwrap())), "840fd81651c5d48b");
}

#[test]
fn dynamic_ids_follow_the_key_and_the_switch_of_their_backend() {
    let pool = Pool::with_cookies(vec![spec("10.0.0.1:8080", "d1")], Algo::RoundRobin, PoolOptions::default(), Some(Arc::new(DynamicCookies::new(None))));
    let servers = pool.servers();
    let s = &servers[0];
    assert_eq!(s.cookie_id().as_deref(), Some(b"d1".as_slice()), "off: the id without dynamic cookies");

    pool.set_dynamic_key(b"secret").unwrap();
    assert_eq!(s.cookie_id().as_deref(), Some(b"d1".as_slice()), "a key alone does not switch them on");

    pool.dynamic_cookies().unwrap().turn(true).unwrap();
    assert_eq!(s.cookie_id().as_deref(), Some(b"c21c74e6897c9561".as_slice()));

    s.move_to(vec!["10.0.0.2:8080".parse().unwrap()]);
    let there = format!("{:016x}", hash_of(b"secret", "10.0.0.2:8080".parse().unwrap()));
    assert_eq!(s.cookie_id().as_deref(), Some(there.as_bytes()), "it has moved");

    pool.set_dynamic_key(b"other").unwrap();
    let other = format!("{:016x}", hash_of(b"other", "10.0.0.2:8080".parse().unwrap()));
    assert_eq!(s.cookie_id().as_deref(), Some(other.as_bytes()), "a new key gives a new id");

    pool.dynamic_cookies().unwrap().turn(false).unwrap();
    assert_eq!(s.cookie_id().as_deref(), Some(b"d1".as_slice()), "off again: the id without dynamic cookies");
}

#[test]
fn a_server_with_its_own_cookie_keeps_it() {
    let own = ServerSpec { cookie: Some("mine".into()), ..ServerSpec::new("10.0.0.2:80".parse::<SocketAddr>().unwrap()) };
    let pool = Pool::with_cookies(vec![own], Algo::RoundRobin, PoolOptions::default(), Some(Arc::new(DynamicCookies::new(Some("k")))));
    pool.dynamic_cookies().unwrap().turn(true).unwrap();
    let servers = pool.servers();
    assert_eq!(servers[0].cookie_id().as_deref(), Some(b"mine".as_slice()));
}

#[test]
fn a_backend_without_cookies_refuses_a_key() {
    let pool = Pool::with_options(vec![ServerSpec::new("10.0.0.1:80".parse::<SocketAddr>().unwrap())], Algo::RoundRobin, PoolOptions::default());
    assert!(pool.dynamic_cookies().is_none());
    assert_eq!(pool.set_dynamic_key(b"k"), Err("This backend has no cookie."));
}

#[test]
fn a_server_that_joins_later_takes_the_id_of_the_key() {
    let pool = Pool::with_cookies(vec![spec("10.0.0.1:8080", "d1")], Algo::RoundRobin, PoolOptions::default(), Some(Arc::new(DynamicCookies::new(Some("secret")))));
    pool.dynamic_cookies().unwrap().turn(true).unwrap();
    let joined = pool.add(spec("10.0.0.2:8080", "d2")).unwrap();
    assert_eq!(joined.cookie_id().as_deref(), Some(format!("{:016x}", hash_of(b"secret", "10.0.0.2:8080".parse().unwrap())).as_bytes()));
}

#[test]
fn without_a_key_there_is_nothing_to_turn_on() {
    let cookies = DynamicCookies::new(None);
    assert_eq!(cookies.turn(true), Err("No dynamic cookie key is set for this backend."));
    assert_eq!(cookies.turn(false), Ok(()));
}

#[test]
fn an_empty_dynamic_cookie_key_is_refused() {
    let cookies = DynamicCookies::new(Some(""));
    assert_eq!(cookies.turn(true), Err("No dynamic cookie key is set for this backend."));
    let pool = Pool::with_cookies(
        vec![spec("10.0.0.1:8080", "d1")],
        Algo::RoundRobin,
        PoolOptions::default(),
        Some(Arc::new(DynamicCookies::new(None))),
    );
    assert!(pool.set_dynamic_key(b"").is_err());
    assert_eq!(pool.dynamic_cookies().unwrap().turn(true), Err("No dynamic cookie key is set for this backend."));
}
