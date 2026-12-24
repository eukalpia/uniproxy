//! `max-keep-alive-queue`: a request that would go back to the server of its last one waits
//! behind a server that has no room only up to the limit.

use std::net::SocketAddr;

use uniproxy_core::lb::{Algo, Pool, PoolOptions, ServerSpec};

fn pool_of(max_connections: Option<u32>) -> std::sync::Arc<Pool> {
    let spec = ServerSpec { max_connections, ..ServerSpec::new(SocketAddr::from(([127, 0, 0, 1], 3101))) };
    Pool::with_options(vec![spec], Algo::RoundRobin, PoolOptions::default())
}

#[test]
fn a_server_with_room_is_taken_whatever_the_limit() {
    let p = pool_of(Some(2));
    let picker = p.picker(0);
    let number = p.servers()[0].number();
    for limit in [None, Some(0), Some(1)] {
        assert!(picker.kept_seat(number, &[], limit).is_some(), "{limit:?}");
    }
}

#[test]
fn a_full_server_is_waited_for_only_up_to_the_limit() {
    let p = pool_of(Some(1));
    let picker = p.picker(0);
    let number = p.servers()[0].number();
    let _held = picker.pick_again(number, &[]).expect("the one slot is free");
    // Zero: nothing may wait for it, so the request does not go back to it.
    assert!(picker.kept_seat(number, &[], Some(0)).is_none());
    // One: nobody waits yet, so the request may wait for it.
    assert!(picker.kept_seat(number, &[], Some(1)).is_some());
    // No limit: it may wait, as long as it takes.
    assert!(picker.kept_seat(number, &[], None).is_some());
    // A server in `avoid` is not one to go back to, whatever the limit.
    assert!(picker.kept_seat(number, &[number], None).is_none());
}
