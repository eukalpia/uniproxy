//! Тесты хеш-балансировки: `hash-type` (map-based, consistent, rendezvous) и
//! `hash-balance-factor`. Без сети.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use uniproxy_core::hashing::MapTable;
use uniproxy_config::model::Affinity;
use uniproxy_core::lb::{AdminState, Algo, HashMethod, HashOptions, Lease, Meant, PickError, Picker, Pool, PoolOptions, Server, ServerSpec};
use uniproxy_rt as rt;

use crate::support::numbers;

const METHODS: [HashMethod; 3] = [HashMethod::Rendezvous, HashMethod::MapBased, HashMethod::Consistent];

fn spec(port: u16, weight: u16, max_connections: Option<u32>) -> ServerSpec {
    ServerSpec { weight, max_connections, ..ServerSpec::new(SocketAddr::from(([127, 0, 0, 1], port))) }
}

fn pool_with(specs: Vec<ServerSpec>, method: HashMethod, factor: Option<u32>) -> Arc<Pool> {
    let opts = PoolOptions { hash: HashOptions { method, balance_factor: factor, ..Default::default() }, ..Default::default() };
    Pool::with_options(specs, Algo::Hash, opts)
}

/// Servers on ports 3001.. with the given weights, no connection limit.
fn pool(weights: &[u16], method: HashMethod, factor: Option<u32>) -> Arc<Pool> {
    let specs = weights.iter().enumerate().map(|(i, &w)| spec(3001 + i as u16, w, None)).collect();
    pool_with(specs, method, factor)
}

fn client() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
}

/// Keys spread like a hash, so consecutive `i` do not land on neighbouring servers.
fn key_of(i: u64) -> u64 {
    let mut z = i.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// A keyed pick; the lease is returned so the caller decides how long it is held.
fn lease(picker: &Picker, key: u64, avoid: &[u64]) -> Lease {
    rt::block_on(picker.pick_wait_keyed(client(), Some(key), avoid, Duration::from_secs(1))).expect("a server")
}

fn index(picker: &Picker, key: u64, avoid: &[u64]) -> usize {
    lease(picker, key, avoid).index()
}

/// Share of the keys 0..n that go to server 0.
fn share_of_first(picker: &Picker, n: u64) -> f64 {
    let hits = (0..n).filter(|&i| index(picker, key_of(i), &[]) == 0).count();
    hits as f64 / n as f64
}

#[test]
fn distribution_follows_weights_within_tolerance() {
    const N: u64 = 30_000;
    for (method, tolerance) in [
        (HashMethod::Rendezvous, 0.01),
        (HashMethod::MapBased, 0.01),
        (HashMethod::Consistent, 0.05),
    ] {
        let p = pool(&[1, 2, 3], method, None);
        let picker = p.picker(0);
        let mut counts = [0u64; 3];
        for i in 0..N {
            counts[index(&picker, key_of(i), &[])] += 1;
        }
        for (i, want) in [1.0 / 6.0, 2.0 / 6.0, 3.0 / 6.0].into_iter().enumerate() {
            let got = counts[i] as f64 / N as f64;
            assert!((got - want).abs() <= tolerance, "{method:?}: server {i} got {got:.4}, want {want:.4}");
        }
    }
}

#[test]
fn consistent_moves_only_the_keys_of_a_server_that_goes_down() {
    let p = pool(&[1, 1, 1, 1], HashMethod::Consistent, None);
    let picker = p.picker(0);
    let keys: Vec<u64> = (0..20_000).map(key_of).collect();
    let before: Vec<usize> = keys.iter().map(|&k| index(&picker, k, &[])).collect();

    p.servers()[2].set_up(false);
    let after: Vec<usize> = keys.iter().map(|&k| index(&picker, k, &[])).collect();

    let mut moved = 0;
    for (b, a) in before.iter().zip(&after) {
        if *b == 2 {
            assert_ne!(*a, 2);
            moved += 1;
        } else {
            assert_eq!(a, b, "a key that was not on the downed server moved");
        }
    }
    assert!(moved > 0, "server 2 had no keys, the test proves nothing");
}

#[test]
fn map_based_picks_the_slot_of_hash_mod_len() {
    let weights = [3u16, 1, 2];
    let p = pool(&weights, HashMethod::MapBased, None);
    let picker = p.picker(0);
    let table = MapTable::build(&weights, &[true; 3]);
    let slots = table.slots();
    for i in 0..5_000u64 {
        // Only the low 32 bits of the key are the hash; the high bits must not matter.
        let key = key_of(i) ^ (i << 40);
        let want = slots[(key as u32 as usize) % slots.len()];
        assert_eq!(index(&picker, key, &[]), want, "key {key:#x}");
    }
}

#[test]
fn balance_factor_is_never_exceeded_while_leases_are_held() {
    // Load ceiling: ceil(average * factor / 100), average = held / servers, with the new request counted.
    const FACTOR: u64 = 150;
    const SERVERS: u64 = 4;
    for method in [HashMethod::Rendezvous, HashMethod::Consistent] {
        let p = pool(&[1, 1, 1, 1], method, Some(FACTOR as u32));
        let pickers: Vec<Picker> = (0..3).map(|t| p.picker(t)).collect();
        let mut held = Vec::new();
        for i in 0..2_000u64 {
            held.push(lease(&pickers[i as usize % pickers.len()], key_of(i), &[]));
            let total = held.len() as u64;
            let cap = (total * FACTOR).div_ceil(100 * SERVERS);
            let max = p.servers().iter().map(|s| u64::from(s.active())).max().unwrap_or(0);
            assert!(max <= cap, "{method:?}: after {total} leases a server holds {max}, cap {cap}");
        }
    }
}

#[test]
fn retries_go_to_a_stable_second_choice() {
    for method in METHODS {
        let p = pool(&[1, 2, 1, 1], method, None);
        let picker = p.picker(0);
        let other_thread = p.picker(7);
        for i in 0..2_000u64 {
            let key = key_of(i);
            let first = index(&picker, key, &[]);
            let avoid = [p.servers()[first].number()];
            let second = index(&picker, key, &avoid);
            assert_ne!(second, first, "{method:?}: retry must not repeat the refused server");
            assert_eq!(index(&picker, key, &avoid), second, "{method:?}: second choice moved");
            assert_eq!(index(&other_thread, key, &avoid), second, "{method:?}: second choice depends on the thread");
        }
    }
}

#[test]
fn a_full_server_is_stepped_over_like_a_retry() {
    for method in METHODS {
        let specs = vec![spec(3001, 1, Some(1)), spec(3002, 1, None), spec(3003, 1, None)];
        let p = pool_with(specs, method, None);
        let picker = p.picker(0);
        // Server 0 is at its limit for the whole loop.
        let _held = picker.pick_again(p.servers()[0].number(), &[]).expect("server 0 is free");
        for i in 0..1_000u64 {
            let key = key_of(i);
            let with_full = index(&picker, key, &[]);
            assert_ne!(with_full, 0, "{method:?}: a full server was picked");
            assert_eq!(index(&picker, key, &numbers(&p, [0])), with_full, "{method:?}: full and retry disagree");
        }
    }
}

/// HAProxy builds the hash from the effective weight: a server at the start of `slowstart` takes what
/// that weight gives it now, whatever `weight` says.
#[test]
fn a_server_in_slowstart_takes_its_effective_weight_in_the_hash() {
    for (method, tolerance) in [(HashMethod::MapBased, 0.02), (HashMethod::Consistent, 0.05)] {
        let slow = ServerSpec { slowstart: Some(Duration::from_secs(60)), ..spec(3001, 100, None) };
        let p = pool_with(vec![slow, spec(3002, 100, None)], method, None);
        p.servers()[0].set_up(false);
        p.servers()[0].set_up(true);
        let share = share_of_first(&p.picker(0), 20_000);
        // Weight 100 of 101 would be half; the effective weight is 1 of 101 at once.
        assert!(share < 0.1 + tolerance, "{method:?}: a server at the start of slowstart got {share:.4}");
    }
}

#[test]
fn changing_a_weight_at_run_time_takes_effect() {
    for (method, tolerance) in [(HashMethod::MapBased, 0.01), (HashMethod::Consistent, 0.05)] {
        let p = pool(&[1, 1], method, None);
        let picker = p.picker(0);
        assert!((share_of_first(&picker, 20_000) - 0.5).abs() <= tolerance, "{method:?} before");

        p.servers()[0].set_weight(3);
        let after = share_of_first(&picker, 20_000);
        assert!((after - 0.75).abs() <= tolerance, "{method:?}: weight 3 of 4 gives {after:.4}");
    }
}

#[test]
fn table_is_rebuilt_only_when_the_set_or_a_weight_changes() {
    let p = pool(&[1, 2, 1], HashMethod::MapBased, None);
    let picker = p.picker(0);
    for i in 0..1_000 {
        index(&picker, key_of(i), &[]);
    }
    assert_eq!(p.tables_built(), 1);

    // A retry changes only `avoid`, which is not part of the table.
    for i in 0..1_000 {
        index(&picker, key_of(i), &numbers(&p, [1]));
    }
    assert_eq!(p.tables_built(), 1);

    p.servers()[1].set_weight(3);
    index(&picker, key_of(0), &[]);
    assert_eq!(p.tables_built(), 2);

    p.servers()[2].set_up(false);
    index(&picker, key_of(0), &[]);
    assert_eq!(p.tables_built(), 3);

    // Rendezvous keeps no table.
    let p = pool(&[1, 1], HashMethod::Rendezvous, None);
    index(&p.picker(0), key_of(0), &[]);
    assert_eq!(p.tables_built(), 0);
}

/// The bound is a preference: a request that was refused by the only server within it takes
/// another one at once, and does not wait for a slot.
#[test]
fn a_retry_goes_beyond_the_balance_factor_rather_than_wait() {
    for method in [HashMethod::Rendezvous, HashMethod::Consistent] {
        let p = pool(&[1, 1], method, Some(100));
        let picker = p.picker(0);
        let busy = lease(&picker, 7, &[]);
        let other = 1 - busy.index();
        // One request on `busy` of two in all: only `other` is within the bound.
        assert_eq!(index(&picker, 7, &[]), other, "{method:?}");
        let got = picker.pick(client(), &[p.servers()[other].number()]).map(|l| l.index());
        assert_eq!(got, Some(busy.index()), "{method:?}");
    }
}

/// Where 2000 keys go on a `consistent` ring with `hash-key` `key`, by server id.
fn placed(ports: &[(u16, u32)], key: uniproxy_config::model::NodeKey) -> Vec<u32> {
    let specs = ports.iter().map(|&(port, id)| ServerSpec { number: id, ..spec(port, 1, None) }).collect();
    let hash = HashOptions { method: HashMethod::Consistent, balance_factor: None, key, ..Default::default() };
    let pool = Pool::with_options(specs, Algo::Hash, PoolOptions { hash, ..Default::default() });
    let picker = pool.picker(0);
    (0..2000).map(|i| lease(&picker, key_of(i), &[]).server().id()).collect()
}

#[test]
fn hash_key_id_places_servers_by_their_numbers_and_addr_by_their_addresses() {
    use uniproxy_config::model::NodeKey;
    // Other addresses, the same numbers: every key stays with its number, as with HAProxy's default.
    assert_eq!(placed(&[(3001, 1), (3002, 2), (3003, 3)], NodeKey::Id), placed(&[(4009, 1), (4008, 2), (4007, 3)], NodeKey::Id));
    assert_eq!(placed(&[(3001, 1), (3002, 2)], NodeKey::Id32), placed(&[(3009, 1), (3008, 2)], NodeKey::Id32));
    // Other numbers, the same addresses and ports: the addresses decide.
    let by_addr = |ids: [u32; 3]| placed(&[(3001, ids[0]), (3002, ids[1]), (3003, ids[2])], NodeKey::AddrPort);
    let (one, two) = (by_addr([1, 2, 3]), by_addr([7, 8, 9]));
    assert_eq!(one.iter().map(|id| id + 6).collect::<Vec<_>>(), two);
    // The points are HAProxy's: `full_hash(id * 4096 + j)`.
    let ring = uniproxy_core::hashing::ChashRing::build(&[(4096, 1), (8192, 1)], &[true, true]);
    let want: Vec<u32> = (0..2000).map(|i| ring.pick(key_of(i) as u32, &[], &|_| 0, None).unwrap() as u32 + 1).collect();
    assert_eq!(placed(&[(3001, 1), (3002, 2)], NodeKey::Id), want);
}

/// Two servers with one place each, and one that may wait for it, and the picker of one key.
fn affine(affinity: Affinity, method: HashMethod) -> (Arc<Pool>, Picker) {
    let specs = [3001, 3002].map(|port| ServerSpec { maxqueue: 1, ..spec(port, 1, Some(1)) });
    let hash = HashOptions { method, affinity, ..Default::default() };
    let p = Pool::with_options(specs.into(), Algo::Hash, PoolOptions { hash, ..Default::default() });
    let picker = p.picker(0);
    (p, picker)
}

/// `hash-preserve-affinity`: what a key does when its server is full.
#[test]
fn a_key_waits_for_its_own_server_or_goes_on_as_affinity_says() {
    for method in METHODS {
        rt::block_on(async move {
            let limit = Duration::from_millis(30);
            let key = Some(key_of(7));
            for affinity in [Affinity::MaxConn, Affinity::Always, Affinity::MaxQueue] {
                let (_p, picker) = affine(affinity, method);
                let picker = std::rc::Rc::new(picker);
                let pick = || picker.pick_wait_keyed(client(), key, &[], limit);
                let first = pick().await.expect("room");
                let own = first.index();
                if affinity == Affinity::MaxConn {
                    let second = pick().await.expect("the other one");
                    assert_ne!(second.index(), own, "{method:?}");
                    assert_eq!(pick().await.err(), Some(PickError::QueueTimeout));
                    continue;
                }
                // The other server is free, and yet the second one waits, for as long as it may.
                assert_eq!(pick().await.err(), Some(PickError::QueueTimeout), "{method:?} {affinity:?}");
                // One waits, and as many as may do so. The third is where the two differ.
                let (waits, got) = (picker.clone(), std::rc::Rc::new(std::cell::Cell::new(None)));
                let seen = got.clone();
                rt::spawn(async move {
                    let lease = waits.pick_wait_keyed(client(), key, &[], Duration::from_secs(5)).await.expect("its turn");
                    seen.set(Some(lease.index()));
                });
                rt::sleep(Duration::from_millis(5)).await;
                let third = pick().await;
                match affinity {
                    Affinity::Always => assert_eq!(third.err(), Some(PickError::QueueFull), "{method:?}"),
                    _ => assert_ne!(third.expect("the other one").index(), own, "{method:?}"),
                }
                drop(first);
                rt::sleep(Duration::from_millis(20)).await;
                assert_eq!(got.get(), Some(own), "it got the server that it waited for");
            }
        });
    }
}

/// What happens to a server, and its name.
type Way = (&'static str, fn(&Server));

/// A server that goes away, or takes nobody new, does not hold those who wait for it: their key belongs to another now.
#[test]
fn who_waits_for_a_server_that_goes_away_gets_another() {
    let ways: [Way; 4] = [
        ("maintenance", |s| s.set_admin_state(AdminState::Maint)),
        ("drain", |s| s.set_admin_state(AdminState::Drain)),
        ("no weight", |s| s.set_weight(0)),
        ("stopping", |s| s.set_stopping(true)),
    ];
    for (what, goes) in ways {
        rt::block_on(async move {
            let (p, picker) = affine(Affinity::Always, HashMethod::Consistent);
            let picker = std::rc::Rc::new(picker);
            let first = picker.pick_wait_keyed(client(), Some(key_of(7)), &[], Duration::from_secs(1)).await.unwrap();
            let own = first.index();
            let (waits, got) = (picker.clone(), std::rc::Rc::new(std::cell::Cell::new(None)));
            let seen = got.clone();
            rt::spawn(async move {
                let lease = waits.pick_wait_keyed(client(), Some(key_of(7)), &[], Duration::from_secs(5)).await;
                seen.set(Some(lease.map(|l| l.index())));
            });
            rt::sleep(Duration::from_millis(5)).await;
            goes(&p.servers()[own]);
            rt::sleep(Duration::from_millis(50)).await;
            assert_eq!(got.get(), Some(Ok(1 - own)), "{what}");
            assert_eq!(p.servers()[own].queued(), 0, "{what}");
        });
    }
}

/// Whoever belongs to a server by a cookie or a table still gets its place there while it drains.
#[test]
fn who_is_meant_for_a_server_that_drains_goes_on_waiting() {
    rt::block_on(async {
        let (p, picker) = affine(Affinity::Always, HashMethod::Consistent);
        let picker = std::rc::Rc::new(picker);
        let first = picker.pick_wait_keyed(client(), Some(key_of(7)), &[], Duration::from_secs(1)).await.unwrap();
        let own = p.servers()[first.index()].clone();
        let (waits, got, number) = (picker.clone(), std::rc::Rc::new(std::cell::Cell::new(None)), own.number());
        let seen = got.clone();
        rt::spawn(async move {
            let seat = waits.find(Meant::Number(number), &[], false).unwrap();
            let lease = waits.wait_for(&seat, false, Duration::from_secs(5)).await;
            seen.set(Some(lease.map(|l| l.map(|l| l.server().number()))));
        });
        rt::sleep(Duration::from_millis(5)).await;
        own.set_admin_state(AdminState::Drain);
        rt::sleep(Duration::from_millis(5)).await;
        assert_eq!((got.get(), own.queued()), (None, 1));
        drop(first);
        rt::sleep(Duration::from_millis(20)).await;
        assert_eq!(got.get(), Some(Ok(Some(number))));
    });
}

/// To be turned away costs one look at the servers, not one for each of them.
#[test]
fn a_key_whose_server_has_no_place_in_line_is_refused_at_once() {
    let refused = |servers: u16| {
        let specs = (0..servers).map(|i| ServerSpec { maxqueue: 1, ..spec(3001 + i, 1, Some(1)) }).collect();
        let hash = HashOptions { method: HashMethod::Rendezvous, affinity: Affinity::Always, ..Default::default() };
        let p = Pool::with_options(specs, Algo::Hash, PoolOptions { hash, ..Default::default() });
        rt::block_on(async move {
            let picker = std::rc::Rc::new(p.picker(0));
            let _first = picker.pick_wait_keyed(client(), Some(key_of(7)), &[], Duration::from_secs(1)).await.unwrap();
            let waits = picker.clone();
            rt::spawn(async move { _ = waits.pick_wait_keyed(client(), Some(key_of(7)), &[], Duration::from_secs(60)).await });
            rt::sleep(Duration::from_millis(5)).await;
            let mut best = Duration::MAX;
            for _ in 0..20 {
                let since = std::time::Instant::now();
                for _ in 0..5 {
                    assert_eq!(picker.pick_wait_keyed(client(), Some(key_of(7)), &[], Duration::from_secs(1)).await.err(), Some(PickError::QueueFull));
                }
                best = best.min(since.elapsed());
            }
            best
        })
    };
    let (few, many) = (refused(4), refused(400));
    assert!(many < few * 1000, "{few:?} with 4 servers, {many:?} with 400");
}
