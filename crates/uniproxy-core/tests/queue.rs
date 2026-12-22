//! Server `max_connections` and the pool's wait queue.

use std::cell::RefCell;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use uniproxy_core::lb::{Algo, PickError, Pool, ServerSpec};
use uniproxy_rt::{self as rt, Runtime};

fn addr(i: u16) -> SocketAddr {
    SocketAddr::from(([10, 0, 0, 1], 8000 + i))
}

fn ip() -> IpAddr {
    IpAddr::from([192, 0, 2, 1])
}

/// Spawns `f`; the returned slot fills with its output.
fn spawn_out<T: 'static>(f: impl std::future::Future<Output = T> + 'static) -> (rt::JoinHandle, Rc<RefCell<Option<T>>>) {
    let slot = Rc::new(RefCell::new(None));
    let s2 = slot.clone();
    let h = rt::spawn(async move {
        let v = f.await;
        *s2.borrow_mut() = Some(v);
    });
    (h, slot)
}

async fn join<T>(slot: &Rc<RefCell<Option<T>>>) -> T {
    let t = Instant::now();
    loop {
        if let Some(v) = slot.borrow_mut().take() {
            return v;
        }
        assert!(t.elapsed() < Duration::from_secs(10), "task did not finish");
        rt::sleep(Duration::from_millis(1)).await;
    }
}

fn pool(limits: &[Option<u32>], algo: Algo) -> Arc<Pool> {
    let specs = limits
        .iter()
        .enumerate()
        .map(|(i, &m)| ServerSpec { addr: addr(i as u16), weight: 1, backup: false, max_connections: m, tls: None, http2: false, slowstart: None, cookie: None, minconn: None })
        .collect();
    Pool::with_limits(specs, algo)
}

#[test]
fn full_servers_are_skipped_and_pick_returns_none_when_all_are_full() {
    let p = pool(&[Some(1), Some(2)], Algo::RoundRobin);
    let pk = p.picker(0);
    let leases: Vec<_> = (0..3).map(|_| pk.pick(ip(), &[]).expect("room")).collect();
    assert_eq!(p.servers()[0].active(), 1);
    assert_eq!(p.servers()[1].active(), 2);
    assert!(pk.pick(ip(), &[]).is_none(), "both servers are at their limit");
    drop(leases);
    assert!(pk.pick(ip(), &[]).is_some());
}

#[test]
fn full_primaries_queue_instead_of_spilling_to_backups() {
    let specs = vec![
        ServerSpec { addr: addr(0), weight: 1, backup: false, max_connections: Some(1), tls: None, http2: false, slowstart: None, cookie: None, minconn: None },
        ServerSpec { addr: addr(1), weight: 1, backup: true, max_connections: None, tls: None, http2: false, slowstart: None, cookie: None, minconn: None },
    ];
    let p = Pool::with_limits(specs, Algo::RoundRobin);
    let pk = p.picker(0);
    let _held = pk.pick(ip(), &[]).unwrap();
    assert!(pk.pick(ip(), &[]).is_none(), "a backup is for down primaries, not busy ones");
}

#[test]
fn queued_request_gets_the_released_slot_and_times_out_otherwise() {
    rt::block_on(async {
        let p = pool(&[Some(1)], Algo::LeastConn);
        let pk = Rc::new(p.picker(0));
        let held = pk.pick(ip(), &[]).unwrap();

        // Times out while the slot stays taken.
        let t = Instant::now();
        let r = pk.pick_wait(ip(), &[], Duration::from_millis(50)).await;
        assert_eq!(r.err(), Some(PickError::QueueTimeout));
        assert!(t.elapsed() >= Duration::from_millis(45));
        assert_eq!(p.queued(), 0, "a timed-out waiter leaves the queue");

        // Gets the slot as soon as it is released.
        let pk2 = pk.clone();
        let (_h, waiter) = spawn_out(async move {
            let l = pk2.pick_wait(ip(), &[], Duration::from_secs(5)).await.expect("slot");
            (Instant::now(), l.index())
        });
        rt::sleep(Duration::from_millis(30)).await;
        assert_eq!(p.queued(), 1);
        let released = Instant::now();
        drop(held);
        let (got, idx) = join(&waiter).await;
        let waited = got.saturating_duration_since(released);
        assert_eq!(idx, 0);
        assert!(waited < Duration::from_millis(200), "woken by the release, not by polling: {waited:?}");
    });
}

#[test]
fn queue_is_first_in_first_out() {
    rt::block_on(async {
        let p = pool(&[Some(1)], Algo::RoundRobin);
        let pk = Rc::new(p.picker(0));
        let held = pk.pick(ip(), &[]).unwrap();
        let order = Rc::new(RefCell::new(Vec::new()));
        let mut tasks = Vec::new();
        for i in 0..5 {
            let (pk, order) = (pk.clone(), order.clone());
            tasks.push(spawn_out(async move {
                let l = pk.pick_wait(ip(), &[], Duration::from_secs(5)).await.unwrap();
                order.borrow_mut().push(i);
                rt::sleep(Duration::from_millis(2)).await;
                drop(l);
            }));
            rt::sleep(Duration::from_millis(2)).await; // enqueue in order
        }
        drop(held);
        for (_h, t) in &tasks {
            join(t).await;
        }
        assert_eq!(*order.borrow(), vec![0, 1, 2, 3, 4]);
    });
}

#[test]
fn cancelled_waiter_that_was_already_woken_passes_the_wakeup_on() {
    rt::block_on(async {
        let p = pool(&[Some(1)], Algo::RoundRobin);
        let pk = Rc::new(p.picker(0));
        let held = pk.pick(ip(), &[]).unwrap();
        let pk1 = pk.clone();
        let (first, _) = spawn_out(async move { pk1.pick_wait(ip(), &[], Duration::from_secs(5)).await.is_ok() });
        rt::sleep(Duration::from_millis(5)).await;
        let pk2 = pk.clone();
        let (_h2, second) = spawn_out(async move { pk2.pick_wait(ip(), &[], Duration::from_secs(5)).await.is_ok() });
        rt::sleep(Duration::from_millis(5)).await;
        // Release wakes `first`; abort it before it runs: the wake-up must reach `second`.
        drop(held);
        first.abort();
        let t = Instant::now();
        assert!(join(&second).await);
        assert!(t.elapsed() < Duration::from_secs(1), "lost wake-up");
    });
}

#[test]
fn a_server_coming_back_up_wakes_the_queue() {
    rt::block_on(async {
        let p = pool(&[Some(1), Some(1)], Algo::RoundRobin);
        let pk = Rc::new(p.picker(0));
        p.servers()[1].set_up(false);
        let _held = pk.pick(ip(), &[]).unwrap();
        let pk2 = pk.clone();
        let (_h, w) = spawn_out(async move { pk2.pick_wait(ip(), &[], Duration::from_secs(5)).await.map(|l| l.index()) });
        rt::sleep(Duration::from_millis(20)).await;
        p.servers()[1].set_up(true);
        assert_eq!(join(&w).await, Ok(1));
    });
}

#[test]
fn no_server_at_all_fails_at_once_without_queueing() {
    rt::block_on(async {
        let p = pool(&[Some(1)], Algo::RoundRobin);
        p.servers()[0].set_up(false);
        let pk = p.picker(0);
        let t = Instant::now();
        assert_eq!(pk.pick_wait(ip(), &[], Duration::from_secs(5)).await.err(), Some(PickError::NoServer));
        assert!(t.elapsed() < Duration::from_millis(50));
    });
}

#[test]
fn limit_holds_across_threads_and_every_waiter_is_served() {
    // 4 threads, 200 requests each, 3 slots in total: never more than 3 at once.
    let p = pool(&[Some(2), Some(1)], Algo::LeastConn);
    let peak = Arc::new(AtomicU32::new(0));
    let served = Arc::new(AtomicU32::new(0));
    let (p2, peak2, served2) = (p.clone(), peak.clone(), served.clone());
    Runtime::new(4)
        .run(move |cx| {
            let (p, peak, served) = (p2.clone(), peak2.clone(), served2.clone());
            async move {
                let pk = Rc::new(p.picker(cx.index));
                let mut tasks = Vec::new();
                for _ in 0..200 {
                    let (pk, p, peak, served) = (pk.clone(), p.clone(), peak.clone(), served.clone());
                    tasks.push(spawn_out(async move {
                        let l = pk.pick_wait(ip(), &[], Duration::from_secs(20)).await.expect("served");
                        let now: u32 = p.servers().iter().map(|s| s.active()).sum();
                        peak.fetch_max(now, Ordering::Relaxed);
                        rt::sleep(Duration::from_micros(200)).await;
                        drop(l);
                        served.fetch_add(1, Ordering::Relaxed);
                    }));
                }
                for (_h, t) in &tasks {
                    join(t).await;
                }
            }
        })
        .unwrap();
    assert_eq!(served.load(Ordering::Relaxed), 800);
    assert!(peak.load(Ordering::Relaxed) <= 3, "limit exceeded: {}", peak.load(Ordering::Relaxed));
    assert_eq!(p.queued(), 0);
}

#[test]
fn hash_balance_moves_only_the_keys_of_a_server_that_goes_down() {
    let p = pool(&[None, None, None, None], Algo::Hash);
    let pk = p.picker(0);
    let keys: Vec<u64> = (0..2000u64).map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15)).collect();
    let pick = |k: u64| rt::block_on(pk.pick_wait_keyed(ip(), Some(k), &[], Duration::from_secs(1))).unwrap().index();
    let before: Vec<usize> = keys.iter().map(|&k| pick(k)).collect();
    p.servers()[2].set_up(false);
    let after: Vec<usize> = keys.iter().map(|&k| pick(k)).collect();
    for (b, a) in before.iter().zip(&after) {
        if *b != 2 {
            assert_eq!(a, b, "a key of a healthy server moved");
        } else {
            assert_ne!(*a, 2);
        }
    }
    let moved = before.iter().filter(|&&b| b == 2).count();
    assert!((300..700).contains(&moved), "about a quarter of the keys were on server 2: {moved}");
}

#[test]
fn runtime_controls_drain_maint_weight_and_maxconn() {
    use uniproxy_core::lb::AdminState;
    let p = pool(&[None, None], Algo::RoundRobin);
    let pk = p.picker(0);
    let picks = |n: usize| (0..n).map(|_| pk.pick(ip(), &[]).map(|l| l.index())).collect::<Vec<_>>();
    // drain: no new requests to server 0, in-flight leases still release normally.
    let held = pk.pick(ip(), &[]).unwrap();
    p.servers()[0].set_admin_state(AdminState::Drain);
    assert!(picks(6).iter().all(|i| *i == Some(1)));
    drop(held);
    // maint: also no traffic, and checks are off.
    p.servers()[0].set_admin_state(AdminState::Maint);
    assert!(!p.servers()[0].checks_enabled());
    assert!(picks(4).iter().all(|i| *i == Some(1)));
    p.servers()[0].set_admin_state(AdminState::Ready);
    assert!(p.servers()[0].checks_enabled());
    // weight 0 = no traffic; weight 3:1 = 3 to 1.
    p.servers()[1].set_weight(0);
    assert!(picks(4).iter().all(|i| *i == Some(0)));
    p.servers()[0].set_weight(3);
    p.servers()[1].set_weight(1);
    let got = picks(8);
    assert_eq!(got.iter().filter(|i| **i == Some(0)).count(), 6, "{got:?}");
    assert_eq!(p.servers()[0].initial_weight, 1, "the configured weight is kept");
    // maxconn changes at runtime.
    p.servers()[0].set_max_connections(1);
    p.servers()[1].set_admin_state(AdminState::Maint);
    let a = pk.pick(ip(), &[]).unwrap();
    assert!(pk.pick(ip(), &[]).is_none(), "maxconn 1 reached");
    drop(a);
    // Nothing usable at all: maint everywhere.
    p.servers()[0].set_admin_state(AdminState::Maint);
    assert!(pk.pick(ip(), &[]).is_none());
}

#[test]
fn slowstart_ramps_the_weight_after_coming_back_up() {
    let specs = vec![ServerSpec {
        addr: addr(0),
        weight: 100,
        backup: false,
        max_connections: None,
        tls: None,
        http2: false,
        slowstart: Some(Duration::from_millis(300)),
        cookie: None,
        minconn: None,
    }];
    let p = Pool::with_limits(specs, Algo::RoundRobin);
    let s = &p.servers()[0];
    assert_eq!(s.effective_weight(), 100, "a server that starts up is not ramped");
    s.set_up(false);
    s.set_up(true);
    let w0 = s.effective_weight();
    assert!(w0 <= 10, "just back: {w0}");
    std::thread::sleep(Duration::from_millis(150));
    let mid = s.effective_weight();
    assert!((30..=70).contains(&mid), "half way: {mid}");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(s.effective_weight(), 100, "ramp over");
    assert_eq!(s.weight(), 100, "the configured/current weight is unchanged");
}
