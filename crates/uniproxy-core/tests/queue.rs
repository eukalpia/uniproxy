//! Server `max_connections` and the pool's wait queue.

use std::cell::RefCell;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use uniproxy_core::lb::{AdminState, Algo, Meant, PickError, Picker, Pool, Seat, ServerSpec};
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
        .map(|(i, &m)| ServerSpec { max_connections: m, ..ServerSpec::new(addr(i as u16)) })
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
        ServerSpec { max_connections: Some(1), ..ServerSpec::new(addr(0)) },
        ServerSpec { backup: true, ..ServerSpec::new(addr(1)) },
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
    let specs = vec![ServerSpec { weight: 100, slowstart: Some(Duration::from_millis(300)), ..ServerSpec::new(addr(0)) }];
    let p = Pool::with_limits(specs, Algo::RoundRobin);
    let s = &p.servers()[0];
    assert_eq!(s.effective_weight(), 100, "a server that starts up is not ramped");
    s.set_up(false);
    let back = std::time::Instant::now();
    s.set_up(true);
    // The weight at a moment is the share of the 300 ms that is over (a busy machine sleeps for longer).
    let share = |over: Duration| (over.as_millis() as u16 / 3).min(100);
    let ramps = |when: &str| {
        let from = share(back.elapsed());
        let weight = s.effective_weight();
        let to = share(back.elapsed());
        assert!((from.saturating_sub(5)..=to + 5).contains(&weight), "{when}: {weight}, not {from} to {to}");
    };
    ramps("just back");
    std::thread::sleep(Duration::from_millis(150));
    ramps("half way");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(s.effective_weight(), 100, "ramp over");
    assert_eq!(s.weight(), 100, "the configured/current weight is unchanged");
}

const LONG: Duration = Duration::from_secs(5);

/// What a waiting request has got in the end: a server, or `None` when the balancer is to choose.
type Got = Rc<RefCell<Option<Result<Option<usize>, PickError>>>>;

/// Server 0 of the pool, for a request that is meant for it.
fn server_0(pool: &Pool, picker: &Picker) -> Seat {
    picker.find(Meant::Number(pool.servers()[0].number()), &[], false).unwrap()
}

/// A request for server 0 of the pool that waits: its future number `n` in `order` when it is done.
fn waits_for_0(pool: &Arc<Pool>, n: u32, order: &Rc<RefCell<Vec<u32>>>) -> Got {
    let (picker, order) = (pool.picker(0), order.clone());
    let server = server_0(pool, &picker);
    spawn_out(async move {
        let got = picker.wait_for(&server, false, LONG).await;
        order.borrow_mut().push(n);
        rt::sleep(Duration::from_millis(2)).await;
        got.map(|l| l.map(|l| l.index()))
    })
    .1
}

/// Those meant for a server that is full wait for it, though another one is free; a place goes to
/// whoever has waited longest, for that server or for any.
#[test]
fn a_client_waits_for_its_own_server() {
    rt::block_on(async {
        let p = pool(&[Some(1), Some(1)], Algo::RoundRobin);
        let picker = p.picker(0);
        let (held, other) = (picker.wait_for(&server_0(&p, &picker), false, LONG).await.unwrap(), picker.pick(ip(), &[]).unwrap());
        assert_eq!(other.index(), 1);
        let order = Rc::new(RefCell::new(Vec::new()));
        let first = waits_for_0(&p, 1, &order);
        rt::sleep(Duration::from_millis(5)).await;
        let any = {
            let (picker, order, avoided) = (p.picker(0), order.clone(), p.servers()[1].number());
            spawn_out(async move {
                let l = picker.pick_wait(ip(), &[avoided], LONG).await.unwrap();
                order.borrow_mut().push(2);
                l.index()
            })
            .1
        };
        rt::sleep(Duration::from_millis(5)).await;
        let last = waits_for_0(&p, 3, &order);
        rt::sleep(Duration::from_millis(5)).await;
        assert_eq!((p.servers()[0].queued(), p.queued()), (2, 3));

        drop(other);
        rt::sleep(Duration::from_millis(5)).await;
        assert!(order.borrow().is_empty(), "server 1 is no use to them");
        drop(held);
        assert_eq!(join(&first).await, Ok(Some(0)));
        assert_eq!(join(&any).await, 0);
        assert_eq!(join(&last).await, Ok(Some(0)));
        assert_eq!(*order.borrow(), [1, 2, 3]);
        assert_eq!(p.queued(), 0);
    });
}

#[test]
fn waiting_for_a_server_ends_when_it_goes_away_or_time_is_up() {
    rt::block_on(async {
        for leave in [|s: &uniproxy_core::lb::Server| s.set_up(false), |s: &uniproxy_core::lb::Server| s.set_admin_state(AdminState::Maint)] {
            let p = pool(&[Some(1), None], Algo::RoundRobin);
            let picker = p.picker(0);
            let _held = picker.wait_for(&server_0(&p, &picker), false, LONG).await.unwrap();
            let waiter = waits_for_0(&p, 1, &Rc::default());
            rt::sleep(Duration::from_millis(5)).await;
            leave(&p.servers()[0]);
            assert_eq!(join(&waiter).await, Ok(None), "the balancer is to choose now");
        }
        let p = pool(&[Some(1)], Algo::RoundRobin);
        let picker = p.picker(0);
        let _held = picker.wait_for(&server_0(&p, &picker), false, LONG).await.unwrap();
        assert_eq!(picker.wait_for(&server_0(&p, &picker), false, Duration::from_millis(20)).await.err(), Some(PickError::QueueTimeout));
        assert_eq!(p.queued(), 0);
    });
}

/// HAProxy `maxqueue`: beyond it a client goes to another server, though it loses its session.
#[test]
fn maxqueue_bounds_those_who_wait_for_a_server() {
    rt::block_on(async {
        let spec = |i, maxqueue| ServerSpec { max_connections: Some(1), maxqueue, ..ServerSpec::new(addr(i)) };
        let p = Pool::with_limits(vec![spec(0, 2), spec(1, 0)], Algo::RoundRobin);
        let picker = p.picker(0);
        let held = picker.wait_for(&server_0(&p, &picker), false, LONG).await.unwrap();
        let order = Rc::default();
        let waiting = [waits_for_0(&p, 1, &order), waits_for_0(&p, 2, &order)];
        rt::sleep(Duration::from_millis(5)).await;
        assert!(picker.wait_for(&server_0(&p, &picker), false, LONG).await.unwrap().is_none(), "two wait already");
        drop(held);
        for w in &waiting {
            assert_eq!(join(w).await, Ok(Some(0)));
        }
    });
}

/// One who is woken and finds nothing keeps its place, however often that happens.
#[test]
fn a_wake_up_for_nothing_does_not_cost_the_place_in_line() {
    rt::block_on(async {
        let p = pool(&[Some(1), Some(1)], Algo::RoundRobin);
        p.servers()[1].set_admin_state(AdminState::Maint);
        let held = p.picker(0).pick(ip(), &[]).unwrap();
        let order = Rc::new(RefCell::new(Vec::new()));
        let mut tasks = Vec::new();
        for n in 0..6 {
            let (picker, order) = (p.picker(0), order.clone());
            tasks.push(spawn_out(async move {
                let l = picker.pick_wait(ip(), &[], LONG).await.unwrap();
                order.borrow_mut().push(n);
                rt::sleep(Duration::from_millis(2)).await;
                drop(l);
            }));
            rt::sleep(Duration::from_millis(1)).await;
        }
        for _ in 0..3 {
            p.servers()[1].set_admin_state(AdminState::Maint); // wakes them all
            rt::sleep(Duration::from_millis(1)).await;
        }
        drop(held);
        for (_h, t) in &tasks {
            join(t).await;
        }
        assert_eq!(*order.borrow(), [0, 1, 2, 3, 4, 5]);
    });
}
