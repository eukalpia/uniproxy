//! The limits on accepted connections.

use std::cell::Cell;
use std::future::Future;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use uniproxy_core::gate::{Gate, Global, Open, TooMany};
use uniproxy_rt as rt;

/// Whether the gate gives a place at once.
async fn enters(gate: &Arc<Gate>) -> Option<Open> {
    rt::timeout(Duration::from_millis(20), gate.enter()).await.ok()
}

#[test]
fn a_frontend_that_is_full_does_not_close_the_others() {
    rt::block_on(async {
        let global = Global::new(3);
        let (a, b) = (Gate::new("a", 1, global.clone()), Gate::new("b", 9, global.clone()));
        let first = enters(&a).await.unwrap();
        assert!(enters(&a).await.is_none());
        let second = enters(&b).await.unwrap();
        let third = enters(&b).await.unwrap();
        assert!(enters(&b).await.is_none(), "the process is full");
        assert_eq!((a.open(), b.open(), global.open()), (1, 2, 3));
        drop(first);
        assert!(enters(&b).await.is_some());
        drop((second, third));
        assert_eq!((a.open(), b.open(), global.open()), (0, 0, 0));
    });
}

/// Those who wait are woken in order, and only when there is a place for them.
#[test]
fn a_place_goes_to_the_first_who_can_have_it() {
    rt::block_on(async {
        let global = Global::new(2);
        let (a, b) = (Gate::new("a", 1, global.clone()), Gate::new("b", 2, global.clone()));
        let of_a = a.enter().await;
        let of_b = b.enter().await;
        let served = Rc::new(std::cell::RefCell::new(Vec::new()));
        for (name, gate) in [("a", &a), ("b1", &b), ("b2", &b)] {
            let (gate, served) = (gate.clone(), served.clone());
            rt::spawn(async move {
                let _place = gate.enter().await;
                served.borrow_mut().push(name);
                rt::sleep(Duration::from_millis(5)).await;
            });
        }
        rt::sleep(Duration::from_millis(20)).await;
        assert!(served.borrow().is_empty());
        // "a" came first, but its frontend is full.
        drop(of_b);
        rt::sleep(Duration::from_millis(50)).await;
        assert_eq!(*served.borrow(), ["b1", "b2"]);
        drop(of_a);
        rt::sleep(Duration::from_millis(20)).await;
        assert_eq!(*served.borrow(), ["b1", "b2", "a"]);
    });
}

#[test]
fn a_change_of_the_limits_is_felt_at_once() {
    rt::block_on(async {
        let global = Global::new(5);
        let gate = Gate::new("a", 1, global.clone());
        let places = Rc::new(Cell::new(0));
        let enter = || {
            let (gate, places) = (gate.clone(), places.clone());
            rt::spawn(async move {
                std::mem::forget(gate.enter().await);
                places.set(places.get() + 1);
            });
        };
        let now = || async {
            rt::sleep(Duration::from_millis(20)).await;
            places.get()
        };
        gate.set_enabled(false);
        enter();
        assert_eq!(now().await, 0);
        gate.set_enabled(true);
        assert_eq!(now().await, 1);
        enter();
        assert_eq!(now().await, 1);
        gate.set_max_connections(9);
        assert_eq!(now().await, 2);
        global.set_max_connections(2).unwrap();
        enter();
        assert_eq!(now().await, 2);
        assert_eq!(global.set_max_connections(6), Err(TooMany));
        global.set_max_connections(0).unwrap();
        assert_eq!((now().await, global.max_connections()), (3, 5));
    });
}

#[test]
fn connections_that_come_too_fast_wait() {
    rt::block_on(async {
        let global = Global::new(1000);
        let gate = Gate::new("a", 1000, global.clone());
        global.set_max_per_second(20);
        let began = Instant::now();
        for _ in 0..20 {
            gate.enter().await;
        }
        assert!(began.elapsed() < Duration::from_millis(500), "{:?}", began.elapsed());
        for _ in 0..20 {
            gate.enter().await;
        }
        assert!(began.elapsed() > Duration::from_millis(900), "{:?}", began.elapsed());
        global.set_max_per_second(0);
        let lifted = Instant::now();
        for _ in 0..200 {
            gate.enter().await;
        }
        assert!(lifted.elapsed() < Duration::from_millis(200), "{:?}", lifted.elapsed());
    });
}

/// One who was woken for a place and has left does not take it with them.
#[test]
fn a_place_is_not_lost_with_the_one_who_left() {
    rt::block_on(async {
        let gate = Gate::new("a", 1, Global::new(9));
        let held = gate.enter().await;
        let entered = Rc::new(Cell::new(false));
        let mut leaves = Box::pin(gate.enter());
        std::future::poll_fn(|cx| {
            assert!(leaves.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        rt::spawn({
            let (gate, entered) = (gate.clone(), entered.clone());
            async move {
                gate.enter().await;
                entered.set(true);
            }
        });
        rt::sleep(Duration::from_millis(20)).await;
        drop(held);
        drop(leaves);
        rt::sleep(Duration::from_millis(20)).await;
        assert!(entered.get());
        assert_eq!(gate.open(), 0);
    });
}

/// Many threads, few places: never one too many, and nobody sleeps while there is a place.
#[test]
fn the_limits_are_exact_across_threads() {
    const EACH: usize = 3000;
    let global = Global::new(3);
    let gates = [Gate::new("a", 2, global.clone()), Gate::new("b", 2, global.clone())];
    // Of the first frontend, of the second, of both.
    let inside: Arc<[AtomicUsize; 3]> = Arc::default();
    let threads: Vec<_> = (0..8)
        .map(|t| {
            let (gate, inside) = (gates[t % 2].clone(), inside.clone());
            std::thread::spawn(move || {
                rt::block_on(async move {
                    for i in 0..EACH {
                        let place = rt::timeout(Duration::from_secs(20), gate.enter()).await.expect("a place that nobody was told of");
                        let [mine, all] = [t % 2, 2].map(|n| inside[n].fetch_add(1, Ordering::SeqCst) + 1);
                        assert!(mine <= 2 && all <= 3, "{mine} of {all}");
                        if i % 3 == 0 {
                            rt::sleep(Duration::from_micros(50)).await;
                        }
                        for n in [t % 2, 2] {
                            inside[n].fetch_sub(1, Ordering::SeqCst);
                        }
                        drop(place);
                    }
                })
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!((gates[0].open(), gates[1].open(), global.open()), (0, 0, 0));
}
