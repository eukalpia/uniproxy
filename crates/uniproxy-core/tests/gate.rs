//! The limits on accepted connections.

use std::cell::Cell;
use std::future::Future;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use uniproxy_config::model::{ByteSize, Limits};
use uniproxy_core::gate::{Fast, Frontend, Gate, Global, Open, TooMany};
use uniproxy_rt::{self as rt, Parting};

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
        global.set_max_per_second(Fast::Connections, 20);
        let began = Instant::now();
        for _ in 0..20 {
            gate.enter().await;
        }
        assert!(began.elapsed() < Duration::from_millis(500), "{:?}", began.elapsed());
        for _ in 0..20 {
            gate.enter().await;
        }
        assert!(began.elapsed() > Duration::from_millis(900), "{:?}", began.elapsed());
        global.set_max_per_second(Fast::Connections, 0);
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

/// Whoever is woken for a place and leaves before it takes it passes the wake on: the next one who
/// waits gets the place, not the one who left.
#[test]
fn a_waiter_that_leaves_after_its_wake_passes_the_place_on() {
    rt::block_on(async {
        let global = Global::new(1);
        let (a, b) = (Gate::new("a", 1, global.clone()), Gate::new("b", 1, global.clone()));
        let held = a.enter().await;
        let mut first = Box::pin(a.enter());
        std::future::poll_fn(|cx| {
            assert!(first.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let entered = Rc::new(Cell::new(false));
        rt::spawn({
            let (b, entered) = (b.clone(), entered.clone());
            async move {
                b.enter().await;
                entered.set(true);
            }
        });
        rt::sleep(Duration::from_millis(20)).await;
        // The place goes to `first` (its frontend is first in line); it leaves before it polls again.
        drop(held);
        drop(first);
        rt::sleep(Duration::from_millis(20)).await;
        assert!(entered.get(), "the place that was woken for is passed on");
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

/// Each limit holds those that it is about, and no others.
#[test]
fn every_rate_has_its_own_clients() {
    let limits = Frontend { max_connections: 1000, max_per_second: 0, tls: false };
    let slowed = |what: Option<Fast>, frontend: Frontend| {
        rt::block_on(async {
            let global = Global::new(1000);
            if let Some(what) = what {
                global.set_max_per_second(what, 5);
            }
            let gate = Gate::of("a", frontend, global);
            let mut kept = Vec::new();
            for _ in 0..5 {
                kept.push(enters(&gate).await.expect("within the rate"));
            }
            enters(&gate).await.is_none()
        })
    };
    let tls = Frontend { tls: true, ..limits };
    assert!(!slowed(None, limits));
    assert!(slowed(None, Frontend { max_per_second: 5, ..limits }));
    assert!(slowed(Some(Fast::Connections), limits));
    assert!(slowed(Some(Fast::Sessions), limits));
    assert!(slowed(Some(Fast::Tls), tls));
    assert!(!slowed(Some(Fast::Tls), limits), "a client without TLS");
    assert!(!slowed(Some(Fast::Compressed), tls));
}

/// Those whom the rules turn away count as connections, and as nothing else.
#[test]
fn the_unwelcome_do_not_use_up_the_sessions() {
    rt::block_on(async {
        let global = Global::new(1);
        global.set_max_per_second(Fast::Sessions, 1);
        let gate = Gate::new("a", 1, global.clone());
        for _ in 0..50 {
            assert_eq!(gate.enter_if(|| Err(Parting::Reset)).await.err(), Some(Parting::Reset));
        }
        assert!(gate.enter_if(|| panic!("a bug in a rule")).await.is_err());
        assert_eq!((gate.open(), global.open()), (0, 0));
        let place = rt::timeout(Duration::from_millis(20), gate.enter_if(|| Ok(()))).await;
        assert!(place.is_ok_and(|p| p.is_ok()));

        global.set_max_per_second(Fast::Connections, 3);
        let unwelcome = || rt::timeout(Duration::from_millis(20), gate.enter_if(|| Err(Parting::Close)));
        for _ in 0..3 {
            assert!(unwelcome().await.is_ok());
        }
        assert!(unwelcome().await.is_err());
    });
}

#[test]
fn clients_with_tls_have_a_limit_of_their_own() {
    rt::block_on(async {
        let limits = Limits { max_connections: 9, max_tls_connections: Some(1), ..Limits::default() };
        let global = Global::of(&limits);
        let tls = Gate::of("tls", Frontend { max_connections: 9, max_per_second: 0, tls: true }, global.clone());
        let plain = Gate::new("plain", 9, global.clone());
        let first = enters(&tls).await.unwrap();
        assert!(enters(&tls).await.is_none());
        assert_eq!((global.open_tls(), global.open(), tls.open()), (1, 1, 1));
        let _other = enters(&plain).await.unwrap();
        let waits = tls.enter();
        rt::spawn(async move {
            rt::sleep(Duration::from_millis(10)).await;
            drop(first);
        });
        let second = rt::timeout(Duration::from_millis(500), waits).await.expect("woken when the first has gone");
        assert_eq!((global.open_tls(), global.max_tls_connections()), (1, Some(1)));
        drop(second);
        assert_eq!(global.open_tls(), 0);
        assert_eq!(Global::new(1).max_tls_connections(), None);
    });
}

#[test]
fn what_is_compressed_is_counted_in_bytes() {
    rt::block_on(async {
        let limits = Limits { max_compression_rate: Some(ByteSize(10_000)), ..Limits::default() };
        let global = Global::of(&limits);
        assert!(global.may_compress());
        global.compressed(9_000);
        assert!(global.may_compress());
        global.compressed(9_000);
        assert!(!global.may_compress());
        global.set_max_per_second(Fast::Compressed, 0);
        assert!(global.may_compress());
    });
}

#[test]
fn whoever_waits_when_a_frontend_is_shut_is_let_in() {
    rt::block_on(async {
        let gate = Gate::new("a", 9, Global::new(9));
        gate.set_enabled(false);
        let waiting = {
            let gate = gate.clone();
            let (tell, told) = rt::channel();
            rt::spawn(async move { tell.send(gate.enter().await) });
            told
        };
        rt::sleep(Duration::from_millis(5)).await;
        gate.shut();
        let place = rt::timeout(Duration::from_secs(10), waiting.recv()).await.unwrap();
        assert!(place.is_some());
        assert_eq!(gate.open(), 1);
        gate.set_enabled(true);
        assert!(!gate.enabled(), "it stays shut");
    });
}

#[test]
fn a_rate_limited_waiter_does_not_steal_wakeups_from_room_waiters() {
    rt::block_on(async {
        let global = Global::new(1);
        let a = Gate::of("a", Frontend { max_connections: 1, max_per_second: 1, tls: false }, global.clone());
        let b = Gate::new("b", 1, global.clone());

        // Exhaust `a`'s 1/s rate budget and immediately free the slot.
        drop(a.enter().await);
        // Occupy the only global slot via `b`.
        let held = b.enter().await;

        let (b_tx, b_rx) = rt::channel();
        // `a` enters the wait loop first, hits rate-limiting, and sleeps in `pause()`.
        rt::spawn({
            let a = a.clone();
            async move {
                let _p = a.enter().await;
            }
        });
        rt::sleep(Duration::from_millis(10)).await;
        // `b` joins behind `a`, blocked only on global room.
        rt::spawn({
            let b = b.clone();
            async move {
                let _p = b.enter().await;
                b_tx.send(());
            }
        });
        rt::sleep(Duration::from_millis(10)).await;

        // Releasing `held` must wake `b` immediately (well below the 250 ms fallback timer).
        drop(held);
        let got = rt::timeout(Duration::from_millis(80), b_rx.recv()).await;
        assert!(got.is_ok(), "room-starved waiter must be woken promptly instead of losing wakeup to rate-limited waiter");
    });
}

/// Whether `gate` takes a client with a place elsewhere at once.
async fn moves(gate: &Arc<Gate>, has: Open) -> Option<Open> {
    rt::timeout(Duration::from_millis(20), gate.enter_from(has, || Ok(()))).await.ok()?.unwrap()
}

/// To the process a client that one frontend gives on to another is one connection.
#[test]
fn a_client_that_is_given_on_is_never_counted_twice_nor_lost() {
    rt::block_on(async {
        let limits = Limits { max_connections: 2, max_sessions_per_second: 2, ..Limits::default() };
        let global = Global::of(&limits);
        let (from, to) = (Gate::new("from", 9, global.clone()), Gate::new("to", 1, global.clone()));
        let (first, second) = (enters(&from).await.unwrap(), enters(&from).await.unwrap());
        assert_eq!((from.open(), to.open(), global.open()), (2, 0, 2));
        // The process is full, and there were as many sessions in this second as may be: this is no new one.
        let first = moves(&to, first).await.expect("a place there");
        assert_eq!((from.open(), to.open(), global.open()), (1, 1, 2));
        let waits = to.enter_from(second, || Ok(()));
        let mut waits = Box::pin(waits);
        assert!(rt::timeout(Duration::from_millis(20), waits.as_mut()).await.is_err(), "there is one place");
        assert_eq!((from.open(), to.open(), global.open()), (1, 1, 2), "it has its old place while it waits");
        drop(first);
        let second = rt::timeout(Duration::from_millis(500), waits).await.expect("woken").unwrap().unwrap();
        assert_eq!((from.open(), to.open(), global.open()), (0, 1, 1));
        drop(second);
        assert_eq!((from.open(), to.open(), global.open()), (0, 0, 0));
    });
}

#[test]
fn a_client_that_is_given_on_and_gives_up_or_is_not_welcome_leaves_no_place_behind() {
    rt::block_on(async {
        let global = Global::new(9);
        let (from, to) = (Gate::new("from", 9, global.clone()), Gate::new("to", 1, global.clone()));
        let held = enters(&to).await.unwrap();
        let has = enters(&from).await.unwrap();
        assert!(moves(&to, has).await.is_none());
        assert_eq!((from.open(), to.open(), global.open()), (0, 1, 1), "it has given up");
        drop(held);
        let has = enters(&from).await.unwrap();
        assert_eq!(to.enter_from(has, || Err(Parting::Reset)).await.err(), Some(Parting::Reset));
        assert_eq!((from.open(), to.open(), global.open()), (0, 0, 0));
    });
}

#[test]
fn a_frontend_that_is_shut_takes_nobody_who_is_given_on() {
    rt::block_on(async {
        let global = Global::new(9);
        let (from, to) = (Gate::new("from", 9, global.clone()), Gate::new("to", 1, global.clone()));
        to.set_enabled(false);
        let has = enters(&from).await.unwrap();
        let mut waits = Box::pin(to.enter_from(has, || Ok(())));
        assert!(rt::timeout(Duration::from_millis(20), waits.as_mut()).await.is_err(), "it may be enabled again");
        to.shut();
        assert!(rt::timeout(Duration::from_millis(500), waits).await.expect("woken").unwrap().is_none());
        let has = enters(&from).await.unwrap();
        assert!(to.enter_from(has, || Ok(())).await.unwrap().is_none());
        assert_eq!((from.open(), to.open(), global.open()), (0, 0, 0));
    });
}

/// How many a frontend takes in a second holds for these as well.
#[test]
fn the_rate_of_a_frontend_is_for_those_who_are_given_on_too() {
    rt::block_on(async {
        let global = Global::new(9);
        let from = Gate::new("from", 9, global.clone());
        let to = Gate::of("to", Frontend { max_connections: 9, max_per_second: 2, tls: false }, global.clone());
        for is_let_in in [true, true, false] {
            let has = enters(&from).await.unwrap();
            assert_eq!(moves(&to, has).await.is_some(), is_let_in);
        }
    });
}
