use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::{Duration, Instant};

use uniproxy_rt::{self as rt, TcpListener};

#[test]
fn sleep_waits_at_least_duration() {
    rt::block_on(async {
        let t = Instant::now();
        rt::sleep(Duration::from_millis(50)).await;
        let e = t.elapsed();
        assert!(e >= Duration::from_millis(50) && e < Duration::from_millis(500), "{e:?}");
    });
}

#[test]
fn timeout_fires_on_stuck_recv() {
    rt::block_on(async {
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let _c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().await.unwrap();
        let t = Instant::now();
        let r = rt::timeout(Duration::from_millis(100), s.recv(rt::buf_pool().get())).await;
        assert!(r.is_err());
        assert!(t.elapsed() >= Duration::from_millis(100) && t.elapsed() < Duration::from_secs(1));
    });
}

#[test]
fn timeout_passes_through_fast_result() {
    let r = rt::block_on(rt::timeout(Duration::from_secs(1), async { 5 }));
    assert_eq!(r.unwrap(), 5);
}

#[test]
fn ten_thousand_timers_fire_in_deadline_order() {
    rt::block_on(async {
        let fired = Rc::new(RefCell::new(Vec::new()));
        // All timers are registered (within the first loop iterations) before any is
        // due, so the order observed is the timer queue's, not spawn order.
        let base = Instant::now() + Duration::from_millis(50);
        let mut seed = 12345u64;
        for _ in 0..10_000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let ms = (seed >> 33) % 200;
            let fired = fired.clone();
            let deadline = base + Duration::from_millis(ms);
            rt::spawn(async move {
                rt::sleep_until(deadline).await;
                fired.borrow_mut().push(deadline);
            });
        }
        rt::sleep(Duration::from_millis(450)).await;
        let f = fired.borrow();
        assert_eq!(f.len(), 10_000);
        // Timers firing in one loop iteration may run in any order, but never a later
        // deadline in an earlier iteration: allow 2 ms of batching.
        for w in f.windows(2) {
            assert!(w[1] + Duration::from_millis(2) >= w[0], "out of order: {:?} then {:?}", w[0], w[1]);
        }
    });
}

#[test]
fn dropped_sleep_does_not_delay_exit() {
    let t = Instant::now();
    rt::block_on(async {
        drop(rt::sleep(Duration::from_secs(10)));
        let _ = rt::timeout(Duration::from_millis(1), rt::sleep(Duration::from_secs(10))).await;
    });
    assert!(t.elapsed() < Duration::from_secs(1));
}

#[test]
fn now_advances() {
    rt::block_on(async {
        let a = rt::now();
        rt::sleep(Duration::from_millis(20)).await;
        assert!(rt::now() >= a + Duration::from_millis(20));
    });
}

/// Two tasks that never wait for anything take turns, and timers run in between.
#[test]
fn those_who_yield_let_the_others_go_on() {
    let order = Rc::new(RefCell::new(Vec::new()));
    let seen = order.clone();
    rt::block_on(async move {
        for name in ["a", "b"] {
            let order = order.clone();
            rt::spawn(async move {
                for _ in 0..3 {
                    order.borrow_mut().push(name);
                    rt::yield_now().await;
                }
            });
        }
        let over = Rc::new(Cell::new(false));
        let ends = over.clone();
        rt::spawn(async move {
            rt::sleep(Duration::from_millis(5)).await;
            ends.set(true);
        });
        while !over.get() {
            rt::yield_now().await;
        }
    });
    assert_eq!(*seen.borrow(), ["a", "b", "a", "b", "a", "b"]);
}

#[test]
fn a_timer_that_stands_counts_each_wait_from_its_own_start() {
    rt::block_on(async {
        let (mut timer, start) = (rt::Timer::default(), Instant::now());
        // Each of these is over long before its limit, all of them together are not.
        for _ in 0..8 {
            assert_eq!(timer.timeout(Duration::from_millis(60), rt::sleep(Duration::from_millis(20))).await, Ok(()));
        }
        assert!(start.elapsed() >= Duration::from_millis(160));
        let last = Instant::now();
        assert_eq!(timer.timeout(Duration::from_millis(60), std::future::pending::<()>()).await, Err(rt::Elapsed));
        // (The time of the loop may be a little behind.)
        assert!((Duration::from_millis(50)..Duration::from_millis(1000)).contains(&last.elapsed()), "{:?}", last.elapsed());
    });
}

#[test]
fn a_timer_that_stands_takes_a_shorter_limit_after_a_longer_one() {
    rt::block_on(async {
        let mut timer = rt::Timer::default();
        assert_eq!(timer.timeout(Duration::from_secs(60), rt::sleep(Duration::from_millis(5))).await, Ok(()));
        let start = Instant::now();
        for _ in 0..2 {
            assert_eq!(timer.timeout(Duration::from_millis(20), std::future::pending::<()>()).await, Err(rt::Elapsed));
        }
        assert!((Duration::from_millis(30)..Duration::from_millis(1000)).contains(&start.elapsed()), "{:?}", start.elapsed());
        assert_eq!(timer.timeout(Duration::from_millis(20), async { 7 }).await, Ok(7));
    });
}

#[test]
fn after_events_comes_behind_the_tasks_that_the_next_events_wake() {
    rt::block_on(async {
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let mut c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().await.unwrap();
        let order = Rc::new(RefCell::new(Vec::new()));
        let seen = order.clone();
        rt::spawn(async move {
            s.readable().await;
            seen.borrow_mut().push("read");
        });
        rt::yield_now().await; // the reader waits
        std::io::Write::write_all(&mut c, b"x").unwrap();
        // (The byte may need a moment, also on the way through this machine.)
        std::thread::sleep(Duration::from_millis(20));
        rt::after_events().await;
        order.borrow_mut().push("after");
        assert_eq!(*order.borrow(), ["read", "after"]);
    });
}

#[test]
fn after_events_does_not_wait_when_nothing_happens() {
    rt::block_on(async {
        let begin = Instant::now();
        for _ in 0..100 {
            rt::after_events().await;
        }
        assert!(begin.elapsed() < Duration::from_millis(200), "{:?}", begin.elapsed());
    });
}
