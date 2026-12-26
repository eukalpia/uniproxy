//! A desk works a question out once for all who ask it, keeps the answer as long as it is good, and
//! has bounds.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use uniproxy_rt as rt;
use uniproxy_rt::{Bounds, Desk};

/// A desk that doubles numbers and counts how often it had to.
fn doubling(bounds: Bounds, takes: Duration, good_for: Duration) -> (Arc<Desk<u32, u32>>, Arc<AtomicUsize>) {
    let worked = Arc::new(AtomicUsize::new(0));
    let count = worked.clone();
    let desk = Desk::open("desk-test", bounds, move |n: u32| {
        count.fetch_add(1, Ordering::SeqCst);
        async move {
            rt::sleep(takes).await;
            (n * 2, good_for)
        }
    });
    (Arc::new(desk.unwrap()), worked)
}

const WIDE: Bounds = Bounds { at_once: 100, kept: 100 };

#[test]
fn those_who_ask_the_same_at_once_wait_for_one_answer() {
    let (desk, worked) = doubling(WIDE, Duration::from_millis(100), Duration::ZERO);
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let desk = desk.clone();
            std::thread::spawn(move || rt::block_on(async move { desk.ask(21).await }))
        })
        .collect();
    for t in threads {
        assert_eq!(t.join().unwrap(), Some(42));
    }
    assert_eq!(worked.load(Ordering::SeqCst), 1);
    assert_eq!(rt::block_on(async move { desk.ask(21).await }), Some(42));
    assert_eq!(worked.load(Ordering::SeqCst), 2, "an answer that is good for no time is not kept");
}

#[test]
fn an_answer_is_kept_for_as_long_as_it_is_good() {
    let (desk, worked) = doubling(WIDE, Duration::ZERO, Duration::from_millis(300));
    rt::block_on(async move {
        assert_eq!((desk.ask(1).await, desk.ask(1).await), (Some(2), Some(2)));
        assert_eq!(worked.load(Ordering::SeqCst), 1);
        rt::sleep(Duration::from_millis(400)).await;
        assert_eq!(desk.ask(1).await, Some(2));
        assert_eq!(worked.load(Ordering::SeqCst), 2);
    });
}

#[test]
fn a_question_beyond_the_bound_gets_no_answer_and_the_next_does() {
    let (desk, _) = doubling(Bounds { at_once: 1, kept: 100 }, Duration::from_millis(200), Duration::ZERO);
    rt::block_on(async move {
        let first = desk.clone();
        let (done, slow) = rt::channel();
        rt::spawn(async move { done.send(first.ask(1).await) });
        rt::sleep(Duration::from_millis(50)).await;
        assert_eq!(desk.ask(2).await, None);
        assert_eq!(slow.recv().await, Some(Some(2)));
        assert_eq!(desk.ask(2).await, Some(4));
    });
}

#[test]
fn a_question_that_ends_in_a_panic_has_no_answer_and_may_be_asked_again() {
    let calls = Arc::new(AtomicUsize::new(0));
    let desk = Desk::open("desk-test", Bounds { at_once: 1, kept: 1 }, move |n: u32| {
        let first = calls.fetch_add(1, Ordering::SeqCst) == 0;
        async move {
            assert!(!first, "the first time");
            (n, Duration::ZERO)
        }
    })
    .unwrap();
    rt::block_on(async move {
        assert_eq!(desk.ask(7).await, None);
        assert_eq!(desk.ask(7).await, Some(7));
    });
}

#[test]
fn no_more_answers_are_kept_than_the_bound_says() {
    let (desk, worked) = doubling(Bounds { at_once: 100, kept: 2 }, Duration::ZERO, Duration::from_secs(60));
    rt::block_on(async move {
        for n in [1, 2, 3, 1, 2, 3] {
            assert_eq!(desk.ask(n).await, Some(n * 2));
        }
        assert_eq!(worked.load(Ordering::SeqCst), 4, "1 and 2 are kept, 3 is worked out twice");
    });
}

#[test]
fn an_unrepresentable_ttl_does_not_panic_the_desk() {
    let (desk, _) = doubling(WIDE, Duration::ZERO, Duration::MAX);
    rt::block_on(async move {
        assert_eq!(desk.ask(5).await, Some(10));
        assert_eq!(desk.ask(6).await, Some(12));
    });
}

#[test]
fn heavy_honest_burst_on_one_key_all_share_one_answer() {
    let (desk, worked) = doubling(WIDE, Duration::from_millis(40), Duration::ZERO);
    const CALLERS: usize = 2000;
    rt::block_on(async move {
        let (done, rx) = rt::channel();
        for _ in 0..CALLERS {
            let desk = desk.clone();
            let done = done.clone();
            rt::spawn(async move { done.send(desk.ask(21).await) });
        }
        for _ in 0..CALLERS {
            assert_eq!(rx.recv().await, Some(Some(42)));
        }
    });
    assert_eq!(worked.load(Ordering::SeqCst), 1);
}

#[test]
fn one_owner_cannot_starve_other_owners_of_in_flight_slots() {
    let worked = Arc::new(AtomicUsize::new(0));
    let count = worked.clone();
    let desk = Arc::new(
        Desk::open_per_owner("desk-fair", Bounds { at_once: 16, kept: 64 }, 4, move |n: u32| {
            count.fetch_add(1, Ordering::SeqCst);
            async move {
                // Owner A asks slow/blackholed keys (< 100); Owner B asks fast keys (>= 100).
                let delay = if n < 100 { Duration::from_millis(250) } else { Duration::from_millis(10) };
                rt::sleep(delay).await;
                (n * 2, Duration::ZERO)
            }
        })
        .unwrap(),
    );
    rt::block_on(async move {
        let (done_a, rx_a) = rt::channel();
        // Owner 1 floods 16 distinct slow keys: at most 4 may be in flight.
        for k in 0..16u32 {
            let d = desk.clone();
            let tx = done_a.clone();
            rt::spawn(async move { tx.send(d.ask_for(k, Some(1)).await) });
        }
        rt::sleep(Duration::from_millis(30)).await;
        // Owner 2 asks 4 distinct keys while Owner 1 is flooding: every one succeeds promptly.
        let (done_b, rx_b) = rt::channel();
        for k in 100..104u32 {
            let d = desk.clone();
            let tx = done_b.clone();
            rt::spawn(async move { tx.send((k, d.ask_for(k, Some(2)).await)) });
        }
        for _ in 0..4 {
            let (k, ans) = rx_b.recv().await.unwrap();
            assert_eq!(ans, Some(k * 2), "other owner must not be starved");
        }
        let mut a_ok = 0usize;
        let mut a_none = 0usize;
        for _ in 0..16 {
            match rx_a.recv().await.unwrap() {
                Some(_) => a_ok += 1,
                None => a_none += 1,
            }
        }
        assert_eq!(a_ok, 4, "abusive owner limited to per_owner in-flight slots");
        assert_eq!(a_none, 12);
        // After Owner 1's in-flight slots clear, Owner 1 can resolve again normally.
        assert_eq!(desk.ask_for(200, Some(1)).await, Some(400));
    });
}

#[test]
fn honest_heavy_owner_is_never_blocked_on_shared_or_cached_questions() {
    let worked = Arc::new(AtomicUsize::new(0));
    let count = worked.clone();
    let desk = Arc::new(
        Desk::open_per_owner("desk-honest", Bounds { at_once: 64, kept: 128 }, 4, move |n: u32| {
            count.fetch_add(1, Ordering::SeqCst);
            async move {
                rt::sleep(Duration::from_millis(25)).await;
                (n * 2, Duration::from_secs(60))
            }
        })
        .unwrap(),
    );
    rt::block_on(async move {
        // 400 concurrent requests from ONE address (e.g. corporate NAT / CDN) for 4 distinct names:
        // all 400 share the 4 in-flight lookups and every single request succeeds.
        let (done, rx) = rt::channel();
        for i in 0..400u32 {
            let d = desk.clone();
            let tx = done.clone();
            let key = i % 4;
            rt::spawn(async move { tx.send((key, d.ask_for(key, Some(42)).await)) });
        }
        for _ in 0..400 {
            let (k, ans) = rx.recv().await.unwrap();
            assert_eq!(ans, Some(k * 2));
        }
        assert_eq!(worked.load(Ordering::SeqCst), 4);
        // Now all 4 are cached: 1,000 more requests from the same owner all succeed immediately.
        for i in 0..1000u32 {
            let key = i % 4;
            assert_eq!(desk.ask_for(key, Some(42)).await, Some(key * 2));
        }
        assert_eq!(worked.load(Ordering::SeqCst), 4);
    });
}
