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
