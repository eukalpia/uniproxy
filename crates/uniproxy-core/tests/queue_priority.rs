//! `set-priority-class` and `set-priority-offset`: who of those in line is served first. (That nobody is
//! forgotten by it is for the model in `queue_order`.)

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_core::lb::{Algo, PickError, Pool, ServerSpec, Stay};
use uniproxy_rt as rt;
use uniproxy_rules::Priority;

use crate::queue_order::{Asks, addr, ip, pool};

fn of(class: i64, offset_ms: i64) -> Priority {
    Priority::new(class, offset_ms)
}

/// Gives the one place back again and again, and returns the names of those who have got it, in their
/// order.
fn served(held: uniproxy_core::lb::Lease, mut waiting: Vec<(&'static str, Asks)>) -> Vec<&'static str> {
    let (mut held, mut order) = (Some(held), Vec::new());
    while !waiting.is_empty() {
        drop(held.take());
        let woken: Vec<usize> = (0..waiting.len()).filter(|&i| waiting[i].1.is_woken()).collect();
        assert_eq!(woken.len(), 1, "one place is for one");
        let (name, mut asks) = waiting.remove(woken[0]);
        held = Some(asks.got());
        order.push(name);
    }
    order
}

#[test]
fn a_lower_class_is_served_first_and_the_offset_moves_within_it() {
    rt::block_on(async {
        let p = pool(&[1]);
        let held = p.picker(0).pick(ip(), &[]).unwrap();
        let wait = |name, class, offset| (name, Asks::any_with(&p, &[], of(class, offset)).waits());
        let waiting = vec![
            wait("plain", 0, 0),
            wait("low", 5, -500_000),
            wait("late", 0, 1000),
            wait("plain too", 0, 0),
            wait("high, late", -5, 400_000),
            wait("early", 0, -1000),
            wait("high", -5, 0),
        ];
        assert_eq!(served(held, waiting), ["high", "high, late", "early", "plain", "plain too", "late", "low"]);
        assert_eq!((p.queued(), p.servers()[0].active()), (0, 0));
    });
}

/// Those who wait for one server and those who may go anywhere stand in one line, also with priorities.
#[test]
fn those_meant_for_a_server_are_compared_with_those_who_are_not() {
    rt::block_on(async {
        let p = pool(&[1]);
        let held = p.picker(0).pick(ip(), &[]).unwrap();
        let waiting = vec![
            ("any", Asks::any(&p, &[]).waits()),
            ("its own", Asks::one(&p, 0).waits()),
            ("its own, high", Asks::one_with(&p, 0, of(-1, 0)).waits()),
            ("any, higher", Asks::any_with(&p, &[], of(-2, 0)).waits()),
        ];
        assert_eq!(served(held, waiting), ["any, higher", "its own, high", "any", "its own"]);
    });
}

/// The moment counts and not the priority alone: an offset lets others by for so long, and no longer.
#[test]
fn an_offset_is_a_matter_of_time() {
    rt::block_on(async {
        let p = pool(&[1]);
        let held = p.picker(0).pick(ip(), &[]).unwrap();
        let patient = Asks::any_with(&p, &[], of(0, 30)).waits();
        let soon = Asks::any(&p, &[]).waits();
        rt::sleep(Duration::from_millis(60)).await;
        let later = Asks::any(&p, &[]).waits();
        assert_eq!(served(held, vec![("later", later), ("patient", patient), ("soon", soon)]), ["soon", "patient", "later"]);
    });
}

#[test]
fn one_with_a_priority_who_leaves_is_not_missed() {
    rt::block_on(async {
        let p = pool(&[1]);
        let held = p.picker(0).pick(ip(), &[]).unwrap();
        let (high, higher) = (Asks::any_with(&p, &[], of(-1, 0)).waits(), Asks::any_with(&p, &[], of(-2, 0)).waits());
        let mut plain = Asks::any(&p, &[]).waits();
        drop(high); // before its turn
        assert_eq!(p.queued(), 2);
        drop(held);
        assert!(higher.is_woken() && !plain.is_woken());
        drop(higher); // with the place
        assert_eq!(plain.got().index(), 0);
        assert_eq!((p.queued(), p.servers()[0].active()), (0, 0));
    });
}

/// A priority is the place in the line and no way past `maxqueue`, as in HAProxy.
#[test]
fn a_priority_does_not_go_past_maxqueue() {
    rt::block_on(async {
        let p = Pool::with_limits(vec![ServerSpec { max_connections: Some(1), maxqueue: 1, ..ServerSpec::new(addr(0)) }], Algo::RoundRobin);
        let _held = p.picker(0).pick(ip(), &[]).unwrap();
        let _waits = Asks::one(&p, 0).waits();
        assert!(matches!(Asks::one_with(&p, 0, of(-2047, 0)).poll(), Some(Ok(None))), "the balancer is to choose");
    });
}

/// Who is always overtaken gets no answer from a server, but one in the end: `timeout queue`.
#[test]
fn one_who_is_always_overtaken_waits_no_longer_than_its_time() {
    rt::block_on(async {
        let p = pool(&[1]);
        let picker = Rc::new(p.picker(0));
        let held = picker.pick(ip(), &[]).unwrap();
        let end = Rc::new(RefCell::new(None));
        rt::spawn({
            let (picker, end) = (picker.clone(), end.clone());
            async move {
                let got = picker.pick_wait(ip(), &[], Stay { limit: Duration::from_millis(100), priority: of(1, 0) }).await;
                *end.borrow_mut() = Some(got.err());
            }
        });
        rt::sleep(Duration::from_millis(1)).await;
        let mut held = Some(held);
        for _ in 0..200 {
            if end.borrow().is_some() {
                break;
            }
            let mut next = Asks::any(&p, &[]).waits();
            drop(held.take());
            held = Some(next.got());
            rt::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(*end.borrow(), Some(Some(PickError::QueueTimeout)));
        assert_eq!(p.queued(), 0);
    });
}

/// The queue of a busy pool: ranks at random cost no more than a search, and all come out in order.
#[test]
fn a_long_line_with_many_priorities_comes_out_in_order() {
    rt::block_on(async {
        let p = pool(&[1]);
        let mut held = Some(p.picker(0).pick(ip(), &[]).unwrap());
        let mut waiting: Vec<((i64, i64, usize), Asks)> = (0..2000)
            .map(|n| {
                let (class, offset) = ((n * 7919 % 13) as i64 - 6, (n * 104_729 % 1009) as i64 - 504);
                ((class, offset, n), Asks::any_with(&p, &[], of(class, offset)).waits())
            })
            .collect();
        waiting.sort_by_key(|(order, _)| *order);
        for (order, mut asks) in waiting {
            drop(held.take());
            assert!(asks.is_woken(), "{order:?} is next");
            held = Some(asks.got());
        }
    });
}
