//! What a task costs. (Tasks of the whole process are measured once somebody has asked, so what the
//! others do here is measured too.)

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use uniproxy_rt::{self as rt, TaskCost, measure_tasks, restart_task_cost, task_cost};

fn work(ms: u64) {
    let from = Instant::now();
    while from.elapsed() < Duration::from_millis(ms) {
        std::hint::spin_loop();
    }
}

/// Says what its task has cost when it is dropped.
struct Told(Rc<RefCell<Vec<TaskCost>>>);

impl Drop for Told {
    fn drop(&mut self) {
        self.0.borrow_mut().extend(task_cost());
    }
}

#[test]
fn a_task_knows_how_often_and_how_long_it_ran_and_waited() {
    measure_tasks();
    rt::block_on(async {
        let told = Rc::new(RefCell::new(Vec::new()));
        let mine = Told(told.clone());
        rt::spawn(async move {
            let _mine = mine;
            work(5);
            rt::sleep(Duration::from_millis(30)).await; // others run meanwhile
            work(5);
        });
        // This one is ready with it, and has its turn after it.
        let late = Told(told.clone());
        rt::spawn(async move {
            let _late = late;
        });
        rt::sleep(Duration::from_millis(80)).await;
        let told = told.borrow();
        let (second, first) = (told[0], told[1]);
        assert_eq!(first.calls, 2, "{told:?}");
        assert!(first.ran >= Duration::from_millis(10) && first.ran < Duration::from_millis(30), "sleep is no work: {told:?}");
        assert_eq!(second.calls, 1);
        assert!(second.waited >= Duration::from_millis(5) && second.ran < Duration::from_millis(5), "{told:?}");
    });
}

#[test]
fn what_was_before_does_not_count_after_a_restart() {
    measure_tasks();
    rt::block_on(async {
        let told = Rc::new(RefCell::new(Vec::new()));
        let mine = Told(told.clone());
        rt::spawn(async move {
            let _mine = mine;
            work(10);
            rt::yield_now().await;
            restart_task_cost();
        });
        rt::sleep(Duration::from_millis(50)).await;
        let cost = told.borrow()[0];
        assert!(cost.calls == 1 && cost.ran < Duration::from_millis(10), "{cost:?}");
    });
}

/// A task that is ended by another speaks of itself, not of that one.
#[test]
fn a_task_that_is_aborted_tells_its_own_cost() {
    measure_tasks();
    rt::block_on(async {
        let told = Rc::new(RefCell::new(Vec::new()));
        let mine = Told(told.clone());
        let task = rt::spawn(async move {
            let _mine = mine;
            for _ in 0..3 {
                rt::yield_now().await;
            }
            std::future::pending::<()>().await;
        });
        let after = told.clone();
        rt::spawn(async move {
            rt::sleep(Duration::from_millis(20)).await;
            work(10);
            task.abort();
            after.borrow_mut().extend(task_cost());
        });
        rt::sleep(Duration::from_millis(80)).await;
        let told = told.borrow();
        assert_eq!(told[0].calls, 4, "{told:?}");
        assert!(told[0].ran < Duration::from_millis(10) && told[1].ran >= Duration::from_millis(10), "{told:?}");
    });
}

/// The same for one that ends itself: what it has is dropped when it has run.
#[test]
fn a_task_that_ends_itself_tells_its_cost() {
    measure_tasks();
    rt::block_on(async {
        let (told, own) = (Rc::new(RefCell::new(Vec::new())), Rc::new(RefCell::new(None::<rt::JoinHandle>)));
        let (mine, me) = (Told(told.clone()), own.clone());
        let task = rt::spawn(async move {
            let _mine = mine;
            rt::yield_now().await;
            work(5);
            me.borrow().as_ref().unwrap().abort();
            std::future::pending::<()>().await;
        });
        own.replace(Some(task));
        rt::sleep(Duration::from_millis(50)).await;
        let told = told.borrow();
        assert!(told.len() == 1 && told[0].calls == 2 && told[0].ran >= Duration::from_millis(5), "{told:?}");
    });
}
