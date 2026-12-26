//! What a task costs: how often it ran, for how long, and how long it waited for its turn. Nothing
//! is counted until [`measure_tasks`] is called: then the loop looks at the clock around each run.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::exec::try_with;

static MEASURED: AtomicBool = AtomicBool::new(false);

/// From now on every thread measures its tasks.
pub fn measure_tasks() {
    MEASURED.store(true, Ordering::Relaxed);
}

pub(crate) fn is_on() -> bool {
    MEASURED.load(Ordering::Relaxed)
}

/// What a task has cost so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TaskCost {
    /// How often it ran, with this time.
    pub calls: u32,
    /// How long all of them took, up to now.
    pub ran: Duration,
    /// How long it was ready before each of them.
    pub waited: Duration,
}

/// The cost of a task, and where it is now.
#[derive(Default)]
pub(crate) struct Meter {
    cost: TaskCost,
    /// It is ready since then.
    pub woken: Option<Instant>,
    /// It runs since then.
    began: Option<Instant>,
}

impl Meter {
    pub fn starts(&mut self) {
        let now = Instant::now();
        self.cost.calls = self.cost.calls.saturating_add(1);
        self.cost.waited += self.woken.take().map_or(Duration::ZERO, |woken| now.saturating_duration_since(woken));
        self.began = Some(now);
    }

    pub fn stops(&mut self) {
        self.cost.ran = self.so_far().ran;
        self.began = None;
    }

    fn so_far(&self) -> TaskCost {
        let runs = self.began.map_or(Duration::ZERO, |began| began.elapsed());
        TaskCost { ran: self.cost.ran + runs, ..self.cost }
    }

    /// Forgets all but that it runs now.
    fn restarts(&mut self) {
        self.cost = TaskCost { calls: 1, ..TaskCost::default() };
        self.began = Some(Instant::now());
    }
}

/// What the task that runs has cost so far, or, while a task is dropped before its end, what that
/// one has. `None` when tasks are not measured.
pub fn task_cost() -> Option<TaskCost> {
    try_with(|cx| cx.meter.borrow().as_ref().map(|meter| meter.so_far())).flatten()
}

/// The task that runs begins with something new: what it has cost before does not count.
pub fn restart_task_cost() {
    if is_on() {
        try_with(|cx| cx.meter.borrow_mut().iter_mut().for_each(|meter| meter.restarts()));
    }
}
