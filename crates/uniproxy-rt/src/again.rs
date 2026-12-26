//! Work that goes on for as long as the process does, and that nobody would begin again.

use std::future::{Future, poll_fn};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use crate::exec::{count_panic, discard};
use crate::time::sleep;

/// Runs what `task` makes until it ends by itself. A panic in a task ends it (see
/// [`spawn`](crate::spawn)); this one is begun anew after a `pause`, and the log says so: a bug that one
/// answer of a server runs into must not end the checks of that server for good.
pub async fn keep_running<F: Future<Output = ()>>(what: &str, pause: Duration, mut task: impl FnMut() -> F) {
    loop {
        let ended = {
            let mut running = pin!(Some(task()));
            // What the task shares with others it changes in single steps, as every task here that may
            // be dropped at any point.
            let ended = poll_fn(|cx| {
                let poll = || running.as_mut().as_pin_mut().map_or(Poll::Ready(()), |running| running.poll(cx));
                match catch_unwind(AssertUnwindSafe(poll)) {
                    Ok(polled) => polled.map(|()| true),
                    Err(_) => Poll::Ready(false),
                }
            })
            .await;
            discard(|| running.set(None));
            ended
        };
        if ended {
            return;
        }
        count_panic();
        crate::note!("{what} has stopped by a bug in uniproxy, and begins again in {pause:?}");
        sleep(pause).await;
    }
}
