//! FIFO queue of requests waiting for a free slot on a pool.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, AtomicU64, Ordering};
use std::sync::Mutex;
use std::task::Waker;

/// FIFO очередь запросов, ждущих места на серверах одного пула (HAProxy backend queue).
/// Общая для всех потоков; пока она пуста, освобождение `Lease` стоит одну атомарную загрузку.
#[derive(Default)]
pub(super) struct WaitQueue {
    pub(super) len: AtomicUsize,
    pub(super) next_id: AtomicU64,
    pub(super) waiters: Mutex<VecDeque<(u64, Waker)>>,
}

impl WaitQueue {
    pub(super) fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<(u64, Waker)>> {
        self.waiters.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Registers or refreshes waiter `id`. `front` keeps a woken waiter's place in line.
    pub(super) fn register(&self, id: u64, waker: &Waker, front: bool) {
        let mut q = self.lock();
        if let Some(slot) = q.iter_mut().find(|(i, _)| *i == id) {
            slot.1.clone_from(waker);
            return;
        }
        if front {
            q.push_front((id, waker.clone()));
        } else {
            q.push_back((id, waker.clone()));
        }
        self.len.store(q.len(), Ordering::Release);
    }

    /// Removes waiter `id`; returns whether it was still queued.
    pub(super) fn remove(&self, id: u64) -> bool {
        let mut q = self.lock();
        let before = q.len();
        q.retain(|(i, _)| *i != id);
        self.len.store(q.len(), Ordering::Release);
        q.len() != before
    }

    pub(super) fn wake_one(&self) {
        if self.len.load(Ordering::Acquire) == 0 {
            return;
        }
        let w = {
            let mut q = self.lock();
            let w = q.pop_front();
            self.len.store(q.len(), Ordering::Release);
            w
        };
        if let Some((_, w)) = w {
            w.wake();
        }
    }

    pub(super) fn wake_all(&self) {
        if self.len.load(Ordering::Acquire) == 0 {
            return;
        }
        let all: Vec<_> = {
            let mut q = self.lock();
            self.len.store(0, Ordering::Release);
            q.drain(..).collect()
        };
        for (_, w) in all {
            w.wake();
        }
    }
}

/// Leaves the queue when a waiting `pick_wait` completes or is dropped. If this waiter had
/// already been woken (popped) but did not take the slot, the wake-up is passed on.
pub(super) struct QueueGuard<'a> {
    pub(super) queue: &'a WaitQueue,
    pub(super) id: u64,
}

impl Drop for QueueGuard<'_> {
    fn drop(&mut self) {
        if !self.queue.remove(self.id) {
            self.queue.wake_one();
        }
    }
}
