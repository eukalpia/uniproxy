//! Questions that tasks of many threads ask, answered on a thread of their own. Who asks what is
//! being worked out already waits for the same answer, and an answer is kept for as long as it says.
//! The questions come from clients: how many are worked out at once and how many answers are kept is
//! bounded.

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::io;
use std::rc::Rc;
use std::time::{Duration, Instant};

use crate::{Receiver, Sender, block_on, channel, now, spawn};

/// The bounds of a [`Desk`].
#[derive(Debug, Clone, Copy)]
pub struct Bounds {
    /// Questions that are worked out at once. The next one gets no answer.
    pub at_once: usize,
    /// Answers that are kept.
    pub kept: usize,
}

/// Where questions `K` are asked and answered with `V`.
pub struct Desk<K, V> {
    asked: Sender<Asked<K, V>>,
}

struct Asked<K, V> {
    question: K,
    owner: Option<u128>,
    reply: Sender<V>,
}

struct InFlight<V> {
    owner: Option<u128>,
    waiters: Vec<Sender<V>>,
}

struct State<K, V> {
    kept: HashMap<K, (V, Instant)>,
    waiting: HashMap<K, InFlight<V>>,
    /// Distinct in-flight questions currently owned by each caller key (bounded by `at_once`).
    by_owner: HashMap<u128, usize>,
}

impl<K: Hash + Eq + Clone + Send + 'static, V: Clone + Send + 'static> Desk<K, V> {
    /// Starts the thread `name`. `work` gives the answer to a question, and how long it is good for
    /// (zero: it is not kept). The thread ends with the desk.
    pub fn open<W, F>(name: &str, bounds: Bounds, work: W) -> io::Result<Desk<K, V>>
    where
        W: Fn(K) -> F + Send + 'static,
        F: Future<Output = (V, Duration)> + 'static,
    {
        Self::open_per_owner(name, bounds, bounds.at_once, work)
    }

    /// Like [`Desk::open`], bounding how many distinct uncached questions one caller (`owner`) may
    /// keep in flight at once so a single source cannot occupy all `bounds.at_once` slots.
    /// Cached answers and questions already in flight are never limited per owner.
    pub fn open_per_owner<W, F>(name: &str, bounds: Bounds, per_owner: usize, work: W) -> io::Result<Desk<K, V>>
    where
        W: Fn(K) -> F + Send + 'static,
        F: Future<Output = (V, Duration)> + 'static,
    {
        let (asked, questions) = channel();
        let thread = std::thread::Builder::new().name(name.to_owned()).stack_size(1024 * 1024);
        thread.spawn(move || block_on(serve(questions, bounds, per_owner, Rc::new(work))))?;
        Ok(Desk { asked })
    }

    /// The answer to `question`. `None`: too many others are being worked out.
    pub async fn ask(&self, question: K) -> Option<V> {
        self.ask_for(question, None).await
    }

    /// The answer to `question` on behalf of `owner` (used to enforce `per_owner` on new in-flight
    /// questions only).
    pub async fn ask_for(&self, question: K, owner: Option<u128>) -> Option<V> {
        let (reply, answer) = channel();
        self.asked.send(Asked { question, owner, reply });
        answer.recv().await
    }
}

async fn serve<K, V, W, F>(questions: Receiver<Asked<K, V>>, bounds: Bounds, per_owner: usize, work: Rc<W>)
where
    K: Hash + Eq + Clone + Send + 'static,
    V: Clone + Send + 'static,
    W: Fn(K) -> F + 'static,
    F: Future<Output = (V, Duration)> + 'static,
{
    let state = Rc::new(RefCell::new(State {
        kept: HashMap::new(),
        waiting: HashMap::new(),
        by_owner: HashMap::new(),
    }));
    while let Some(Asked { question, owner, reply }) = questions.recv().await {
        // (Who asked may have gone.)
        if !reply.is_wanted() || !state.borrow_mut().is_new(&question, owner, reply, bounds.at_once, per_owner) {
            continue;
        }
        let (open, work) = (Open { state: state.clone(), question }, work.clone());
        spawn(async move {
            let (answer, good_for) = work(open.question.clone()).await;
            open.state.borrow_mut().answer(&open.question, answer, good_for, bounds.kept);
        });
    }
}

/// A question that is being worked out. If that ends without an answer (a panic), those who wait get
/// none, and the next one who asks starts anew.
struct Open<K: Hash + Eq, V> {
    state: Rc<RefCell<State<K, V>>>,
    question: K,
}

impl<K: Hash + Eq, V> Drop for Open<K, V> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.try_borrow_mut() {
            state.remove_waiting(&self.question);
        }
    }
}

/// Most concurrent callers waiting on the same in-flight question. Waiting on an already in-flight
/// key starts no extra work, so this is kept generous for bursts behind a CDN or shared NAT.
const MAX_WAITERS_PER_KEY: usize = 16_384;

impl<K: Hash + Eq, V> State<K, V> {
    fn remove_waiting(&mut self, question: &K) -> Option<InFlight<V>> {
        let done = self.waiting.remove(question)?;
        if let Some(who) = done.owner
            && let Some(count) = self.by_owner.get_mut(&who)
        {
            *count -= 1;
            if *count == 0 {
                self.by_owner.remove(&who);
            }
        }
        Some(done)
    }
}

impl<K: Hash + Eq + Clone, V: Clone + Send> State<K, V> {
    /// Answers from what is kept, or lets `reply` wait. Whether the question is to be worked out now.
    fn is_new(&mut self, question: &K, owner: Option<u128>, reply: Sender<V>, at_once: usize, per_owner: usize) -> bool {
        if let Some((answer, until)) = self.kept.get(question)
            && now() < *until
        {
            reply.send(answer.clone());
            return false;
        }
        if let Some(flight) = self.waiting.get_mut(question) {
            if flight.waiters.len() >= MAX_WAITERS_PER_KEY {
                flight.waiters.retain(Sender::is_wanted);
            }
            if flight.waiters.len() < MAX_WAITERS_PER_KEY {
                flight.waiters.push(reply);
            }
            return false;
        }
        if self.waiting.len() >= at_once {
            return false;
        }
        if let Some(who) = owner
            && per_owner > 0
            && self.by_owner.get(&who).copied().unwrap_or(0) >= per_owner
        {
            return false;
        }
        if let Some(who) = owner {
            *self.by_owner.entry(who).or_insert(0) += 1;
        }
        self.waiting.insert(question.clone(), InFlight { owner, waiters: vec![reply] });
        true
    }

    fn answer(&mut self, question: &K, answer: V, good_for: Duration, most: usize) {
        if let Some(done) = self.remove_waiting(question) {
            for reply in done.waiters {
                reply.send(answer.clone());
            }
        }
        if good_for.is_zero() {
            self.kept.remove(question);
            return;
        }
        let now = now();
        let Some(until) = now.checked_add(good_for) else {
            self.kept.remove(question);
            return;
        };
        if self.kept.len() >= most {
            self.kept.retain(|_, (_, until)| now < *until);
        }
        if self.kept.len() < most || self.kept.contains_key(question) {
            self.kept.insert(question.clone(), (answer, until));
        }
    }
}
