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
    reply: Sender<V>,
}

struct State<K, V> {
    kept: HashMap<K, (V, Instant)>,
    waiting: HashMap<K, Vec<Sender<V>>>,
}

impl<K: Hash + Eq + Clone + Send + 'static, V: Clone + Send + 'static> Desk<K, V> {
    /// Starts the thread `name`. `work` gives the answer to a question, and how long it is good for
    /// (zero: it is not kept). The thread ends with the desk.
    pub fn open<W, F>(name: &str, bounds: Bounds, work: W) -> io::Result<Desk<K, V>>
    where
        W: Fn(K) -> F + Send + 'static,
        F: Future<Output = (V, Duration)> + 'static,
    {
        let (asked, questions) = channel();
        let thread = std::thread::Builder::new().name(name.to_owned()).stack_size(1024 * 1024);
        thread.spawn(move || block_on(serve(questions, bounds, Rc::new(work))))?;
        Ok(Desk { asked })
    }

    /// The answer to `question`. `None`: too many others are being worked out.
    pub async fn ask(&self, question: K) -> Option<V> {
        let (reply, answer) = channel();
        self.asked.send(Asked { question, reply });
        answer.recv().await
    }
}

async fn serve<K, V, W, F>(questions: Receiver<Asked<K, V>>, bounds: Bounds, work: Rc<W>)
where
    K: Hash + Eq + Clone + Send + 'static,
    V: Clone + Send + 'static,
    W: Fn(K) -> F + 'static,
    F: Future<Output = (V, Duration)> + 'static,
{
    let state = Rc::new(RefCell::new(State { kept: HashMap::new(), waiting: HashMap::new() }));
    while let Some(Asked { question, reply }) = questions.recv().await {
        // (Who asked may have gone.)
        if !reply.is_wanted() || !state.borrow_mut().is_new(&question, reply, bounds.at_once) {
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
            state.waiting.remove(&self.question);
        }
    }
}

impl<K: Hash + Eq + Clone, V: Clone + Send> State<K, V> {
    /// Answers from what is kept, or lets `reply` wait. Whether the question is to be worked out now.
    fn is_new(&mut self, question: &K, reply: Sender<V>, at_once: usize) -> bool {
        if let Some((answer, until)) = self.kept.get(question)
            && now() < *until
        {
            reply.send(answer.clone());
            return false;
        }
        if let Some(others) = self.waiting.get_mut(question) {
            others.push(reply);
            return false;
        }
        let room = self.waiting.len() < at_once;
        if room {
            self.waiting.insert(question.clone(), vec![reply]);
        }
        room
    }

    fn answer(&mut self, question: &K, answer: V, good_for: Duration, most: usize) {
        for reply in self.waiting.remove(question).unwrap_or_default() {
            reply.send(answer.clone());
        }
        if good_for.is_zero() {
            self.kept.remove(question);
            return;
        }
        let now = now();
        if self.kept.len() >= most {
            self.kept.retain(|_, (_, until)| now < *until);
        }
        if self.kept.len() < most || self.kept.contains_key(question) {
            self.kept.insert(question.clone(), (answer, now + good_for));
        }
    }
}
