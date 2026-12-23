//! E-mail alerts about the state of the servers: HAProxy's `mailers` sections and `email-alert`.
//!
//! The health checks make an [`Alert`] of a proxy and say a change to it. The alert goes into the
//! queue of its `mailers` section, and one task per section sends the queue, one mail at a time,
//! to each mail server of the section. Nothing here waits for a mail server: the producers only
//! lock the queue, and a dialogue that hangs costs its own timeout.
//!
//! Producers and the sender run on the thread that runs the health checks, so the queue has no
//! contention. The lock is a plain mutex only so that the handles are `Send`.

pub mod deliver;
pub mod message;
pub mod queue;
pub mod smtp;

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use uniproxy_config::Config;
use uniproxy_config::model::{Address, EmailAlerts, SyslogLevel};
use uniproxy_rt::{self as rt, note};

use crate::names::Names;
use message::Outgoing;
use queue::{Offer, Queue};

/// The `mailers` sections of the configuration, with their queues.
#[derive(Debug)]
pub struct Mail {
    sections: Vec<Arc<Section>>,
    /// The name of this machine, for alerts whose `hostname` is not set.
    system_host: Arc<str>,
}

/// One `mailers` section: its mail servers, its queue, and the task that sends it.
pub struct Section {
    name: String,
    servers: Vec<Address>,
    timeout: Duration,
    names: Arc<Names>,
    queue: Mutex<Queue>,
    /// Set while a wake-up is on its way, so that at most one is sent.
    wake: AtomicBool,
    tx: rt::Sender<()>,
    rx: Mutex<Option<rt::Receiver<()>>>,
    seq: AtomicU64,
}

/// Where the alerts of one proxy go: its section, sender, recipients and the level that is sent.
#[derive(Clone, Debug)]
pub struct Alert {
    section: Arc<Section>,
    from: Arc<str>,
    to: Arc<[String]>,
    hostname: Arc<str>,
    level: SyslogLevel,
    /// What the proxy is called in the texts: `site` or `site/route`, or `tcp <listen>`.
    pub label: Arc<str>,
}

impl std::fmt::Debug for Section {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Section").field("name", &self.name).field("servers", &self.servers).finish_non_exhaustive()
    }
}

impl Mail {
    /// The sections of `config`, or `None` when it has none: nothing is then sent or queued.
    /// `system_host` is the name of this machine.
    pub fn build(config: &Config, names: Arc<Names>, system_host: &str) -> Option<Arc<Mail>> {
        if config.mailers.is_empty() {
            return None;
        }
        let sections = config
            .mailers
            .iter()
            .map(|m| {
                let (tx, rx) = rt::channel();
                Arc::new(Section {
                    name: m.name.clone(),
                    servers: m.servers.clone(),
                    timeout: m.timeout,
                    names: names.clone(),
                    queue: Mutex::new(Queue::new()),
                    wake: AtomicBool::new(false),
                    tx,
                    rx: Mutex::new(Some(rx)),
                    seq: AtomicU64::new(0),
                })
            })
            .collect();
        Some(Arc::new(Mail { sections, system_host: Arc::from(system_host) }))
    }

    /// Every section; one task per section runs [`Section::run`], on one thread.
    pub fn sections(&self) -> &[Arc<Section>] {
        &self.sections
    }

    /// The alert handle of a proxy whose `email-alert` settings are `a`. The section must exist: the
    /// configuration checked it.
    pub fn alert(&self, a: &EmailAlerts, label: &str) -> Result<Alert, String> {
        let section = self
            .sections
            .iter()
            .find(|s| s.name == a.mailers)
            .cloned()
            .ok_or_else(|| format!("no mailers section \"{}\"", a.mailers))?;
        Ok(Alert {
            section,
            from: Arc::from(a.from.as_str()),
            to: Arc::from(a.to.as_slice()),
            hostname: match &a.hostname {
                Some(h) => Arc::from(h.as_str()),
                None => self.system_host.clone(),
            },
            level: a.level,
            label: Arc::from(label),
        })
    }
}

impl Alert {
    /// Queues a mail about `text` if `level` is at least as serious as the configured one, as
    /// HAProxy compares them: `alert` sends the alerts, and `notice` sends the notices too.
    pub fn report(&self, level: SyslogLevel, text: &str) {
        if level > self.level {
            return;
        }
        let mail = Outgoing {
            from: self.from.to_string(),
            to: self.to.to_vec(),
            hostname: self.hostname.to_string(),
            when: message::now_secs(),
            seq: self.section.seq.fetch_add(1, Ordering::Relaxed),
            text: text.to_string(),
        };
        self.section.enqueue(mail);
    }
}

impl Section {
    /// Queues a mail and wakes the sender. The queue reports its drops once each, as HAProxy
    /// reports what it cannot do.
    fn enqueue(&self, mail: Outgoing) {
        let offer = self.queue.lock().unwrap_or_else(|p| p.into_inner()).offer(mail, std::time::Instant::now());
        match offer {
            Offer::Queued => {}
            Offer::QueuedDroppingOldest { first: true } => {
                note!("mailers {}: the queue is full ({} mails): the oldest alert is dropped", self.name, queue::CAPACITY);
            }
            Offer::Refused { first: true } => {
                note!("mailers {}: more than {} alerts a minute: the others are dropped until the next minute", self.name, queue::PER_MINUTE);
            }
            Offer::QueuedDroppingOldest { first: false } | Offer::Refused { first: false } => {}
        }
        if !self.wake.swap(true, Ordering::AcqRel) {
            self.tx.send(());
        }
    }

    /// Sends the queue for as long as the process runs. On shutdown the queue is given up at
    /// once: nothing waits for a mail server then.
    pub async fn run(self: Arc<Self>) {
        let Some(rx) = self.rx.lock().unwrap_or_else(|p| p.into_inner()).take() else { return };
        loop {
            match until_shutdown(rx.recv()).await {
                None => return self.give_up(0),
                Some(None) => return,
                Some(Some(())) => {}
            }
            self.wake.store(false, Ordering::Release);
            loop {
                let next = self.queue.lock().unwrap_or_else(|p| p.into_inner()).pop();
                let Some(mail) = next else { break };
                for server in &self.servers {
                    match until_shutdown(deliver::send(&self.names, server, self.timeout, &mail)).await {
                        None => return self.give_up(1),
                        Some(Ok(())) => {}
                        Some(Err(why)) => note!("Can't send email alert to {}: {why}", server_name(server)),
                    }
                }
            }
        }
    }

    /// The process is stopping: the mails that wait are given up, and this is said once.
    fn give_up(&self, in_hand: usize) {
        let waiting = self.queue.lock().unwrap_or_else(|p| p.into_inner()).drain();
        let lost = waiting + in_hand;
        if lost > 0 {
            note!("mailers {}: {lost} alert(s) not sent: the process is stopping", self.name);
        }
    }
}

/// Completes with `Some` of the future's value, or `None` when the graceful shutdown starts first.
async fn until_shutdown<T>(f: impl Future<Output = T>) -> Option<T> {
    let mut f = pin!(f);
    let mut shutdown = pin!(rt::wait_shutdown());
    poll_fn(|cx| {
        if let Poll::Ready(v) = f.as_mut().poll(cx) {
            return Poll::Ready(Some(v));
        }
        if shutdown.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        Poll::Pending
    })
    .await
}

fn server_name(server: &Address) -> String {
    match server {
        Address::Ip(a) => a.to_string(),
        Address::Name { host, port } => format!("{host}:{port}"),
        Address::Any { port } => format!(":{port}"),
        Address::Unix(a) => a.to_string(),
    }
}
