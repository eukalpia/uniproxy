//! `do-resolve`: asks the DNS servers of a `resolvers` section for one name, for a rule that waits
//! for the answer. Nothing here blocks: the rule's connection waits on a reply channel.
//!
//! Every lookup is a resolution of its own, so no name is asked about on a timer. A good answer is
//! kept for `hold valid` (as HAProxy keeps the answers that it uses); a name that is asked for
//! meanwhile waits for the same lookup. Names come from clients, so their length, the lookups at
//! once and the answers kept are all bounded.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use uniproxy_dns::{Config, Family, Resolvers, Status};
use uniproxy_rt as rt;

use super::dns::{OsRng, ask};
use super::stats::Counts;

/// Longest name that is looked up: a DNS name is at most 253 bytes in text.
const MAX_NAME: usize = 253;
/// Lookups at once. The next one gets no address until one ends.
const MOST_LOOKUPS: usize = 256;
/// Good answers kept at once.
const MOST_ANSWERS: usize = 4096;

/// One `resolvers` section: how its servers are asked, and how long a good answer is kept.
pub struct Section {
    pub config: Config,
    pub valid: Duration,
}

/// The lookups of all `resolvers` sections, each section served by a thread of its own.
#[derive(Default)]
pub struct LookupSet {
    sections: HashMap<String, rt::Sender<Event>>,
}

type Key = (String, bool);

enum Event {
    Ask { key: Key, reply: rt::Sender<Option<IpAddr>> },
    Done { key: Key, ip: Option<IpAddr> },
}

struct Answer {
    server: usize,
    /// The message, and whether it came over TCP; `None` when nothing came.
    message: Option<(Vec<u8>, bool)>,
}

impl std::fmt::Debug for LookupSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LookupSet").field("resolvers", &self.sections.keys().collect::<Vec<_>>()).finish()
    }
}

impl LookupSet {
    pub fn start(sections: Vec<(String, Section)>) -> Result<LookupSet, String> {
        let mut out = HashMap::new();
        for (name, section) in sections {
            let (events_tx, events) = rt::channel();
            let back = events_tx.clone();
            let thread = std::thread::Builder::new().name(format!("uniproxy-lookup-{name}")).stack_size(1024 * 1024);
            thread.spawn(move || rt::block_on(run(section, events, back))).map_err(|e| format!("cannot start a thread for resolvers {name}: {e}"))?;
            out.insert(name, events_tx);
        }
        Ok(LookupSet { sections: out })
    }

    /// Whether a `resolvers` section of this name is configured.
    pub fn has(&self, resolvers: &str) -> bool {
        self.sections.contains_key(resolvers)
    }

    /// The first address of `name` in the `resolvers` section, `None` when there is none, or when
    /// the lookup fails or is too slow. Waits without blocking the thread.
    pub async fn resolve(&self, resolvers: &str, name: &str, ipv4_first: bool) -> Option<IpAddr> {
        let events = self.sections.get(resolvers)?;
        if name.is_empty() || name.len() > MAX_NAME {
            return None;
        }
        let (reply, answer) = rt::channel();
        events.send(Event::Ask { key: (name.to_owned(), ipv4_first), reply });
        answer.recv().await.flatten()
    }
}

async fn run(section: Section, events: rt::Receiver<Event>, back: rt::Sender<Event>) {
    let Section { config, valid } = section;
    let mut cache: HashMap<Key, (IpAddr, Instant)> = HashMap::new();
    let mut waiting: HashMap<Key, Vec<rt::Sender<Option<IpAddr>>>> = HashMap::new();
    while let Some(event) = events.recv().await {
        let now = Instant::now();
        match event {
            Event::Ask { key, reply } => {
                if !reply.is_wanted() {
                    continue;
                }
                if let Some(&(ip, until)) = cache.get(&key)
                    && now < until
                {
                    reply.send(Some(ip));
                } else if let Some(list) = waiting.get_mut(&key) {
                    list.push(reply);
                } else if waiting.len() < MOST_LOOKUPS {
                    waiting.insert(key.clone(), vec![reply]);
                    let (config, back) = (config.clone(), back.clone());
                    rt::spawn(async move {
                        let ip = lookup(&config, &key.0, key.1).await;
                        back.send(Event::Done { key, ip });
                    });
                } else {
                    reply.send(None);
                }
            }
            Event::Done { key, ip } => {
                if let Some(ip) = ip {
                    if cache.len() >= MOST_ANSWERS {
                        cache.retain(|_, (_, until)| now < *until);
                    }
                    if cache.len() < MOST_ANSWERS {
                        cache.insert(key.clone(), (ip, now + valid));
                    }
                }
                for reply in waiting.remove(&key).unwrap_or_default() {
                    reply.send(ip);
                }
            }
        }
    }
}

/// One resolution of `name`: asks the servers until the name has a status, or until the time of all
/// its attempts is over.
async fn lookup(config: &Config, name: &str, ipv4_first: bool) -> Option<IpAddr> {
    let patience = config.timeout_retry * (config.resolve_retries + 1);
    let deadline = Instant::now() + patience;
    let family = if ipv4_first { Family::Ipv4 } else { Family::Ipv6 };
    let mut resolvers = Resolvers::new(config.clone(), OsRng).ok()?;
    resolvers.add_name(name, family, &[]).ok()?;
    let (answers_tx, answers) = rt::channel::<Answer>();
    loop {
        let now = Instant::now();
        for (server, query) in resolvers.poll(now) {
            let (to, tx) = (config.nameservers[server].addr, answers_tx.clone());
            rt::spawn(async move {
                let message = match rt::timeout(patience, ask(to, &query, &Counts::default())).await {
                    Ok(Ok(answer)) => Some(answer),
                    _ => None,
                };
                tx.send(Answer { server, message });
            });
        }
        let found = resolvers.results(name);
        if found.status != Status::None {
            return found.addrs.first().copied();
        }
        if now >= deadline {
            return None;
        }
        let wake = resolvers.next_due().map_or(deadline, |t| t.min(deadline));
        let wait = wake.saturating_duration_since(now).max(Duration::from_millis(1));
        if let Ok(Some(Answer { server, message: Some((bytes, stream)) })) = rt::timeout(wait, answers.recv()).await {
            let now = Instant::now();
            match stream {
                true => resolvers.on_message(server, &bytes, now),
                false => resolvers.on_datagram(server, &bytes, now),
            };
        }
    }
}
