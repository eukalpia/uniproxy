//! `do-resolve`: asks the DNS servers of a `resolvers` section for one name, for a rule that waits
//! for the answer. Nothing here blocks: the rule's connection waits on a reply channel.
//!
//! Every lookup is a resolution of its own, so no name is asked about on a timer. A good answer is
//! kept for `hold valid` (as HAProxy keeps the answers that it uses); a name that is asked for
//! meanwhile waits for the same lookup. Names come from clients, so their length, the lookups at
//! once and the answers kept are all bounded.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use uniproxy_dns::{Config, Family, Resolvers, Status};
use uniproxy_rt as rt;
use uniproxy_rules::{Answer, Lookup, Question};
use uniproxy_tls::{Checked, Revocations};

use super::dns::{OsRng, ask};
use super::stats::Counts;

/// Longest name that is looked up: a DNS name is at most 253 bytes in text.
const MAX_NAME: usize = 253;
/// Lookups at once (the next one gets no address until one ends), and good answers kept.
const BOUNDS: rt::Bounds = rt::Bounds { at_once: 256, kept: 4096 };

/// One `resolvers` section: how its servers are asked, and how long a good answer is kept.
pub struct Section {
    pub config: Config,
    pub valid: Duration,
}

/// The lookups of all `resolvers` sections, each section served by a thread of its own.
#[derive(Default)]
pub struct LookupSet {
    sections: HashMap<String, rt::Desk<Key, Option<IpAddr>>>,
    revocations: OnceLock<Revocations>,
}

/// The name, and whether IPv4 goes first.
type Key = (String, bool);

struct Reply {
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
        for (name, Section { config, valid }) in sections {
            let config = Arc::new(config);
            let desk = rt::Desk::open(&format!("uniproxy-lookup-{name}"), BOUNDS, move |(host, ipv4_first): Key| {
                let config = config.clone();
                async move {
                    let ip = lookup(&config, &host, ipv4_first).await;
                    (ip, if ip.is_some() { valid } else { Duration::ZERO })
                }
            });
            out.insert(name.clone(), desk.map_err(|e| format!("cannot start a thread for resolvers {name}: {e}"))?);
        }
        Ok(LookupSet { sections: out, revocations: OnceLock::new() })
    }

    /// Who is asked about the certificates of clients (`do-ocsp-request`). To be told before the first
    /// client comes.
    pub fn ask_about_certs(&self, revocations: Revocations) {
        let _ = self.revocations.set(revocations);
    }

    /// The answer to a question of the rules.
    pub async fn answer(&self, question: &Question) -> Answer {
        match question {
            Question::Address(Lookup { resolvers, name, ipv4_first }) => Answer::Address(self.resolve(resolvers, name, *ipv4_first).await),
            Question::Revocation { cert, chain } => {
                let checked = match self.revocations.get() {
                    Some(r) => r.of(cert, chain.as_deref()).await,
                    None => Checked::UNASKED,
                };
                Answer::Revocation { standing: checked.standing.name(), reason: checked.reason }
            }
        }
    }

    /// Whether a `resolvers` section of this name is configured.
    pub fn has(&self, resolvers: &str) -> bool {
        self.sections.contains_key(resolvers)
    }

    /// The first address of `name` in the `resolvers` section, `None` when there is none, or when
    /// the lookup fails or is too slow. Waits without blocking the thread.
    pub async fn resolve(&self, resolvers: &str, name: &str, ipv4_first: bool) -> Option<IpAddr> {
        let desk = self.sections.get(resolvers)?;
        if name.is_empty() || name.len() > MAX_NAME {
            return None;
        }
        desk.ask((name.to_owned(), ipv4_first)).await.flatten()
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
    let (answers_tx, answers) = rt::channel::<Reply>();
    loop {
        let now = Instant::now();
        for (server, query) in resolvers.poll(now) {
            let (to, tx) = (config.nameservers[server].addr, answers_tx.clone());
            rt::spawn(async move {
                let message = match rt::timeout(patience, ask(to, &query, &Counts::default())).await {
                    Ok(Ok(answer)) => Some(answer),
                    _ => None,
                };
                tx.send(Reply { server, message });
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
        if let Ok(Some(Reply { server, message: Some((bytes, stream)) })) = rt::timeout(wait, answers.recv()).await {
            let now = Instant::now();
            match stream {
                true => resolvers.on_message(server, &bytes, now),
                false => resolvers.on_datagram(server, &bytes, now),
            };
        }
    }
}
