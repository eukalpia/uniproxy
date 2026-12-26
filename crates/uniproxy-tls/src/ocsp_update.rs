//! The automatic update of stapled OCSP responses: one task for the process, on the thread beside
//! the clients'. It asks the responder that each certificate names (its AuthorityInfoAccess) for a
//! response, checks it, staples it, and plans the next request from the response's nextUpdate, as
//! HAProxy's ssl_ocsp.c does. The planning functions are pure; [`OcspUpdater::step`] does one
//! request at a time, so a certificate never has two in flight.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use crate::ocsp::{self, Refusal};
use crate::ocsp_der;
use crate::ocsp_http;
use crate::served::{OcspCandidate, ServedCerts, UpdateState, UpdateStatus};

/// `ocsp-update` settings of the process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcspPolicy {
    /// Whether responses are updated at all. Off by default, as in HAProxy: no request leaves the
    /// process unless the configuration asks for it.
    pub update: bool,
    /// Shortest time between two requests for one certificate (HAProxy's `mindelay`), in seconds.
    pub min_delay: i64,
    /// Longest time between two requests (`maxdelay`), in seconds.
    pub max_delay: i64,
    /// One deadline for the whole exchange with a responder.
    pub timeout: Duration,
    /// An `http://` proxy that the requests go through (`httpproxy`).
    pub proxy: Option<String>,
}

impl Default for OcspPolicy {
    fn default() -> Self {
        OcspPolicy { update: false, min_delay: 300, max_delay: 3600, timeout: Duration::from_secs(10), proxy: None }
    }
}

/// HAProxy's SSL_OCSP_UPDATE_MARGIN: a new response is asked for this long before the old one ends.
const MARGIN: i64 = 60;
/// HAProxy's SSL_OCSP_HTTP_ERR_REPLAY: the first retry after a failure, doubled at each failure.
const REPLAY: i64 = 60;
/// The most a retry is spread by, so that many certificates do not ask at once.
const JITTER: i64 = 30;

/// When the next request for a response that expires at `expires` (seconds since the epoch) is due:
/// the earlier of `max_delay` from now and a minute before the expiry, and not before `min_delay`
/// from now when the certificate already has a response.
pub fn next_after_success(policy: &OcspPolicy, now: i64, expires: i64, has_response: bool) -> i64 {
    let max_delay = policy.max_delay.max(0);
    let min_delay = policy.min_delay.max(0);
    let margin = if expires >= MARGIN { MARGIN } else { 0 };
    let mut next = now.saturating_add(max_delay).min(expires.saturating_sub(margin));
    if has_response {
        next = next.max(now.saturating_add(min_delay));
    }
    next
}

/// When to retry after `failures` failures in a row: a minute, doubled at each failure, up to
/// `max_delay`.
pub fn next_after_failure(policy: &OcspPolicy, now: i64, failures: u32) -> i64 {
    let shift = failures.min(20);
    now.saturating_add((REPLAY << shift).min(policy.max_delay.max(0)))
}

/// A spread of up to [`JITTER`] seconds, from the name of the certificate: the same for the same
/// name, and different for most names.
pub fn jitter(name: &str) -> i64 {
    let hash = name.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3));
    i64::try_from(hash % u64::try_from(JITTER).unwrap_or(1)).unwrap_or(0)
}

/// The updates of the process: one entry per certificate that has a responder.
pub struct OcspUpdater {
    served: Arc<ServedCerts>,
    policy: OcspPolicy,
    /// When each certificate's next request is due, seconds since the epoch.
    due: HashMap<String, i64>,
    /// Those that an operator has asked for. They are updated once, also if nothing is updated by itself.
    asked: HashSet<String>,
    failures: HashMap<String, u32>,
}

impl OcspUpdater {
    pub fn new(served: Arc<ServedCerts>, policy: OcspPolicy) -> OcspUpdater {
        OcspUpdater { served, policy, due: HashMap::new(), asked: HashSet::new(), failures: HashMap::new() }
    }

    /// Runs forever: one request at a time, and a sleep until the next is due, at most a minute. Who
    /// asks for an update does not wait for that.
    pub async fn run(mut self) {
        loop {
            let now = crate::cert::now_secs();
            for _ in 0..self.step(now).await.clamp(1, 60) {
                uniproxy_rt::sleep(Duration::from_secs(1)).await;
                if self.served.is_asked() {
                    break;
                }
            }
        }
    }

    /// Makes a request for the certificate whose update is due first, if it is due at `now`. Returns
    /// the seconds until the next one is due (0 when there is none to wait for).
    pub async fn step(&mut self, now: i64) -> i64 {
        let asked = self.served.take_asked();
        self.due.extend(asked.iter().map(|name| (name.clone(), now)));
        self.asked.extend(asked);
        if !self.policy.update && self.asked.is_empty() && !self.served.wants_ocsp_update() {
            self.due.clear();
            return 60;
        }
        let mut candidates = self.served.ocsp_candidates();
        candidates.retain(|c| self.policy.update || c.wanted || self.asked.contains(&c.name));
        self.forget_gone(&candidates);
        for c in &candidates {
            if !self.due.contains_key(&c.name) {
                let when = match c.expires {
                    Some(expires) => next_after_success(&self.policy, now, expires, true),
                    None => now,
                };
                self.due.insert(c.name.clone(), when.saturating_add(jitter(&c.name)));
            }
        }
        let Some((name, when)) = self.due.iter().min_by_key(|(_, when)| **when).map(|(n, w)| (n.clone(), *w)) else {
            return 60;
        };
        if when > now {
            return when.saturating_sub(now);
        }
        if let Some(candidate) = candidates.iter().find(|c| c.name == name) {
            self.update(candidate, now).await;
            self.asked.remove(&name);
        }
        0
    }

    /// Drops what the certificates no longer have.
    fn forget_gone(&mut self, candidates: &[OcspCandidate]) {
        self.due.retain(|name, _| candidates.iter().any(|c| &c.name == name));
        self.asked.retain(|name| candidates.iter().any(|c| &c.name == name));
        self.failures.retain(|name, _| candidates.iter().any(|c| &c.name == name));
    }

    /// One request for `c`, and what it does to the store and to the plan.
    async fn update(&mut self, c: &OcspCandidate, now: i64) {
        let url = match ocsp_http::parse_http_url(&c.url) {
            Ok(url) => url,
            Err(e) => return self.failed(c, now, UpdateStatus::HttpError, &ocsp_http::text_of(&e)),
        };
        let Some(request) = ocsp_der::request(&c.leaf, &c.issuer) else {
            return self.failed(c, now, UpdateStatus::CheckFailure, "the certificate does not read");
        };
        let proxy = match self.policy.proxy.as_deref().map(ocsp_http::parse_http_url).transpose() {
            Ok(proxy) => proxy,
            Err(e) => return self.failed(c, now, UpdateStatus::HttpError, &ocsp_http::text_of(&e)),
        };
        let answer = match ocsp_http::post(&url, proxy.as_ref(), &request, self.policy.timeout).await {
            Ok(answer) => answer,
            Err(e) => return self.failed(c, now, UpdateStatus::HttpError, &ocsp_http::text_of(&e)),
        };
        match ocsp::check(&answer, &c.leaf, &c.issuer, now) {
            Ok(good) => {
                if let Err(why) = self.served.set_staple(&c.name, &answer, now) {
                    return self.failed(c, now, UpdateStatus::Insertion, &why);
                }
                self.failures.remove(&c.name);
                self.due.insert(c.name.clone(), next_after_success(&self.policy, now, good.expires(), true).saturating_add(jitter(&c.name)));
                let prev = self.served.update_state(&c.name).unwrap_or_default();
                let state = UpdateState { status: UpdateStatus::Successful, successes: prev.successes.saturating_add(1), failures: prev.failures, last_update: Some(now) };
                self.served.record_update(&c.name, state);
            }
            Err(Refusal::NotGood) => {
                // Revoked, or the responder does not know the certificate: the old response must not
                // be sent any more, even if it is still within its time.
                let _ = self.served.clear_staple(&c.name);
                self.failed(c, now, UpdateStatus::CheckFailure, "the certificate is not good: its stapled response is removed");
            }
            Err(refused) => self.failed(c, now, UpdateStatus::CheckFailure, &refused.to_string()),
        }
    }

    /// Records a failed request and plans the retry. The counts in the listing are all-time.
    fn failed(&mut self, c: &OcspCandidate, now: i64, status: UpdateStatus, why: &str) {
        uniproxy_rt::note!("ocsp-update {}: {why}", c.name);
        let streak = self.failures.get(&c.name).copied().unwrap_or(0).saturating_add(1);
        self.failures.insert(c.name.clone(), streak);
        self.due.insert(c.name.clone(), next_after_failure(&self.policy, now, streak).saturating_add(jitter(&c.name)));
        let prev = self.served.update_state(&c.name).unwrap_or_default();
        let state = UpdateState { status, successes: prev.successes, failures: prev.failures.saturating_add(1), last_update: prev.last_update };
        self.served.record_update(&c.name, state);
    }
}

#[cfg(test)]
mod tests;
