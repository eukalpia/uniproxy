//! When the certificates of a section are renewed: as their CA asks (ARI, RFC 9773), or without that when a third of
//! their time is left. A CA that does not know ARI, or does not answer, changes nothing.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_acme::{ASK_AGAIN, RenewalInfo, RootsChoice, certificate_id, expiry_and_renewal, renewal_as_asked};
use uniproxy_rt::note;

use super::acme::now_secs;

/// The directory of a CA is read again after so long: it may have learned about this.
const LOOK_AGAIN: i64 = 24 * 3600;
/// For one request.
const PATIENCE: Duration = Duration::from_secs(30);
/// After a failure: from the first, doubled, up to [`ASK_AGAIN`].
const AFTER_FAILURE: i64 = 5 * 60;
/// A certificate that is newer is not asked about: whatever a CA says, it does not get an order every minute.
pub(super) const TOO_NEW: Duration = Duration::from_secs(6 * 3600);
/// Certificates that are remembered. (Those that are renewed leave theirs behind.)
const MOST: usize = 50_000;

/// What the CA has said of one certificate.
struct Known {
    /// A moment of the window it has named. `None`: it has named none yet.
    picked: Option<i64>,
    /// When it is asked again.
    again: i64,
    failures: u32,
}

#[derive(Default)]
struct Source {
    /// Where the CA tells it, if it does.
    info: Option<Rc<RenewalInfo>>,
    /// Until then `info` is good.
    until: i64,
    failures: u32,
}

/// Of one CA.
pub(super) struct Renewals {
    directory: String,
    source: RefCell<Source>,
    /// By [`certificate_id`].
    known: RefCell<HashMap<String, Known>>,
    /// When the operator last heard that the CA does not answer.
    told: Cell<i64>,
}

fn pause_after(failures: u32) -> i64 {
    AFTER_FAILURE.saturating_mul(1 << failures.min(10)).min(ASK_AGAIN.as_secs() as i64)
}

impl Renewals {
    pub fn new(directory: String) -> Renewals {
        Renewals { directory, source: RefCell::default(), known: RefCell::default(), told: Cell::new(0) }
    }

    /// When the certificate `pem` is due, by what is known now. `None`: it cannot be read, so it is due at once.
    pub fn due(&self, pem: &[u8]) -> Option<i64> {
        let picked = certificate_id(pem).and_then(|id| self.known.borrow().get(&id)?.picked);
        match picked {
            Some(at) => renewal_as_asked(pem, at),
            None => expiry_and_renewal(pem).map(|(_, due)| due),
        }
    }

    /// What the CA is told about the certificate `pem` when another takes its place. `None`: it does not know ARI.
    pub fn replaced(&self, pem: &[u8]) -> Option<String> {
        self.source.borrow().info.as_ref()?;
        certificate_id(pem)
    }

    /// Asks the CA about the certificate `pem`, called `name`, if it is time to. Returned is when that is next.
    pub async fn ask(&self, pem: &[u8], name: &str, roots: &RootsChoice) -> Option<i64> {
        let now = now_secs();
        let id = certificate_id(pem)?;
        // (Not after its end: RFC 9773, 4.3.)
        expiry_and_renewal(pem).filter(|(ends, _)| *ends > now)?;
        if let Some(again) = self.known.borrow().get(&id).map(|k| k.again).filter(|again| *again > now) {
            return Some(again);
        }
        let Some(info) = self.source(now, roots).await else { return Some(self.source.borrow().until) };
        let answer = info.ask(&id).await;
        let mut known = self.known.borrow_mut();
        if known.len() >= MOST {
            known.clear();
        }
        let k = known.entry(id).or_insert(Known { picked: None, again: 0, failures: 0 });
        match answer {
            Ok(window) => {
                // The moment stays, as long as it is one of the window.
                if !k.picked.is_some_and(|at| (window.start..window.end).contains(&at)) {
                    k.picked = Some(window.pick());
                    if window.end <= now {
                        let why = window.explanation.map(|url| format!(", because of {url}")).unwrap_or_default();
                        note!("acme: {name}: its authority wants it to be renewed now{why}");
                    }
                }
                (k.failures, k.again) = (0, now + window.ask_again.as_secs() as i64);
            }
            Err(e) => {
                if now - self.told.get() >= 3600 {
                    self.told.set(now);
                    note!("acme: {name}: the authority does not say when to renew it, so that is when a third of its time is left: {e}");
                }
                k.again = now + pause_after(k.failures);
                k.failures += 1;
            }
        }
        Some(k.again)
    }

    async fn source(&self, now: i64, roots: &RootsChoice) -> Option<Rc<RenewalInfo>> {
        {
            let s = self.source.borrow();
            if s.until > now {
                return s.info.clone();
            }
        }
        let found = RenewalInfo::of(&self.directory, roots.clone(), PATIENCE).await;
        let mut s = self.source.borrow_mut();
        match found {
            Ok(info) => *s = Source { info: info.map(Rc::new), until: now + LOOK_AGAIN, failures: 0 },
            Err(_) => {
                // (An order that is needed will tell what is wrong.)
                s.until = now + pause_after(s.failures);
                s.failures += 1;
            }
        }
        s.info.clone()
    }
}
