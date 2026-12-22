//! Passive health (HAProxy `observe`, `error-limit`, `on-error`): errors seen in live traffic.
//!
//! The proxy reports each upstream result: a connect (ok or failed, layer4) and the response
//! status (5xx is an error, layer7). After `error_limit` consecutive errors the configured
//! action is queued as `pending`; the health loop of the server takes it on its next round.
//! Everything here is atomic: the proxy workers and the health task share one `Passive`.

use std::sync::atomic::{AtomicU8, AtomicU32, Ordering::Relaxed};

use uniproxy_config::model::{ObserveMode, OnError};

const OBSERVE_OFF: u8 = 0;
const OBSERVE_L4: u8 = 4;
const OBSERVE_L7: u8 = 7;

const ACT_NONE: u8 = 0;
const ACT_FASTINTER: u8 = 1;
const ACT_FAIL_CHECK: u8 = 2;
const ACT_SUDDEN_DEATH: u8 = 3;
const ACT_MARK_DOWN: u8 = 4;

/// Per-server passive counters and the queued action.
#[derive(Debug)]
pub struct Passive {
    observe: AtomicU8,
    error_limit: AtomicU32,
    on_error: AtomicU8,
    streak: AtomicU32,
    pending: AtomicU8,
}

impl Default for Passive {
    fn default() -> Self {
        Passive {
            observe: AtomicU8::new(OBSERVE_OFF),
            error_limit: AtomicU32::new(10),
            on_error: AtomicU8::new(ACT_FAIL_CHECK),
            streak: AtomicU32::new(0),
            pending: AtomicU8::new(ACT_NONE),
        }
    }
}

impl Passive {
    /// Sets the mode, threshold and action (called once, when the health task starts).
    pub fn configure(&self, observe: Option<ObserveMode>, error_limit: u32, on_error: OnError) {
        let mode = match observe {
            None => OBSERVE_OFF,
            Some(ObserveMode::Layer4) => OBSERVE_L4,
            Some(ObserveMode::Layer7) => OBSERVE_L7,
        };
        self.observe.store(mode, Relaxed);
        self.error_limit.store(error_limit.max(1), Relaxed);
        let act = match on_error {
            OnError::FastInter => ACT_FASTINTER,
            OnError::FailCheck => ACT_FAIL_CHECK,
            OnError::SuddenDeath => ACT_SUDDEN_DEATH,
            OnError::MarkDown => ACT_MARK_DOWN,
        };
        self.on_error.store(act, Relaxed);
    }

    /// Whether any passive observation is configured.
    pub fn enabled(&self) -> bool {
        self.observe.load(Relaxed) != OBSERVE_OFF
    }

    /// A connect to the server succeeded (`ok`) or failed (layer4 observation).
    pub fn report_connect(&self, ok: bool) {
        self.report(OBSERVE_L4, !ok);
    }

    /// The server answered with `status` (layer7 observation: 5xx is an error).
    pub fn report_response(&self, status: u16) {
        self.report(OBSERVE_L7, status >= 500);
    }

    fn report(&self, mode: u8, error: bool) {
        if self.observe.load(Relaxed) != mode {
            return;
        }
        if !error {
            self.streak.store(0, Relaxed);
            return;
        }
        let n = self.streak.fetch_add(1, Relaxed).saturating_add(1);
        if n >= self.error_limit.load(Relaxed) {
            self.streak.store(0, Relaxed);
            self.pending.store(self.on_error.load(Relaxed), Relaxed);
        }
    }

    /// Whether an action is queued (the health loop polls this while it waits).
    pub fn has_pending(&self) -> bool {
        self.pending.load(Relaxed) != ACT_NONE
    }

    /// Takes the queued action, if a threshold was reached since the last call.
    pub fn take_pending(&self) -> Option<OnError> {
        match self.pending.swap(ACT_NONE, Relaxed) {
            ACT_FASTINTER => Some(OnError::FastInter),
            ACT_FAIL_CHECK => Some(OnError::FailCheck),
            ACT_SUDDEN_DEATH => Some(OnError::SuddenDeath),
            ACT_MARK_DOWN => Some(OnError::MarkDown),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_consecutive_errors_queue_the_action_once() {
        let p = Passive::default();
        p.configure(Some(ObserveMode::Layer7), 3, OnError::MarkDown);
        p.report_response(500);
        p.report_response(503);
        assert_eq!(p.take_pending(), None);
        p.report_response(502);
        assert_eq!(p.take_pending(), Some(OnError::MarkDown));
        assert_eq!(p.take_pending(), None, "taken once");
    }

    #[test]
    fn a_good_answer_resets_the_streak() {
        let p = Passive::default();
        p.configure(Some(ObserveMode::Layer7), 2, OnError::FailCheck);
        p.report_response(500);
        p.report_response(200);
        p.report_response(500);
        assert_eq!(p.take_pending(), None);
    }

    #[test]
    fn only_the_configured_layer_counts() {
        let p = Passive::default();
        p.configure(Some(ObserveMode::Layer4), 1, OnError::SuddenDeath);
        p.report_response(500);
        assert_eq!(p.take_pending(), None, "layer7 reports ignored under observe layer4");
        p.report_connect(false);
        assert_eq!(p.take_pending(), Some(OnError::SuddenDeath));
    }

    #[test]
    fn off_by_default() {
        let p = Passive::default();
        assert!(!p.enabled());
        p.report_connect(false);
        p.report_response(500);
        assert_eq!(p.take_pending(), None);
    }
}
