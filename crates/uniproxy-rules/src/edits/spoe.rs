//! SPOE per-evaluation stream state carried in [`Edits`]. Boxed inside `Edits` so evaluations
//! without SPOE allocate nothing.

use super::Edits;

/// SPOE state changes made during one rule evaluation, persisted by HTTP (`Txn`/`ClientConn`)
/// and TCP (`Visit`/`Guest`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpoeEdits {
    /// Engines disabled after an error when `continue_on_error` is false.
    pub disabled: Vec<String>,
    /// Cumulative processing time in milliseconds per engine.
    pub total_ms: Vec<(String, u64)>,
    /// Engines whose once-per-connection HTTP `on-client-session` event ran.
    pub session_done: Vec<String>,
    /// Rule indices in this evaluation whose SPOE call has already been applied (prevents
    /// re-running or double-counting `total_ms` across multi-chunk TCP re-evaluations).
    pub(crate) applied_rules: Vec<usize>,
}

impl Edits {
    /// SPOE state changes made by this evaluation, or `None` when no SPOE rule ran.
    pub fn spoe(&self) -> Option<&SpoeEdits> {
        self.spoe.as_deref()
    }

    pub(crate) fn disable_spoe(&mut self, engine: &str) {
        let s = self.spoe.get_or_insert_with(Default::default);
        if !s.disabled.iter().any(|e| e == engine) {
            s.disabled.push(engine.to_owned());
        }
    }

    pub(crate) fn set_spoe_total_ms(&mut self, engine: &str, ms: u64) {
        let s = self.spoe.get_or_insert_with(Default::default);
        match s.total_ms.iter_mut().find(|(e, _)| e == engine) {
            Some((_, cur)) => *cur = ms,
            None => s.total_ms.push((engine.to_owned(), ms)),
        }
    }

    pub(crate) fn mark_spoe_session_done(&mut self, engine: &str) {
        let s = self.spoe.get_or_insert_with(Default::default);
        if !s.session_done.iter().any(|e| e == engine) {
            s.session_done.push(engine.to_owned());
        }
    }

    pub(crate) fn is_spoe_disabled(&self, engine: &str) -> bool {
        self.spoe.as_ref().is_some_and(|s| s.disabled.iter().any(|e| e == engine))
    }

    pub(crate) fn spoe_total_ms(&self, engine: &str) -> Option<u64> {
        self.spoe
            .as_ref()
            .and_then(|s| s.total_ms.iter().find(|(e, _)| e == engine).map(|(_, ms)| *ms))
    }

    pub(crate) fn is_spoe_session_done(&self, engine: &str) -> bool {
        self.spoe.as_ref().is_some_and(|s| s.session_done.iter().any(|e| e == engine))
    }

    pub(crate) fn is_spoe_rule_applied(&self, rule_index: usize) -> bool {
        self.spoe.as_ref().is_some_and(|s| s.applied_rules.contains(&rule_index))
    }

    pub(crate) fn mark_spoe_rule_applied(&mut self, rule_index: usize) {
        let s = self.spoe.get_or_insert_with(Default::default);
        if !s.applied_rules.contains(&rule_index) {
            s.applied_rules.push(rule_index);
        }
    }
}
