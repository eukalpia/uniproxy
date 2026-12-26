//! `do-log`: the lines that the rules ask for. They are written when the request ends, by the
//! transaction that keeps them.

use crate::rule::Phase;

/// One `do-log` call: the profile (`None`: the line of the log), the rule set that made it, and the
/// `loggers` lists it goes to (empty: the log of the site or listener).
pub type DoLog = (Option<String>, Phase, Vec<String>);

use super::Edits;

impl Edits {
    /// The `do-log` calls of this evaluation: the profile (`None`: the site's own line), and the
    /// rule set that made the call.
    pub fn do_logs(&self) -> &[DoLog] {
        self.do_logs.as_deref().map_or(&[], Vec::as_slice)
    }

    pub(crate) fn push_do_log(&mut self, profile: Option<String>, phase: Phase, to: Vec<String>) {
        self.do_logs.get_or_insert_with(Default::default).push((profile, phase, to));
    }

    /// As [`Edits::push_do_log`], for the rule at `index` of a TCP set: once per rule.
    pub(crate) fn push_do_log_of_rule(&mut self, index: usize, profile: Option<String>, phase: Phase, to: Vec<String>) {
        if !self.do_log_rules.contains(&index) {
            self.do_log_rules.push(index);
            self.push_do_log(profile, phase, to);
        }
    }
}
