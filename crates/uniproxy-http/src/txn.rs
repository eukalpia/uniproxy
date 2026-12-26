//! What is kept of a request for later: its id, the captured fields, the stick-table entries it
//! tracks, the variables that rules set, and the level of its log line. It lasts from the first
//! rule on the request to its log line.

use std::borrow::Cow;
use std::cell::{Cell, OnceCell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use uniproxy_acl::sample::Sample;
use uniproxy_core::agents::SpoeStreamState;
use uniproxy_h1::Header;
use uniproxy_rules::{DoLog, Edits, LogLevel, Pos, Vars};

use crate::client_conn::ClientConn;
use crate::service::HttpService;
use crate::site_opts::CaptureSlots;
use crate::stick::StickState;
use crate::trace::Traced;

/// Per-connection session state shared across requests on the same client connection:
/// `sess.` variables and the list of SPOE engines whose once-per-connection HTTP
/// `on-client-session` event has already run.
#[derive(Debug, Default)]
pub(crate) struct SessionBox {
    pub vars: Vars,
    pub spoe_done: Option<Vec<String>>,
}

/// The state of a client connection (`sess.`), which its requests share.
pub(crate) type SessionVars = Rc<RefCell<SessionBox>>;

/// The state of one request.
pub(crate) struct Txn {
    pub stick: StickState,
    /// `txn.` and `res.`, and through it those of the process; those of the scope `req.` end with
    /// the rules on the request.
    own: RefCell<Vars>,
    log_level: Cell<Option<LogLevel>>,
    last_rule: RefCell<Option<Arc<Pos>>>,
    /// What waited when the request failed (`waiting_entity`).
    held_by: OnceCell<String>,
    /// `unique_id`
    id: OnceCell<Vec<u8>>,
    /// The capture slots of the request, and those of the response.
    captured: [RefCell<Vec<Option<Vec<u8>>>>; 2],
    /// The declared length of each slot in `captured`: what a converter stores is cut to it.
    captured_len: [RefCell<Vec<usize>>; 2],
    session: SessionVars,
    /// The `do-log` calls of the rules, by the rule set that made them.
    do_logs: RefCell<Vec<DoLog>>,
    /// Per-transaction SPOE state (disabled engines, cumulative ms). `None` when no SPOE ran.
    spoe: RefCell<Option<SpoeStreamState>>,
    /// Its part in a trace (`tracing`).
    pub trace: Option<Box<Traced>>,
}

impl Txn {
    /// The state of a request on the connection `conn`.
    pub(crate) fn new(service: &Arc<HttpService>, conn: &ClientConn) -> Txn {
        Txn {
            stick: StickState::of_request(Arc::clone(&service.stick_tables), service.epoch, conn.stick.clone()),
            own: RefCell::default(),
            log_level: Cell::new(None),
            last_rule: RefCell::default(),
            held_by: OnceCell::new(),
            id: OnceCell::new(),
            captured: Default::default(),
            captured_len: Default::default(),
            session: Rc::clone(&conn.vars),
            do_logs: RefCell::default(),
            spoe: RefCell::new(None),
            trace: None,
        }
    }

    pub(crate) fn var(&self, name: &str) -> Option<Sample<'static>> {
        match scope(name) {
            "sess" => self.session.borrow().vars.get(name),
            _ => self.own.borrow().get(name),
        }
    }

    pub(crate) fn spoe_disabled(&self, engine: &str) -> bool {
        self.spoe.borrow().as_ref().is_some_and(|s| s.is_disabled(engine))
    }

    pub(crate) fn spoe_total_ms(&self, engine: &str) -> u64 {
        self.spoe.borrow().as_ref().map_or(0, |s| s.total_ms(engine))
    }

    pub(crate) fn spoe_session_done(&self, engine: &str) -> bool {
        self.session
            .borrow()
            .spoe_done
            .as_ref()
            .is_some_and(|done| done.iter().any(|e| e == engine))
    }

    /// Gives the request its id, unless it has one.
    pub(crate) fn identify(&self, id: impl FnOnce() -> Vec<u8>) {
        self.id.get_or_init(id);
    }

    pub(crate) fn id(&self) -> Option<&[u8]> {
        self.id.get().map(Vec::as_slice)
    }

    /// Fills the slots of the request (or of the response) from its headers. Only once: what the
    /// server sent is not forgotten when we answer something else.
    pub(crate) fn capture(&self, response: bool, slots: &CaptureSlots, headers: &[Header<'_>]) {
        let mut captured = self.captured[usize::from(response)].borrow_mut();
        if captured.is_empty() {
            *captured = slots.fill(headers, response);
            *self.captured_len[usize::from(response)].borrow_mut() = slots.specs.iter().map(|s| s.len).collect();
        }
    }

    /// How many slots there are.
    pub(crate) fn captures(&self, response: bool) -> usize {
        self.captured[usize::from(response)].borrow().len()
    }

    pub(crate) fn captured(&self, response: bool, slot: usize) -> Option<Cow<'_, [u8]>> {
        self.captured[usize::from(response)].borrow().get(slot)?.clone().map(Cow::Owned)
    }

    /// What `set-log-level` said last.
    pub(crate) fn log_level(&self) -> Option<LogLevel> {
        self.log_level.get()
    }

    /// The last rule that ended a list.
    pub(crate) fn last_rule(&self) -> Option<Arc<Pos>> {
        self.last_rule.borrow().clone()
    }

    /// The wait of `who` (`file:line` of a rule, or a name) has failed the request.
    pub(crate) fn held_by(&self, who: String) {
        self.held_by.get_or_init(|| who);
    }

    pub(crate) fn holder(&self) -> Option<&str> {
        self.held_by.get().map(String::as_str)
    }

    /// The `do-log` calls kept so far, in order.
    pub(crate) fn do_logs(&self) -> Vec<DoLog> {
        self.do_logs.borrow().clone()
    }

    /// Keeps what an evaluation of rules has set: variables, captures, `do-log`, and the level of the log
    /// line.
    pub(crate) fn keep(&self, edits: &Edits) {
        // An evaluation that waited and went on has every call of its rule set again: they replace
        // the calls of that rule set, and do not add to them.
        let asked = edits.do_logs();
        if !asked.is_empty() {
            let mut kept = self.do_logs.borrow_mut();
            kept.retain(|(_, phase, _)| !asked.iter().any(|(_, p, _)| p == phase));
            kept.extend(asked.iter().cloned());
        }
        for (response, slot, value) in edits.captures() {
            let len = self.captured_len[usize::from(*response)].borrow().get(*slot).copied().unwrap_or(usize::MAX);
            if let Some(at) = self.captured[usize::from(*response)].borrow_mut().get_mut(*slot) {
                *at = Some(value[..value.len().min(len)].to_vec());
            }
        }
        self.log_level.set(edits.log_level().or(self.log_level.get()));
        if let Some(rule) = edits.last_rule() {
            *self.last_rule.borrow_mut() = Some(Arc::clone(rule));
        }
        for (name, value) in edits.vars() {
            match scope(name) {
                "req" => {}
                "sess" => self.session.borrow_mut().vars.put(name, value.cloned()),
                _ => {
                    let mut session = self.session.borrow_mut();
                    self.own.borrow_mut().put_in(Some(&mut session.vars), name, value.cloned());
                }
            }
        }
        if let Some(spoe) = edits.spoe() {
            if !spoe.disabled.is_empty() || !spoe.total_ms.is_empty() {
                self.spoe.borrow_mut().get_or_insert_with(Default::default).merge(spoe);
            }
            if !spoe.session_done.is_empty() {
                let mut session = self.session.borrow_mut();
                let list = session.spoe_done.get_or_insert_with(Vec::new);
                for eng in &spoe.session_done {
                    if !list.iter().any(|e| e == eng) {
                        list.push(eng.clone());
                    }
                }
            }
        }
    }
}

impl Drop for Txn {
    fn drop(&mut self) {
        self.session.borrow_mut().vars.forget(self.own.get_mut());
    }
}

fn scope(name: &str) -> &str {
    name.split('.').next().unwrap_or(name)
}
