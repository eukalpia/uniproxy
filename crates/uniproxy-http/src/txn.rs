//! What is kept of a request for later: its id, the captured fields, the stick-table entries it
//! tracks, the variables that rules set, and the level of its log line. It lasts from the first
//! rule on the request to its log line.

use std::borrow::Cow;
use std::cell::{Cell, OnceCell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use uniproxy_acl::sample::Sample;
use uniproxy_h1::Header;
use uniproxy_rules::{Edits, LogLevel, Phase, Pos, Vars};

use crate::client_conn::ClientConn;
use crate::service::HttpService;
use crate::site_opts::CaptureSlots;
use crate::stick::StickState;

/// The variables of a client connection (`sess.`), which its requests share.
pub(crate) type SessionVars = Rc<RefCell<Vars>>;

/// The state of one request.
pub(crate) struct Txn {
    pub stick: StickState,
    /// `txn.` and `res.`, and through it those of the process; those of the scope `req.` end with
    /// the rules on the request.
    own: RefCell<Vars>,
    log_level: Cell<Option<LogLevel>>,
    last_rule: RefCell<Option<Arc<Pos>>>,
    /// `unique_id`
    id: OnceCell<Vec<u8>>,
    /// The capture slots of the request, and those of the response.
    captured: [RefCell<Vec<Option<Vec<u8>>>>; 2],
    /// The declared length of each slot in `captured`: what a converter stores is cut to it.
    captured_len: [RefCell<Vec<usize>>; 2],
    session: SessionVars,
    /// The `do-log` calls of the rules, by the rule set that made them.
    do_logs: RefCell<Vec<(Option<String>, Phase)>>,
}

impl Txn {
    /// The state of a request on the connection `conn`.
    pub(crate) fn new(service: &Arc<HttpService>, conn: &ClientConn) -> Txn {
        Txn {
            stick: StickState::of_request(Arc::clone(&service.stick_tables), service.epoch, conn.stick.clone()),
            own: RefCell::default(),
            log_level: Cell::new(None),
            last_rule: RefCell::default(),
            id: OnceCell::new(),
            captured: Default::default(),
            captured_len: Default::default(),
            session: Rc::clone(&conn.vars),
            do_logs: RefCell::default(),
        }
    }

    pub(crate) fn var(&self, name: &str) -> Option<Sample<'static>> {
        match scope(name) {
            "sess" => self.session.borrow().get(name),
            _ => self.own.borrow().get(name),
        }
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

    /// The `do-log` calls kept so far, in order.
    pub(crate) fn do_logs(&self) -> Vec<(Option<String>, Phase)> {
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
            kept.retain(|(_, phase)| !asked.iter().any(|(_, p)| p == phase));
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
                "sess" => self.session.borrow_mut().put(name, value.cloned()),
                _ => {
                    let mut session = self.session.borrow_mut();
                    self.own.borrow_mut().put_in(Some(&mut *session), name, value.cloned());
                }
            }
        }
    }
}

impl Drop for Txn {
    fn drop(&mut self) {
        self.session.borrow_mut().forget(self.own.get_mut());
    }
}

fn scope(name: &str) -> &str {
    name.split('.').next().unwrap_or(name)
}
