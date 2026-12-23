//! What is kept of a request for later: its id, the captured fields, the stick-table entries it
//! tracks, the variables that rules set, and the level of its log line. It lasts from the first
//! rule on the request to its log line.

use std::borrow::Cow;
use std::cell::{Cell, OnceCell, RefCell};
use std::rc::Rc;
use std::sync::{Arc, PoisonError, RwLock};

use uniproxy_acl::sample::Sample;
use uniproxy_h1::Header;
use uniproxy_rules::{Edits, LogLevel, Pos};

use crate::service::HttpService;
use crate::site_opts::CaptureSlots;
use crate::stick::StickState;

/// Variables by their full names (`txn.id`). There are never more than the rules name.
#[derive(Clone, Debug, Default)]
pub(crate) struct Vars(Vec<(String, Sample<'static>)>);

impl Vars {
    fn get(&self, name: &str) -> Option<Sample<'static>> {
        self.0.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone())
    }

    /// Sets a variable, or removes it.
    fn put(&mut self, name: &str, value: Option<&Sample<'static>>) {
        let at = self.0.iter().position(|(n, _)| n == name);
        match (at, value) {
            (Some(i), Some(v)) => self.0[i].1 = v.clone(),
            (Some(i), None) => {
                self.0.swap_remove(i);
            }
            (None, Some(v)) => self.0.push((name.to_owned(), v.clone())),
            (None, None) => {}
        }
    }
}

/// The variables of a client connection (`sess.`), which its requests share.
pub(crate) type SessionVars = Rc<RefCell<Vars>>;

/// The variables of the process (`proc.`).
pub(crate) type ProcessVars = RwLock<Vars>;

/// The state of one request.
pub(crate) struct Txn {
    pub stick: StickState,
    /// `txn.` and `res.`; those of the scope `req.` end with the rules on the request.
    own: RefCell<Vars>,
    log_level: Cell<Option<LogLevel>>,
    last_rule: RefCell<Option<Arc<Pos>>>,
    /// `unique_id`
    id: OnceCell<Vec<u8>>,
    /// The capture slots of the request, and those of the response.
    captured: [RefCell<Vec<Option<Vec<u8>>>>; 2],
    session: SessionVars,
    service: Arc<HttpService>,
}

impl Txn {
    pub(crate) fn new(service: &Arc<HttpService>, session: &SessionVars) -> Txn {
        Txn {
            stick: StickState::new(Arc::clone(&service.stick_tables), service.epoch),
            own: RefCell::default(),
            log_level: Cell::new(None),
            last_rule: RefCell::default(),
            id: OnceCell::new(),
            captured: Default::default(),
            session: Rc::clone(session),
            service: Arc::clone(service),
        }
    }

    pub(crate) fn var(&self, name: &str) -> Option<Sample<'static>> {
        match scope(name) {
            "sess" => self.session.borrow().get(name),
            "proc" => self.service.process_vars.read().unwrap_or_else(PoisonError::into_inner).get(name),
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
            *captured = slots.fill(headers);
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

    /// Keeps what an evaluation of rules has set: variables, captures, and the level of the log
    /// line.
    pub(crate) fn keep(&self, edits: &Edits) {
        for (response, slot, value) in edits.captures() {
            if let Some(at) = self.captured[usize::from(*response)].borrow_mut().get_mut(*slot) {
                *at = Some(value.clone());
            }
        }
        self.log_level.set(edits.log_level().or(self.log_level.get()));
        if let Some(rule) = edits.last_rule() {
            *self.last_rule.borrow_mut() = Some(Arc::clone(rule));
        }
        for (name, value) in edits.vars() {
            match scope(name) {
                "req" => {}
                "sess" => self.session.borrow_mut().put(name, value),
                "proc" => self.service.process_vars.write().unwrap_or_else(PoisonError::into_inner).put(name, value),
                _ => self.own.borrow_mut().put(name, value),
            }
        }
    }
}

fn scope(name: &str) -> &str {
    name.split('.').next().unwrap_or(name)
}
