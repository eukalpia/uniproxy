//! What the rules of a request leave for later: the stick-table entries it tracks, the
//! variables they set, and the level of its log line. It lasts from the first rule on the request to its log line.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::{Arc, PoisonError, RwLock};

use uniproxy_acl::sample::Sample;
use uniproxy_rules::{Edits, LogLevel};

use crate::service::HttpService;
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
    session: SessionVars,
    service: Arc<HttpService>,
}

impl Txn {
    pub(crate) fn new(service: &Arc<HttpService>, session: &SessionVars) -> Txn {
        Txn {
            stick: StickState::new(Arc::clone(&service.stick_tables), service.epoch),
            own: RefCell::default(),
            log_level: Cell::new(None),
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

    /// What `set-log-level` said last.
    pub(crate) fn log_level(&self) -> Option<LogLevel> {
        self.log_level.get()
    }

    /// Keeps what an evaluation of rules has set: variables, and the level of the log line.
    pub(crate) fn keep(&self, edits: &Edits) {
        self.log_level.set(edits.log_level().or(self.log_level.get()));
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
