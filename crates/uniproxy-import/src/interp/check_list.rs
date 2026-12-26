//! The rules of a check's list, in the order they were written. HAProxy keeps them in one ruleset
//! (tcpcheck.c) and checks each HTTP rule when it is added (`tcpcheck_add_http_rule`); the same
//! checks are made here. The connections are cut from the list later, see routes/health_chain.rs.

use super::check_more::CheckExtra;
use uniproxy_config::model::{HttpBody, HttpRule, LinkConnect, TcpStep, VarAction};

/// One rule of a list: `http-check` (`http`) or `tcp-check`, with the line it was written on.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub line: usize,
    pub http: bool,
    pub kind: RuleKind,
}

#[derive(Debug, Clone, PartialEq)]
pub enum RuleKind {
    /// `connect` (a bare one or with options), and its `ssl`/`default` parts; the `Option` is the
    /// `proto` of an HTTP connect (`h2` or `h1`).
    Connect(LinkConnect, Option<bool>),
    /// `send`. `implicit` is the request of `option httpchk`, which an explicit send may still
    /// replace.
    Send { req: Request, implicit: bool },
    Expect(HttpRule),
    /// `set-var`, `set-var-fmt`, `unset-var`, in either list.
    Var(VarAction),
    /// `send`, `expect` and the other steps of a `tcp-check` list.
    Tcp(TcpStep),
}

/// The request of an HTTP send. Each field is what the rule set: a `None` keeps what was there.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Request {
    pub method: Option<String>,
    pub uri: Option<String>,
    pub uri_fmt: Option<String>,
    pub headers: Vec<(String, String)>,
    pub host: Option<String>,
    pub body: Option<HttpBody>,
    /// `ver`: the HTTP version of the request line, `HTTP/1.0` or `HTTP/1.1`.
    pub version: Option<String>,
    /// For the reason, when it cannot be sent.
    pub comment: Option<String>,
}

/// What a rule may be after: the kinds of HTTP rules, in tcpcheck_add_http_rule's words.
#[derive(Clone, Copy)]
enum Want {
    Connect,
    Send,
    Expect,
}

impl Item {
    /// A real rule of an HTTP list is a connect, a send or an expect; comments and `set-var` are
    /// not, and neither are the rules of the other kind.
    fn is_real(&self, http: bool) -> bool {
        self.http == http
            && match &self.kind {
                RuleKind::Connect(..) => true,
                RuleKind::Send { .. } | RuleKind::Expect(_) => http,
                RuleKind::Tcp(_) => !http,
                RuleKind::Var(_) => false,
            }
    }
}

impl CheckExtra {
    /// Adds a rule that the user wrote, and tells what HAProxy would refuse in it.
    pub(super) fn add(&mut self, item: Item) -> Result<(), String> {
        let explicit_send = matches!(item.kind, RuleKind::Send { implicit: false, .. });
        if matches!(item.kind, RuleKind::Connect(..)) {
            self.first_step_is_connect(item.http)?;
            if item.http {
                self.check_last(true, Want::Connect)?;
            }
        } else if explicit_send {
            self.check_last(true, Want::Send)?;
        } else if matches!(item.kind, RuleKind::Expect(_)) {
            self.check_last(true, Want::Expect)?;
        }
        if explicit_send {
            self.add_send(item);
        } else {
            self.rules.push(item);
        }
        Ok(())
    }

    /// `option httpchk`: its request is the first send of the list, in front of the other rules,
    /// unless the first send is already there, which it then overwrites or replaces.
    pub(super) fn add_implicit(&mut self, req: Request, line: usize) {
        let mut at = first_real(&self.rules, true);
        if let Some(i) = at.filter(|&i| matches!(self.rules[i].kind, RuleKind::Connect(..))) {
            at = next_real(&self.rules, i, true);
        }
        if let Some(i) = at.filter(|&i| matches!(self.rules[i].kind, RuleKind::Send { implicit: false, .. })) {
            if let RuleKind::Send { req: explicit, .. } = &mut self.rules[i].kind {
                overwrite(explicit, &req);
            }
            return;
        }
        if let Some(i) = at.filter(|&i| matches!(self.rules[i].kind, RuleKind::Send { implicit: true, .. })) {
            self.rules.remove(i);
        }
        self.rules.insert(0, Item { line, http: true, kind: RuleKind::Send { req, implicit: true } });
    }

    /// Without `option httpchk` there is no request of its own.
    pub(super) fn drop_implicit(&mut self) {
        self.rules.retain(|i| !matches!(i.kind, RuleKind::Send { implicit: true, .. }));
    }

    /// An explicit send takes the implicit one that is the first send of the list: it overwrites
    /// its fields and moves to the end, as HAProxy does.
    fn add_send(&mut self, item: Item) {
        let implicit = first_real(&self.rules, true).filter(|&i| matches!(self.rules[i].kind, RuleKind::Send { implicit: true, .. }));
        let Some(i) = implicit else {
            self.rules.push(item);
            return;
        };
        let mut merged = self.rules.remove(i);
        if let (RuleKind::Send { req: old, implicit }, RuleKind::Send { req: new, .. }) = (&mut merged.kind, &item.kind) {
            overwrite(old, new);
            *implicit = false;
        }
        merged.line = item.line;
        self.rules.push(merged);
    }

    /// The first step of a list is a connect, optionally preceded by `set-var`, comments and the
    /// implicit send (parse_tcpcheck_connect).
    fn first_step_is_connect(&self, http: bool) -> Result<(), String> {
        for item in self.rules.iter().filter(|i| i.http == http) {
            match &item.kind {
                RuleKind::Connect(..) => return Ok(()),
                RuleKind::Var(_) | RuleKind::Send { implicit: true, .. } => {}
                _ => {
                    return Err("first step MUST also be a 'connect', optionally preceded by a 'set-var', an 'unset-var' or a 'comment', when there is a 'connect' step in the tcp-check ruleset".into());
                }
            }
        }
        Ok(())
    }

    /// The HTTP rules that tcpcheck_add_http_rule checks against the last real rule.
    fn check_last(&self, http: bool, want: Want) -> Result<(), String> {
        let Some(last) = last_real(&self.rules, http) else { return Ok(()) };
        if matches!(last.kind, RuleKind::Send { implicit: true, .. }) {
            return Ok(());
        }
        let ok = match want {
            Want::Send => matches!(last.kind, RuleKind::Connect(..)),
            Want::Expect => matches!(last.kind, RuleKind::Send { .. } | RuleKind::Expect(_)),
            Want::Connect => matches!(last.kind, RuleKind::Expect(_)),
        };
        match (ok, want) {
            (true, _) => Ok(()),
            (false, Want::Send) => Err("unable to add http-check send rule (missing connect rule).".into()),
            (false, Want::Expect) => Err("unable to add http-check expect rule (missing send rule).".into()),
            (false, Want::Connect) => Err("unable to add http-check connect rule (missing expect rule).".into()),
        }
    }
}

/// The index of the first real rule of a list.
pub fn first_real(rules: &[Item], http: bool) -> Option<usize> {
    rules.iter().position(|i| i.is_real(http))
}

/// The index of the real rule after `at`.
pub fn next_real(rules: &[Item], at: usize, http: bool) -> Option<usize> {
    rules.iter().enumerate().skip(at + 1).find(|(_, i)| i.is_real(http)).map(|(i, _)| i)
}

fn last_real(rules: &[Item], http: bool) -> Option<&Item> {
    rules.iter().rev().find(|i| i.is_real(http))
}

/// tcpcheck_overwrite_send_http_rule: what `new` sets replaces what `old` has; a URI and a
/// log-format URI replace each other, and so do a body and a log-format body.
fn overwrite(old: &mut Request, new: &Request) {
    if new.method.is_some() {
        old.method = new.method.clone();
    }
    if new.comment.is_some() {
        old.comment = new.comment.clone();
    }
    if new.version.is_some() {
        old.version = new.version.clone();
    }
    if new.uri.is_some() {
        old.uri = new.uri.clone();
        old.uri_fmt = None;
    }
    if new.uri_fmt.is_some() {
        old.uri_fmt = new.uri_fmt.clone();
        old.uri = None;
    }
    if !new.headers.is_empty() || new.host.is_some() {
        old.headers = new.headers.clone();
        old.host = new.host.clone();
    }
    if new.body.is_some() {
        old.body = new.body.clone();
    }
}
