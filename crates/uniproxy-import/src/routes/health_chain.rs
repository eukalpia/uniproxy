//! The connections of a check, cut from its list of rules (`health.then` and the check's own
//! connection). The list is finished as HAProxy finishes an HTTP ruleset (check_tcpcheck_ruleset):
//! the implicit send goes after the first connect, and the first step is a connect.

use crate::interp::{Ctx, Item, Request, RuleKind, first_real, next_real};
use uniproxy_config::model::{HttpRule, LinkConnect, TcpStep, VarAction};

/// One connection of a check and what it does on that connection.
pub(super) struct Link {
    pub connect: LinkConnect,
    /// `proto h2` (true) or `proto h1` (false) of an HTTP connect.
    pub h2: Option<bool>,
    pub line: usize,
    pub request: Option<Request>,
    pub expects: Vec<HttpRule>,
    /// The variables set before the request, in order.
    pub vars: Vec<VarAction>,
    /// The steps of a TCP connection, in order.
    pub steps: Vec<TcpStep>,
}

impl Link {
    fn new(connect: &LinkConnect, h2: Option<bool>, line: usize) -> Link {
        Link { connect: connect.clone(), h2, line, request: None, expects: Vec::new(), vars: Vec::new(), steps: Vec::new() }
    }
}

/// The implicit connect, the check's own parameters, in front of a list that has no connect.
fn implicit(http: bool) -> Item {
    Item { line: 0, http, kind: RuleKind::Connect(LinkConnect { default: true, ..LinkConnect::default() }, None) }
}

/// The connections of an HTTP list.
pub(super) fn http(rules: &[Item], cx: &mut Ctx<'_>) -> Vec<Link> {
    let mut list: Vec<Item> = rules.iter().filter(|i| i.http).cloned().collect();
    let moved = first_real(&list, true)
        .filter(|&i| matches!(list[i].kind, RuleKind::Send { implicit: true, .. }))
        .and_then(|i| next_real(&list, i, true).map(|j| (i, j)))
        .filter(|&(_, j)| matches!(list[j].kind, RuleKind::Connect(..)));
    if let Some((i, j)) = moved {
        let item = list.remove(i);
        list.insert(j, item);
    }
    // A request that the list ends with gets `expect status 200-399` in HAProxy. That is the
    // empty expect list of a check here, so nothing is added.
    if !first_real(&list, true).is_some_and(|i| matches!(list[i].kind, RuleKind::Connect(..))) {
        list.insert(0, implicit(true));
    }
    let mut links: Vec<Link> = Vec::new();
    let mut pending: Vec<(VarAction, usize)> = Vec::new();
    for item in &list {
        match &item.kind {
            RuleKind::Connect(c, h2) => links.push(Link::new(c, *h2, item.line)),
            RuleKind::Send { req, .. } => {
                let Some(link) = links.last_mut() else { continue };
                if link.request.is_some() {
                    cx.diags.error(item.line, "two http-check sends on one connection are not converted");
                    continue;
                }
                link.request = Some(req.clone());
                link.vars = pending.drain(..).map(|(a, _)| a).collect();
            }
            RuleKind::Expect(rule) => match links.last_mut().filter(|l| l.request.is_some()) {
                Some(link) => link.expects.push(rule.clone()),
                None => cx.diags.error(item.line, "http-check expect without http-check send is not converted"),
            },
            RuleKind::Var(action) => {
                // Set after the request and before its expects: HAProxy reads it there, UniProxy
                // only sets variables before a request.
                if links.last().is_some_and(|l| l.request.is_some() && l.expects.is_empty()) {
                    cx.diags.error(item.line, "set-var после send или expect не переносится: UniProxy задаёт переменные до запроса");
                } else {
                    pending.push((action.clone(), item.line));
                }
            }
            RuleKind::Tcp(_) => {}
        }
    }
    if let Some((_, line)) = pending.first() {
        cx.diags.warn(*line, "set-var after the last expect has no effect: no request follows it");
    }
    links
}

/// The connections of a TCP list.
pub(super) fn tcp(rules: &[Item]) -> Vec<Link> {
    let mut list: Vec<Item> = rules.iter().filter(|i| !i.http).cloned().collect();
    if !first_real(&list, false).is_some_and(|i| matches!(list[i].kind, RuleKind::Connect(..))) {
        list.insert(0, implicit(false));
    }
    let mut links: Vec<Link> = Vec::new();
    // Variables before the first connect go to the first connection, before its steps.
    let mut before: Vec<TcpStep> = Vec::new();
    for item in &list {
        match &item.kind {
            RuleKind::Connect(c, h2) => {
                let mut link = Link::new(c, *h2, item.line);
                link.steps = std::mem::take(&mut before);
                links.push(link);
            }
            RuleKind::Tcp(step) => match links.last_mut() {
                Some(link) => link.steps.push(step.clone()),
                None => before.push(step.clone()),
            },
            RuleKind::Var(action) => match links.last_mut() {
                Some(link) => link.steps.push(TcpStep::Var(action.clone())),
                None => before.push(TcpStep::Var(action.clone())),
            },
            RuleKind::Send { .. } | RuleKind::Expect(_) => {}
        }
    }
    links
}
