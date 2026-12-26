//! `forward_auth`: the servers of another route are asked whether a request may go on (`auth_request`
//! of nginx, `forward_auth` of Caddy). The question is a GET without a body that carries the fields of
//! the request. A 2xx lets the request go on, with the fields of the answer that the operator has named;
//! any other answer is what the client gets. Without an answer the request does not go on.

use std::cell::Cell;
use std::rc::Rc;

use uniproxy_config::Config;
use uniproxy_config::model::AuthUse;
use uniproxy_core::pace::{Pace, Way};
use uniproxy_core::pipe::Patience;
use uniproxy_h1::{BodyKind, Header, Limits, Method, Request, Response, Version};
use uniproxy_route::Router;
use uniproxy_rt::{self as rt, AsyncStream, Leaving};
use uniproxy_rules::Edits;

use crate::access_log;
use crate::client_conn::ClientConn;
use crate::decide::Plan;
use crate::exchange::{self, Body, Exchange, Gone, Head, Inlined, Intake, Outlet};
use crate::head::{self, Outgoing, insert_header, method_bytes};
use crate::io::{BodyError, BodyLimits};
use crate::server_conn::ServerConn;
use crate::service::{RouteRt, Worker};

/// The fields that tell the service what it is asked about. What a client says there does not count.
const TOLD: [&str; 4] = ["x-forwarded-method", "x-forwarded-uri", "x-original-method", "x-original-url"];

/// The most of a refusal that is passed on: a page to log in, not a download.
const REFUSAL: usize = 1024 * 1024;
/// The most of the body of a good answer that is read, so that the connection can be used again.
const UNREAD: usize = 64 * 1024;

/// Who is asked about the requests of a route, and what is taken from the answer.
pub(crate) struct ForwardAuth {
    route: usize,
    uri: String,
    /// In lower case.
    copy: Vec<String>,
}

enum OfRoute {
    /// As the site that the request came to.
    Site,
    Off,
    Own(ForwardAuth),
}

/// The `forward_auth` of all sites and routes.
#[derive(Default)]
pub(crate) struct ForwardAuths {
    sites: Vec<Option<ForwardAuth>>,
    routes: Vec<OfRoute>,
}

impl ForwardAuths {
    /// `routes` are called `names`. Appends to `errors` what cannot be asked.
    pub(crate) fn compile(config: &Config, router: &Router, names: &[String], routes: &[RouteRt], errors: &mut Vec<String>) -> ForwardAuths {
        let mut own = |used: &AuthUse| {
            let AuthUse::On(auth) = used else { return None };
            let mut wrong = |what: String| errors.push(format!("{}:{}:{}: forward_auth: {what}", auth.route.file, auth.route.line, auth.route.col));
            let name = &auth.route.text;
            let Some(route) = names.iter().position(|n| n == name) else {
                wrong(format!("нет маршрута с именем \"{name}\""));
                return None;
            };
            let id = uniproxy_route::RouteId::from_index(route);
            let servers = router.route_config(id).action.proxy().is_some_and(|p| !p.backends.is_empty() && p.fastcgi.is_none());
            if !servers || routes[route].proxy().is_none() {
                wrong(format!("у маршрута \"{name}\" нет серверов HTTP, спросить некого"));
                return None;
            }
            Some(ForwardAuth { route, uri: auth.uri.clone(), copy: auth.copy_headers.clone() })
        };
        let sites = config.sites.iter().map(|s| own(&s.forward_auth)).collect();
        let of = router.route_ids().map(|id| match &router.route_config(id).forward_auth {
            AuthUse::Unset => OfRoute::Site,
            AuthUse::Off => OfRoute::Off,
            used => own(used).map_or(OfRoute::Off, OfRoute::Own),
        });
        let routes = of.collect();
        ForwardAuths { sites, routes }
    }

    /// The fields that only the service of `site` may write, for a route of which it is not asked. The
    /// application is mostly the same, and believes them there as well.
    pub(crate) fn not_asked(&self, site: usize, route: usize) -> Option<&[String]> {
        match self.routes.get(route)? {
            OfRoute::Site => None,
            OfRoute::Off | OfRoute::Own(_) => Some(&self.sites.get(site)?.as_ref()?.copy[..]).filter(|names| !names.is_empty()),
        }
    }

    /// Who is asked about a request that came to `site` and has the route `route`.
    pub(crate) fn of(&self, site: usize, route: usize) -> Option<&ForwardAuth> {
        match self.routes.get(route)? {
            OfRoute::Site => self.sites.get(site)?.as_ref(),
            OfRoute::Off => None,
            OfRoute::Own(auth) => Some(auth),
        }
    }
}

/// One question, with all that it takes to ask it.
pub(crate) struct Question {
    route: usize,
    site: usize,
    head: Vec<u8>,
    copy: Vec<String>,
    conn: Rc<ClientConn>,
    /// It carries credentials that the service takes for those of the connection (NTLM, Negotiate): no
    /// question about another client may go over that one.
    signs_in: bool,
}

/// What the service has said.
pub(crate) enum Said {
    /// The request goes on with `fields` in the place of all that are called `names`.
    Yes { names: Vec<String>, fields: Vec<(Vec<u8>, Vec<u8>)> },
    No(Refusal),
}

/// An answer for the client.
pub(crate) struct Refusal {
    pub status: u16,
    pub reason: Vec<u8>,
    pub fields: Vec<(Vec<u8>, Vec<u8>)>,
    pub body: Vec<u8>,
}

/// Whether a field called `name` is one of [`TOLD`] or of those that we write ourselves, to an
/// application that takes `_` for `-`.
fn is_ours(name: &[u8]) -> bool {
    let ours = |of: &str| name.len() == of.len() && name.iter().zip(of.bytes()).all(|(&a, b)| if a == b'_' { b == b'-' } else { a.eq_ignore_ascii_case(&b) });
    TOLD.into_iter().any(ours) || (name.contains(&b'_') && ["x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"].into_iter().any(ours))
}

/// Whether a field is about the body of the request, or asks for an answer that says nothing about it:
/// a part of one, or that it has not changed.
fn is_out_of_place(name: &[u8]) -> bool {
    let begins = |with: &[u8]| name.get(..with.len()).is_some_and(|n| n.eq_ignore_ascii_case(with));
    begins(b"content-") || begins(b"if-") || name.eq_ignore_ascii_case(b"range")
}

impl ForwardAuth {
    /// The question about `req`, which came to `site` for `host`, as the rules (`edits`) have left it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn question(&self, w: &Worker, conn: &Rc<ClientConn>, site: usize, req: &Request<'_, '_>, host: &[u8], edits: Option<&Edits>, trace: Option<crate::trace::Fields>) -> Question {
        let headers: Vec<Header<'_>> = req.headers.iter().filter(|h| !is_ours(h.name) && !is_out_of_place(h.name)).copied().collect();
        let asked = Request { method: Method::Get, target: self.uri.as_bytes(), version: Version::Http11, headers: &headers };
        let own = &w.svc.router.route_config(uniproxy_route::RouteId::from_index(self.route)).headers;
        let how = Outgoing { client: conn, retraced: trace.is_some(), host, body: BodyKind::None, upgrade: false, strip_expect: true, edits, set: &own.set, remove: &own.remove };
        let mut head = Vec::with_capacity(512);
        head::request_head(&asked, &how, &mut head);
        if let Some(fields) = trace {
            fields.write(&mut head);
        }
        // Byte for byte as the server will get it: what the service reads must be what the request asks for.
        let method = method_bytes(&req.method);
        let (_, uri) = head::split_target(req.target);
        let scheme: &[u8] = if conn.https() { b"https://" } else { b"http://" };
        for (name, value) in TOLD.into_iter().zip([method, &uri, method, &[scheme, host, &uri].concat()]) {
            insert_header(&mut head, name.as_bytes(), value);
        }
        let signs_in = headers.iter().any(|h| h.name.eq_ignore_ascii_case(b"authorization") && head::proves_connection(h.value));
        Question { route: self.route, site, head, copy: self.copy.clone(), conn: conn.clone(), signs_in }
    }
}

/// Asks the servers. `Err`: there is no answer, and the status to say so with.
pub(crate) async fn ask(w: &Rc<Worker>, question: Question) -> Result<Said, u16> {
    let Question { route, site, head, copy, conn, signs_in } = question;
    let began = rt::now();
    let mut ex = Exchange::new(head.len());
    let mut heard = Heard::default();
    let Some(plan) = Plan::of_question(&w.svc, (site, route), head, signs_in) else { return Err(502) };
    let from = exchange::From { peer: conn.peer, client: conn.as_client(), session: &conn.session, first: false, last_server: None };
    let mut never = Leaving::NEVER;
    exchange::run(&mut Nothing, &mut heard, plan, from, &mut never, w, &mut ex).await;
    ex.term = ex.fate.as_ref().map_or(ex.term, |fate| fate.end(ex.term));
    access_log::count_question(w, route, &ex, rt::now() - began);
    match heard {
        // There was none, and this is our own page about it.
        Heard { failed: true, .. } | Heard { answer: None, .. } => {
            rt::note!("forward_auth: {}: no answer ({}, {})", w.svc.route_names[route], ex.status, ex.term);
            Err(if matches!(ex.status, 503 | 504) { ex.status } else { 502 })
        }
        Heard { answer: Some(Refusal { status: 200..=299, fields, .. }), .. } => {
            let named = |(name, _): &(Vec<u8>, Vec<u8>)| copy.iter().any(|c| name.eq_ignore_ascii_case(c.as_bytes()));
            Ok(Said::Yes { fields: fields.into_iter().filter(named).collect(), names: copy })
        }
        Heard { whole: false, .. } => {
            rt::note!("forward_auth: {}: a refusal that was cut or is too large", w.svc.route_names[route]);
            Err(502)
        }
        Heard { answer: Some(refusal), .. } => Ok(Said::No(refusal)),
    }
}

/// The body of a question: there is none.
struct Nothing;

impl Intake for Nothing {
    fn check(&self, _: &Plan, _: &Limits) -> Result<(), u16> {
        Ok(())
    }

    fn inline_body(&mut self, _: BodyKind, _: usize, _: &mut Vec<u8>) -> Inlined {
        Inlined { sent: 0, whole: true }
    }

    async fn send_body<T: AsyncStream>(&mut self, _: &T, _: BodyKind, _: u64, _: &BodyLimits<'_>, _: &Cell<u64>) -> Result<(), BodyError> {
        Ok(())
    }
}

/// Keeps the answer.
#[derive(Default)]
struct Heard {
    answer: Option<Refusal>,
    /// The body is there to its end.
    whole: bool,
    /// The exchange has failed.
    failed: bool,
}

impl Outlet for Heard {
    async fn interim(&mut self, _: &Response<'_, '_>) -> Result<(), Gone> {
        Ok(())
    }

    fn start(&mut self, head: &Head<'_>) -> Result<(), ()> {
        let mut fields = Vec::new();
        // (Without the rules of the site, which the answer to the client gets later.)
        head::end_to_end(&head.resp, &[], false, |name, value| fields.push((name.to_vec(), value.to_vec())));
        self.answer = Some(Refusal { status: head.resp.status, reason: head.resp.reason.to_vec(), fields, body: Vec::new() });
        Ok(())
    }

    async fn relay(&mut self, body: Body<'_>) -> Result<(), BodyError> {
        let Some(answer) = &mut self.answer else { return Err(BodyError::Sink) };
        let good = matches!(answer.status, 200..=299);
        let (mut seen, most) = (0, if good { UNREAD } else { REFUSAL });
        let Body { source, buf, kind, limits, idle, .. } = body;
        exchange::read_body(source, buf, kind, limits, idle, &mut async |bytes: &[u8]| {
            seen += bytes.len();
            if seen > most {
                return Err(BodyError::TooLarge);
            }
            if !good {
                answer.body.extend_from_slice(bytes);
            }
            Ok(())
        })
        .await?;
        self.whole = true;
        Ok(())
    }

    async fn tunnel(&mut self, _: &ServerConn, _: &[u8], _: Patience, _: &Pace, _: &dyn Fn(Way, u64)) {}

    async fn answer(&mut self, _: Vec<u8>, _: bool, _: &Pace) -> Result<(), Gone> {
        self.failed = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_cannot_speak_for_the_proxy() {
        for name in ["X-Forwarded-Uri", "x_forwarded_uri", "X-Forwarded_Method", "x-original-url", "X_Original_URL", "x_forwarded_for", "X_Forwarded-Host"] {
            assert!(is_ours(name.as_bytes()), "{name}");
        }
        // These are dealt with where every request is.
        for name in ["x-forwarded-for", "x-forwarded-user", "cookie", "x-original-urls"] {
            assert!(!is_ours(name.as_bytes()), "{name}");
        }
    }

    #[test]
    fn what_would_change_the_answer_is_not_asked() {
        for name in ["Range", "If-None-Match", "if-modified-since", "Content-Type", "content-encoding"] {
            assert!(is_out_of_place(name.as_bytes()), "{name}");
        }
        for name in ["accept", "cookie", "authorization", "ranges", "iframe"] {
            assert!(!is_out_of_place(name.as_bytes()), "{name}");
        }
    }
}
