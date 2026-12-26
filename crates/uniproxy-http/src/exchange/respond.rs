//! From a server's response to the client's: rules, compression, cookies, the cache, and
//! whether both connections can be used again.

use std::cell::Cell;
use std::pin::pin;
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_config::model::HeaderRules;
use uniproxy_core::lb::Lease;
use uniproxy_core::pace::{Pace, Way};
use uniproxy_h1::{BodyKind, Header, Limits, Method, Response, Status, Version, connection_tokens, parse_response, response_body};
use uniproxy_route::RouteId;
use uniproxy_rt::{self as rt, AsyncStream as _, Parting, note};
use uniproxy_rules::logfmt::RuleInfo;
use uniproxy_rules::{Bandwidth, LogFmt, Suspend, TimeoutKind, Verdict};

use super::live;
use super::acquire::Acquired;
use super::ahead::Ahead;
use super::checkcache;
use super::opened::{Opened, Raw, State};
use super::recode::{Bounds, Change, Recoder};
use super::whose::{is_for_early_data, is_for_one};
use super::{Answer, Body, Caller, Coding, Exchange, Fail, From, Head, Outlet, Owned, Source, compress};
use uniproxy_core::greeting::session_of;

use crate::bad_message;
use crate::ctx::{BackendView, ResCtx};
use crate::decide::{Plan, takes_up, unix_now, unix_now32};
use crate::fields::Room;
use crate::head::{self, Digits};
use crate::io::{BodyError, Idle};
use crate::reply::{self, Pages};
use crate::server_conn::ServerConn;
use crate::service::ProxyRoute;

pub(super) fn borrowed(list: &[(Vec<u8>, Vec<u8>)]) -> Vec<Header<'_>> {
    list.iter().map(|(n, v)| Header { name: n, value: v }).collect()
}

const BAD: Fail = Fail::Answer(502, "SH");

/// A server's response, up to its head.
pub(super) struct Answered<'a> {
    pub conn: &'a Acquired,
    pub from: &'a From<'a>,
    /// Holds the head and whatever followed it.
    pub buf: Option<Buf>,
    pub head_len: usize,
    pub asked: Asked,
    pub idle: Idle<'a>,
    pub pace: &'a Pace,
}

/// How much of the request had gone to the server when it answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Asked {
    Whole,
    /// The body is still on its way.
    Partly,
    /// The client waits for a `100 Continue` before its body, and the server decided without.
    HeadOnly,
}

/// How passing on a response ended.
pub(super) struct Passed {
    /// The client connection can take another request.
    pub client_open: bool,
    /// The server connection can take another request.
    pub server_clean: bool,
    /// What the client still sends belongs to no one.
    pub cut_request: bool,
    /// The client has got nothing yet: the answer is for the cache first.
    pub kept: Option<Kept>,
}

/// An answer that the client gets from the cache, like everybody else who waits for it.
pub(super) enum Kept {
    /// It is to be stored, and its body still to be read.
    Stores(Box<Storing>),
    /// These fields say that the old one is still good.
    Renews(Owned, Box<uniproxy_cache::StoreTicket>, Option<uniproxy_cache::Lead>),
    /// It is a piece that cannot be stored, and not what the client has asked for.
    Useless,
}

/// The body of an answer for the cache.
pub(super) struct Storing {
    pub writer: uniproxy_cache::Writer,
    pub watch: uniproxy_cache::Watch,
    /// How it is framed when it comes out of `opened` or `recoder`, if there are those.
    pub kind: BodyKind,
    pub opened: Option<State>,
    pub recoder: Option<Recoder>,
    pub coding: Option<Coding>,
    /// What of it is here.
    pub buf: Option<Buf>,
    pub limits: Limits,
    /// The longest silence of the server.
    pub silence: Duration,
    /// What the rules allow the client.
    pub client: Option<Duration>,
    /// The connection can take another request after this one.
    pub reusable: bool,
}

impl Passed {
    /// The client has got its answer. `server_clean` and `cut_request` as below.
    fn on(client_open: bool, server_clean: bool, cut_request: bool) -> Passed {
        Passed { client_open, server_clean, cut_request, kept: None }
    }
}

/// Passes `answered` on to the client.
pub(super) async fn respond<O: Outlet>(
    to: &mut Caller<'_, O>,
    plan: &mut Plan,
    route: &ProxyRoute,
    answered: Answered<'_>,
    pages: Pages<'_>,
    ex: &mut Exchange,
) -> Result<Passed, Fail> {
    let w = pages.w;
    let Caller { out, watch } = to;
    let Answered { conn: Acquired { server, lease, reused, .. }, from, mut buf, head_len, asked, idle, pace } = answered;
    let session = from.session;
    let limits = Limits { max_head_bytes: w.svc.opts.max_response_head, ..w.svc.limits };
    let bytes = &buf.as_ref().expect("buffer").as_slice()[..head_len];
    let mut fields = Room::within(bytes, &limits);
    let refused = |e| {
        bad_message::response(w, pages.route, (from.peer, lease.server().name()), bytes, &limits, e);
        BAD
    };
    let resp = match parse_response(bytes, &limits, fields.get()) {
        Ok(Status::Complete { value, .. }) => value,
        Ok(Status::Partial) => return Err(BAD),
        Err(e) => return Err(refused(e)),
    };
    let (renews, is_piece) = (plan.renews && resp.status == 304, plan.in_pieces && resp.status == 206);
    if let Some(ticket) = &mut plan.cache_ticket {
        ticket.comes_as(resp.headers.iter().map(|h| (h.name, h.value)));
    }
    let kind = response_body(&resp, if plan.server_head { &Method::Head } else { &Method::Get }).map_err(refused)?;
    // Whether the server may mean another place by the end of its response than we do: any
    // Content-Length alongside chunked encoding is ambiguous (RFC 9112 6.3), and a non-zero
    // Content-Length on 204 contradicts the bodyless status, as any Transfer-Encoding does (6.1).
    let mut lengths = resp.headers.iter().filter(|h| h.name.eq_ignore_ascii_case(b"content-length"));
    let doubtful = match kind {
        BodyKind::Chunked => lengths.next().is_some(),
        _ if resp.status == 204 => {
            lengths.any(|h| h.value.is_empty() || !h.value.iter().all(|&b| b == b'0')) || resp.headers.iter().any(|h| h.name.eq_ignore_ascii_case(b"transfer-encoding"))
        }
        _ => false,
    };
    let upgrade = resp.status == 101;
    if upgrade && !plan.upgrade_info.as_deref().is_some_and(|asked| takes_up(asked, resp.headers)) {
        return Err(BAD);
    }
    w.sizes[plan.route].learn(head_len, kind);
    ex.status = resp.status;
    ex.answer = Some(Answer { status: resp.status, version: version_of(server, &resp) });
    if let Some(back) = &mut ex.back {
        back.usage = server.usage();
    }
    lease.server().passive().report_response(Some(resp.status));
    let asks = asks_for_the_connection(&resp);
    if asks.is_some() {
        session.pin_last_server();
    }
    // (Over HTTP/2 the connection of such a request has nobody else on it, and ends with it.)
    if !server.is_http2() {
        if plan.proves_connection {
            server.transport().keep_for(from.owner(asks == Some(true)));
        } else if asks.is_some()
            && let owner @ Some(_) = from.owner(false)
        {
            server.transport().keep_for(owner);
        }
    }
    if let Some(txn) = &plan.txn {
        txn.stick.answered(resp.status);
        txn.capture(true, &w.svc.site_ext[plan.site].captures[1], resp.headers);
    }
    stick_stores(&pages, plan, &resp, server, lease, *reused, ex);
    let named = connection_tokens(resp.headers);
    let server_close = named.close || resp.version == Version::Http10;
    let hides_cache = named.others && plan.cache_ticket.is_some() && head::hides_from_caches(resp.headers);
    let stripped_fields = if named.others && !upgrade { head::strip_server_connection_fields(resp.headers) } else { None };
    let resp = match &stripped_fields {
        Some(fields) => Response { headers: fields, ..resp },
        None => resp,
    };
    let cut_request = match asked {
        Asked::Whole => false,
        Asked::Partly => server_close,
        Asked::HeadOnly => true,
    };
    // The client asked with HEAD, or the server was asked with HEAD on its behalf: the body
    // the server sends is not (exactly) what the client gets.
    let shown_kind = match (plan.client_head, plan.server_head) {
        (true, _) => BodyKind::None,
        (false, true) if kind == BodyKind::None => BodyKind::Length(0),
        (false, _) => kind,
    };

    // The rules, the cache and the client get a body that is opened.
    let opened = if upgrade { Ok(None) } else { compress::opened_response(&w.svc, route, &resp, kind, plan.client_head || plan.server_head) };
    let Ok(opened) = opened else {
        note!("server {}: a coding that is not one of `decompress`, the response is blocked", lease.server().name());
        return Err(Fail::Answer(502, "PH"));
    };
    let (recoder, opened_fields) = opened.unzip();
    let opened_fields = opened_fields.as_deref().map(borrowed);
    let resp = match &opened_fields {
        Some(fields) => Response { headers: fields, ..resp },
        None => resp,
    };
    // Then a page is put together. What is put into it is no command, whatever it says.
    let composed = match (&route.ssi, &plan.ssi) {
        (Some(ssi), Some(host)) if !upgrade => ssi.compose(&resp, kind, plan.client_head || plan.server_head, (w, host)).map_err(|status| Fail::Answer(status, "PR"))?,
        _ => None,
    };
    let (composed_fields, composer) = composed.map_or((None, None), |c| (Some(c.headers), c.composer));
    let composed_fields = composed_fields.as_deref().map(borrowed);
    let resp = match &composed_fields {
        Some(fields) => Response { headers: fields, ..resp },
        None => resp,
    };
    let kept = || Recoder::new(kind, Change::Keep, Bounds::default(), w.svc.limits);
    let recoder = match composer {
        Some(composer) => Some(recoder.unwrap_or_else(kept).composing(composer)),
        None => recoder,
    };
    // So does everybody with its texts replaced.
    let retold = match &route.replace {
        Some(replace) if !upgrade => {
            let value = |format: &LogFmt| rendered(format, &pages, &resp, Some((server, lease, *reused)), ex);
            replace.retell(&resp, kind, plan.client_head || plan.server_head, value)
        }
        _ => None,
    };
    let (retold_fields, replacer, is_personal) = retold.map_or((None, None, false), |r| (Some(r.headers), r.replacer, r.is_for_one));
    let retold_fields = retold_fields.as_deref().map(borrowed);
    let resp = match &retold_fields {
        Some(fields) => Response { headers: fields, ..resp },
        None => resp,
    };
    let recoder = match replacer {
        Some(replacer) => Some(recoder.unwrap_or_else(kept).with(replacer, is_personal)),
        None => recoder,
    };
    // A client of HTTP/1.0 gets the bytes without chunks, up to the end of the connection.
    let recoder = match plan.chunks || upgrade {
        true => recoder,
        false => {
            let of_chunks = || (kind == BodyKind::Chunked).then(kept);
            recoder.or_else(of_chunks).map(Recoder::bare)
        }
    };
    let shown_kind = recoder.as_ref().filter(|_| shown_kind != BodyKind::None).map_or(shown_kind, Recoder::gives);
    let mut is_personal = is_for_early_data(resp.status) || is_for_one(false, recoder.as_ref());

    // (A copy of what has come behind the head: `resp` lies in the buffer.)
    let sees_body = w.svc.site_ext[plan.site].rules_see_response && !upgrade && shown_kind != BodyKind::None;
    let mut recoder = recoder;
    let mut ahead = match sees_body {
        true => Some(Box::new(Ahead::new(server, &buf.as_ref().expect("buffer").as_slice()[head_len..], kind, recoder.take(), limits))),
        false => None,
    };

    // A 101 belongs to the upgrade: nothing below touches it.
    let ruled = if upgrade { Ruled::default() } else { response_rules(&pages, &resp, Some((server, lease, *reused)), ahead.as_deref_mut(), plan, ex).await };
    pace.follow(&ruled.bandwidth);
    let edited = match ruled.edited {
        Some(Edited::Reply(bytes)) => {
            // The server's response is discarded together with its connection.
            let cut_request = asked != Asked::Whole;
            let open = out.answer(bytes, plan.client_head, pace).await.is_ok() && !plan.client_close && !cut_request;
            return Ok(Passed::on(open, false, cut_request));
        }
        Some(Edited::Part(how)) => {
            session.part(how);
            ex.parted();
            return Ok(Passed::on(false, false, cut_request));
        }
        Some(Edited::Head { status, reason, headers }) => Some((status, reason, headers)),
        Some(Edited::Fail(fail)) => return Err(fail),
        None => None,
    };
    let edited_fields;
    let mut resp = match &edited {
        None => resp,
        Some((status, reason, headers)) => {
            edited_fields = headers.as_deref().map(borrowed);
            Response { status: *status, reason, headers: edited_fields.as_deref().unwrap_or(resp.headers), ..resp }
        }
    };
    // With the status a rule changes whether there is a body.
    let mut shown_kind = if upgrade { shown_kind } else { kind_after(resp.status, shown_kind, plan.client_head) };
    let mut muted = shown_kind == BodyKind::None && kind != BodyKind::None;
    ex.status = resp.status;
    // (A 304 that renews what is stored for all tells no client of a server: the first one gets what is stored, like the
    // others.)
    let with_cookie = match route.cookie.as_deref().filter(|_| !(upgrade || renews || plan.persistence.ignored)) {
        Some(cookie) => {
            let id = lease.server().cookie_id();
            let (fields, letter) = cookie.respond(plan.persistence.cookie.as_ref(), id.as_deref().unwrap_or_default(), unix_now32(), resp.headers, plan.post);
            ex.cookies[1] = letter;
            fields
        }
        None => None,
    };
    let with_cookie = with_cookie.as_deref().map(borrowed);
    if let Some(f) = &with_cookie {
        resp.headers = f;
    }

    if !upgrade && route.checkcache && checkcache::blocks(plan.safe, resp.status, resp.headers) {
        note!("server {}: a cookie that a cache could keep, the response is blocked", lease.server().name());
        return Err(Fail::Answer(502, "PH"));
    }

    let coded = match (&route.compress, &plan.compress) {
        (Some(policy), Some(req)) if !upgrade && shown_kind != BodyKind::None => {
            compress::compression(&w.svc, policy, req, &resp, shown_kind)
        }
        _ => None,
    };
    let varies = !upgrade && (coded.is_some() || route.compress.as_ref().is_some_and(|policy| compress::may_compress(policy, &resp)));
    let (mut coding, coded_fields) = match coded {
        Some((c, fields)) => (Some(c), Some(fields)),
        None => (None, None),
    };
    ex.coding = coding.as_ref().map(|c| c.token());
    let coded_fields = coded_fields.as_deref().map(borrowed);
    if let Some(f) = &coded_fields {
        resp.headers = f;
    }

    let id = RouteId::from_index(plan.route);
    let router = &w.svc.router;
    let shown = Head {
        resp,
        rules: [&router.sites()[plan.site].response_headers, &router.route_config(id).response_headers],
        body: if coding.is_some() { BodyKind::Chunked } else { shown_kind },
        keep_length: keep_length(&resp, shown_kind, plan.server_head && !plan.client_head),
        close: plan.client_close || cut_request || (shown_kind == BodyKind::UntilClose && coding.is_none()) || session.stops(w.svc.opts.close_spread),
        upgrade,
        alt_svc: if upgrade { None } else { plan.alt_svc.then_some(w.svc.alt_svc.as_deref()).flatten() },
        varies,
        goes_on: kind == BodyKind::Length(0) && shown_kind == kind && coding.is_none() && server.goes_on(),
    };
    let close_client = shown.close;
    // What is for one client is not stored. Nor is an answer that nobody can tell from a cut one, or whose head does
    // not say to the end what a cache may do.
    is_personal |= is_for_one(with_cookie.is_some(), None);
    let is_whole = kind != BodyKind::UntilClose && !server.ends_unsaid() && !hides_cache;
    // (The key says which server a rule has chosen. After a failure it may have been another one.)
    let is_from_there = plan.persistence.server.is_none_or(|n| n == lease.server().number());
    let ticket = plan.cache_ticket.take().filter(|_| renews || (!(is_personal || upgrade || muted) && is_whole && is_from_there));
    // What the cache keeps is the response before `http-after-response`, as HAProxy's cache-store
    // (which runs among the http-response rules) keeps it.
    let mut writer = None;
    let length = Digits::of(if let (BodyKind::Length(n), Some(_)) = (shown.body, &ticket) { n } else { 0 });
    match (ticket, plan.lead.take()) {
        (Some(ticket), lead) if renews => {
            let mut fields = stored_fields(&shown, &length);
            if hides_cache || !is_from_there {
                fields.push((b"cache-control", b"no-store"));
            }
            let fields = fields.into_iter().map(|(n, v)| (n.to_vec(), v.to_vec())).collect();
            let clean = !server_close && !doubtful && buf.as_ref().is_some_and(|b| b.len() == head_len) && !server.has_posted();
            return Ok(Passed { kept: Some(Kept::Renews(fields, ticket, lead)), ..Passed::on(true, clean, false) });
        }
        (Some(ticket), None) => {
            let fields = stored_fields(&shown, &length);
            writer = ticket.accept_head(&uniproxy_cache::ResponseView { status: shown.resp.status, headers: &fields }, unix_now());
        }
        (Some(ticket), Some(lead)) => {
            let fields = stored_fields(&shown, &length);
            let watch = lead.watch();
            match ticket.accept_for_all(&uniproxy_cache::ResponseView { status: shown.resp.status, headers: &fields }, unix_now(), lead) {
                Ok(writer) => {
                    let reusable = !server_close && !doubtful && w.svc.site_ext[plan.site].options.connection == uniproxy_config::model::ConnMode::KeepAlive;
                    buf.as_mut().expect("buffer").advance(head_len);
                    let opened = ahead.map(|ahead| {
                        buf = ahead.buf;
                        ahead.opened.map(|opened| opened.into_state())
                    });
                    let silence = ruled.server.unwrap_or(plan.times.idle);
                    let storing = Storing { writer, watch, kind: shown_kind, opened: opened.flatten(), recoder, coding, buf, limits, silence, client: ruled.client, reusable };
                    return Ok(Passed { kept: Some(Kept::Stores(Box::new(storing))), ..Passed::on(true, false, false) });
                }
                Err(refused) => {
                    refused.lead.unshared(refused.lasts, unix_now());
                    writer = refused.whole.map(|writer| *writer);
                }
            }
        }
        (None, Some(lead)) => lead.unshared(shown.resp.status < 500, unix_now()),
        (None, None) => {}
    }
    if is_piece {
        return Ok(Passed { kept: Some(Kept::Useless), ..Passed::on(true, false, false) });
    }
    if let Some(purge) = plan.cache_inval.take()
        && (200..400).contains(&ex.status)
        && let (Some(cache), Some(caches)) = (&w.caches[plan.site], &w.svc.site_caches[plan.site])
    {
        purge.forget(cache, &caches.hosts, shown.resp.headers);
    }
    // `http-after-response` over the head that goes out. (Boxed: only a site with such rules has their
    // future, but every connection has the state of this one.)
    let (edited, idle) = {
        let after = if upgrade || !after_rules_apply(&pages, plan) {
            Ruled::default()
        } else {
            Box::pin(after_rules(&pages, (&shown.resp, &shown.rules), Some((server, lease, *reused)), plan, ex)).await
        };
        pace.follow(&after.bandwidth);
        (after.edited, idle.or(after.server.or(ruled.server), after.client.or(ruled.client)).at(pace, Way::Down))
    };
    let started = match edited {
        None => out.start(&shown),
        Some(Edited::Reply(bytes)) => {
            drop(writer);
            let open = out.answer(bytes, plan.client_head, pace).await.is_ok() && !plan.client_close && !cut_request;
            return Ok(Passed::on(open, false, cut_request));
        }
        Some(Edited::Part(how)) => {
            session.part(how);
            ex.parted();
            return Ok(Passed::on(false, false, cut_request));
        }
        Some(Edited::Fail(fail)) => return Err(fail),
        Some(Edited::Head { status, reason, headers }) => {
            let headers = headers.as_deref().map(borrowed);
            let resp = Response { status, reason: &reason, headers: headers.as_deref().unwrap_or(shown.resp.headers), ..shown.resp };
            ex.status = status;
            let kind_now = kind_after(status, shown_kind, plan.client_head);
            if kind_now != shown_kind {
                // The client does not get the body of the server: there is nothing to store or to encode.
                (writer, coding, ex.coding) = (None, None, None);
                shown_kind = kind_now;
                muted = shown_kind == BodyKind::None && kind != BodyKind::None;
            }
            out.start(&Head {
                resp,
                body: if coding.is_some() { BodyKind::Chunked } else { shown_kind },
                keep_length: keep_length(&resp, shown_kind, plan.server_head && !plan.client_head),
                ..shown
            })
        }
    };
    started.map_err(|()| BAD)?;
    buf.as_mut().expect("buffer").advance(head_len);

    if upgrade {
        let early = buf.as_ref().expect("buffer").as_slice().to_vec();
        // Counted as they go: a client may end the tunnel by resetting its stream, which drops
        // everything that is at work on it.
        let (up, down) = (Cell::from_mut(&mut ex.bytes_in), &ex.bytes_out);
        let count = |way, n| {
            let sum = match way {
                Way::Up => up,
                Way::Down => down,
            };
            sum.set(sum.get() + n);
        };
        let mut tunnel = Box::pin(out.tunnel(server, &early, plan.times.tunnel, pace, &count));
        live::telling(plan.txn.as_deref(), |s| s.moved_so_far(Some(up.get()), Some(down.get())), tunnel.as_mut()).await;
        drop(tunnel);
        return Ok(Passed::on(false, false, cut_request));
    }
    let mut store = writer.as_mut().map(|wr| move |d: &[u8]| {
        wr.body(d);
    });
    let opened = match ahead {
        Some(ahead) if shown_kind != BodyKind::None => {
            buf = ahead.buf;
            ahead.opened
        }
        _ => recoder.filter(|_| shown_kind != BodyKind::None).map(|recoder| Box::new(Opened::new(Raw::Server(server), recoder, buf.replace(rt::buf_pool().get())))),
    };
    let relayed = {
        let relay = pin!(out.relay(Body {
            source: opened.as_deref().map_or(Source::Server(server), Source::Opened),
            buf: &mut buf,
            kind: shown_kind,
            limits: &limits,
            idle,
            coding: coding.as_mut(),
            tap: store.as_mut().map(|s| s as &mut dyn FnMut(&[u8])),
            trailers: plan.wants_trailers,
            sent: &ex.bytes_out,
        }));
        let relay = pin!(watch.during(relay));
        live::telling(plan.txn.as_deref(), |s| s.moved_so_far(None, Some(ex.bytes_out.get())), relay).await.unwrap_or(Err(BodyError::Sink))
    };
    // The response is cut, and the client can only see that it ends. A cut response is never
    // stored: the writer is dropped.
    relayed.map_err(|e| {
        Fail::Gone(match e {
            BodyError::Sink => "CD",
            BodyError::SinkTimeout => "cD",
            BodyError::Timeout => "sD",
            BodyError::Source | BodyError::Framing(_) | BodyError::Coding | BodyError::TooLarge => "SD",
        })
    })?;
    if let Some(wr) = writer.filter(|_| !opened.as_ref().is_some_and(|o| o.is_for_one())) {
        wr.finish(unix_now());
    }

    // The server connection can be kept when nothing extra is pending on it.
    let server_clean = !server_close
        && !doubtful
        && !muted
        && !cut_request
        && kind != BodyKind::UntilClose
        && w.svc.site_ext[plan.site].options.connection == uniproxy_config::model::ConnMode::KeepAlive
        && !server.has_posted()
        && buf.as_ref().is_some_and(|b| b.is_empty())
        && opened.is_none_or(|o| o.is_clean());
    Ok(Passed::on(!close_client, server_clean, cut_request))
}

/// Whether it asks for NTLM or Negotiate, which prove who a connection is, and not a request. If so: whether the
/// client has begun with that, and has to go on where it has begun.
fn asks_for_the_connection(resp: &Response<'_, '_>) -> Option<bool> {
    let name: &[u8] = match resp.status {
        401 => b"www-authenticate",
        407 => b"proxy-authenticate",
        _ => return None,
    };
    let schemes = resp.headers.iter().filter(|h| h.name.eq_ignore_ascii_case(name)).flat_map(|h| head::schemes_of_connection(h.value));
    // The challenge stands behind the scheme.
    schemes.map(|scheme| scheme.contains(&b' ')).reduce(|one, other| one || other)
}

/// The stick entries of the request are written with the server that answered, as HAProxy does
/// when the response arrives: before the rules on the response run. `stick store-response` reads
/// the response as the server sent it.
fn stick_stores(pages: &Pages<'_>, plan: &mut Plan, resp: &Response<'_, '_>, server: &ServerConn, lease: &Lease, reused: bool, ex: &Exchange) {
    let Some(mut st) = plan.sticking.take() else { return };
    if lease.server().non_stick() {
        return;
    }
    let w = pages.w;
    let Some(rs) = w.svc.route_sticks[plan.route].as_deref() else { return };
    let mut scratch = uniproxy_acl::conv::Scratch::default();
    if let Some(snap) = pages.snap.filter(|_| rs.stores_response) {
        snap.with_ctx(w, plan.site, plan.route, |req| {
            let ctx = ResCtx { req, status: resp.status, headers: resp.headers, body: None, backend: Some(backend_view(server, lease, reused)), ex };
            rs.on_response(&ctx, &mut scratch, &mut st);
        });
    }
    st.commit(lease.server(), crate::stick::clock(w.svc.epoch));
}

/// What `format` says of a response, as the rules on it would see it; `server` as in [`response_rules`].
pub(super) fn rendered(format: &LogFmt, pages: &Pages<'_>, resp: &Response<'_, '_>, server: Option<(&ServerConn, &Lease, bool)>, ex: &Exchange) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(snap) = pages.snap {
        snap.with_ctx(pages.w, pages.site, pages.route, |req| {
            let backend = server.map(|(server, lease, reused)| backend_view(server, lease, reused));
            let ctx = ResCtx { req, status: resp.status, headers: resp.headers, body: None, backend, ex };
            format.render_raw(&ctx, &RuleInfo(&ctx), &mut uniproxy_acl::conv::Scratch::default(), &mut out);
        });
    }
    out
}

/// What the rules made of a response.
pub(super) enum Edited {
    /// The head as the rules left it.
    Head { status: u16, reason: Vec<u8>, headers: Option<Owned> },
    /// A rule answers instead of the server.
    Reply(Vec<u8>),
    /// A rule breaks off the connection of the client.
    Part(Parting),
    /// A rule has waited for a body that did not come.
    Fail(Fail),
}

/// What came of the rules on a response.
#[derive(Default)]
pub(super) struct Ruled {
    /// `None`: they change nothing.
    pub edited: Option<Edited>,
    /// `set-timeout server` and `client`: the longest silence of each while the body goes by.
    pub server: Option<Duration>,
    pub client: Option<Duration>,
    /// `set-bandwidth-limit`
    pub bandwidth: Vec<Bandwidth>,
}

/// Whether agents are asked between the choice of a connection and the request on it. That a kept connection
/// was open before says nothing then.
pub(super) fn asks_on_connect(pages: &Pages<'_>, plan: &Plan) -> bool {
    !pages.w.svc.site_rules[plan.site].on_server.is_empty() || !pages.w.svc.route_on_server[plan.route].is_empty()
}

/// Runs implicit SPOE `on-server-session` rules once a backend connection is established.
/// Zero cost when no `on-server-session` event is attached to the site or the route.
pub(super) async fn on_server_session(pages: &Pages<'_>, plan: &Plan, conn: &Acquired, ex: &Exchange) {
    let w = pages.w;
    if !asks_on_connect(pages, plan) {
        return;
    }
    let sets = [&w.svc.site_rules[plan.site].on_server, &w.svc.route_on_server[plan.route]];
    let Some(snap) = pages.snap else { return };
    let mut edits = uniproxy_rules::Edits::default();
    for set in sets {
        ask_all(set, snap, pages, plan, conn, ex, &mut edits).await;
    }
    if let Some(txn) = &plan.txn {
        txn.keep(&edits);
    }
}

/// Asks what the rules of `set` ask about the connection `conn`, one after the other.
async fn ask_all(set: &uniproxy_rules::RuleSet, snap: &crate::reply::ReqSnapshot, pages: &Pages<'_>, plan: &Plan, conn: &Acquired, ex: &Exchange, edits: &mut uniproxy_rules::Edits) {
    let w = pages.w;
    let mut rule = 0;
    loop {
        snap.with_ctx(w, plan.site, plan.route, |req| {
            let backend = Some(backend_view(&conn.server, &conn.lease, conn.reused));
            let ctx = ResCtx { req, status: 0, headers: &[], body: None, backend, ex };
            let mut scratch = uniproxy_acl::conv::Scratch::default();
            let _ = set.eval_from(&ctx, &mut scratch, edits, rule);
        });
        if edits.suspended() == Some(Suspend::Lookup)
            && let Some(question) = edits.wanted().cloned()
        {
            rule = edits.resume_at();
            let answer = w.svc.lookups.answer_for(&question, snap.client_ip()).await;
            edits.learn(question, answer);
            continue;
        }
        break;
    }
}

/// Runs the rules on a response: `http-response` of the route then of the site (HAProxy: backend,
/// then frontend). A `pause` holds the response, and the rules after it run then. `server` has
/// answered, on a connection that was used before or not; `None`: the response is from the disk.
/// `ahead`: the body, if they look at it.
pub(super) async fn response_rules(
    pages: &Pages<'_>,
    resp: &Response<'_, '_>,
    server: Option<(&ServerConn, &Lease, bool)>,
    ahead: Option<&mut Ahead<'_>>,
    plan: &Plan,
    ex: &mut Exchange,
) -> Ruled {
    run_rules(pages, resp, server, ahead, plan, ex, false).await
}

/// Whether any `http-after-response` rule applies to the response of `plan`.
pub(super) fn after_rules_apply(pages: &Pages<'_>, plan: &Plan) -> bool {
    pages.snap.is_some() && (!pages.w.svc.route_after[plan.route].is_empty() || !pages.w.svc.site_rules[plan.site].after.is_empty())
}

/// `http-after-response`: the route's rules, then the site's, over the response as it goes out, with the fields that the
/// configuration adds (`own`: `response_headers`). Those are written once more at the end: no rule takes them back.
pub(super) async fn after_rules(pages: &Pages<'_>, (resp, own): (&Response<'_, '_>, &[&HeaderRules]), server: Option<(&ServerConn, &Lease, bool)>, plan: &Plan, ex: &mut Exchange) -> Ruled {
    let fields = head::ruled(resp.headers, own);
    let resp = Response { headers: fields.as_deref().unwrap_or(resp.headers), ..*resp };
    run_rules(pages, &resp, server, None, plan, ex, true).await
}

async fn run_rules(
    pages: &Pages<'_>,
    resp: &Response<'_, '_>,
    server: Option<(&ServerConn, &Lease, bool)>,
    mut ahead: Option<&mut Ahead<'_>>,
    plan: &Plan,
    ex: &mut Exchange,
    after: bool,
) -> Ruled {
    let w = pages.w;
    let Some(snap) = pages.snap else { return Ruled::default() };
    let site = &w.svc.site_rules[plan.site];
    let (rules, afters);
    let sets: &[&uniproxy_rules::RuleSet] = if after {
        afters = [&w.svc.route_after[plan.route], &site.after];
        &afters
    } else {
        rules = [&site.on_response, &w.svc.route_rules[plan.route].1, &site.resp];
        &rules
    };
    if sets.iter().all(|s| s.is_empty()) {
        return Ruled::default();
    }
    let mut edits = uniproxy_rules::Edits::default();
    // The list that a `pause` stopped, and the rule in it that is next.
    let (mut list, mut rule) = (0, 0);
    if let Some(ahead) = &mut ahead {
        ahead.look().await;
    }
    let answer = loop {
        let verdict = snap.with_ctx(w, plan.site, plan.route, |req| {
            let backend = server.map(|(server, lease, reused)| backend_view(server, lease, reused));
            let ctx = ResCtx { req, status: resp.status, headers: resp.headers, body: ahead.as_deref().map(Ahead::seen), backend, ex };
            let mut scratch = uniproxy_acl::conv::Scratch::default();
            while let Some(set) = sets.get(list) {
                let verdict = set.eval_from(&ctx, &mut scratch, &mut edits, rule);
                if edits.suspended().is_some() || verdict != Verdict::Continue {
                    return verdict;
                }
                (list, rule) = (list + 1, 0);
            }
            Verdict::Continue
        });
        match (verdict, edits.suspended()) {
            (Verdict::Respond(r), _) => break Some(Ok(r)),
            (Verdict::Reject, _) => break Some(Err(Parting::Reset)),
            (Verdict::Vanish { hops }, _) => break Some(Err(Parting::Vanish { hops })),
            (Verdict::Continue, Some(Suspend::Body { time, enough, no_fail })) => {
                rule = edits.resume_at();
                // (Without a body there is nothing to wait for.)
                let Some(ahead) = &mut ahead else { continue };
                match ahead.wait(enough, time).await {
                    Ok(()) => {}
                    Err(BodyError::Timeout) if no_fail => ahead.look().await,
                    Err(e) => {
                        if let (Some(txn), Some(rule)) = (&plan.txn, sets[list].waiting(&edits)) {
                            txn.held_by(rule.to_string());
                        }
                        let late = matches!(e, BodyError::Timeout);
                        let fail = if late { Fail::Answer(504, "sD") } else { Fail::Answer(502, "SD") };
                        return Ruled { edited: Some(Edited::Fail(fail)), ..Ruled::default() };
                    }
                }
            }
            (Verdict::Continue, Some(Suspend::Pause(time))) => {
                rule = edits.resume_at();
                rt::sleep(time).await;
            }
            (Verdict::Continue, Some(Suspend::Lookup)) => {
                rule = edits.resume_at();
                if let Some(question) = edits.wanted().cloned() {
                    let answer = w.svc.lookups.answer_for(&question, snap.client_ip()).await;
                    edits.learn(question, answer);
                }
            }
            (Verdict::Continue, _) => break None,
        }
    };
    let ruled = |edited| Ruled { edited, server: edits.timeout(TimeoutKind::Server), client: edits.timeout(TimeoutKind::Client), bandwidth: edits.bandwidth().to_vec() };
    if let Some(txn) = &plan.txn {
        txn.keep(&edits);
    }
    if let Some(Err(how)) = answer {
        return ruled(Some(Edited::Part(how)));
    }
    if let Some(Ok(r)) = answer {
        let bytes = pages.finish(reply::rule_reply(w, plan.site, &r, plan.client_close), plan.client_close, ex);
        ex.status = reply::status_of(&bytes);
        ex.term = "PR";
        ex.bytes_out.set(bytes.len() as u64);
        return ruled(Some(Edited::Reply(bytes)));
    }
    // (An interim status would leave the client waiting for the real one.)
    let (status, reason, headers) = (edits.status().filter(|s| (200..=599).contains(s)), edits.reason(), edits.response_headers());
    if status.is_none() && reason.is_none() && headers.is_none() {
        return ruled(None);
    }
    let reason = match (status, reason) {
        (_, Some(r)) => r.as_bytes().to_vec(),
        (Some(code), None) => uniproxy_rules::eval::reason_phrase(code).as_bytes().to_vec(),
        (None, None) => resp.reason.to_vec(),
    };
    ruled(Some(Edited::Head { status: status.unwrap_or(resp.status), reason, headers: headers.map(<[_]>::to_vec) }))
}

/// The version of HTTP that a server speaks.
fn version_of(server: &ServerConn, resp: &Response<'_, '_>) -> &'static str {
    match resp.version {
        _ if server.is_http2() => "2.0",
        Version::Http10 => "1.0",
        Version::Http11 => "1.1",
    }
}

/// The connection that answered, as response rules see it (`bc_*`, `srv_*`, `ssl_bc_*`).
pub(super) fn backend_view<'a>(conn: &'a ServerConn, lease: &Lease, reused: bool) -> BackendView<'a> {
    let (srv, server) = (lease.server(), conn.transport());
    let tls = server.tls();
    BackendView {
        conn: uniproxy_acl::ctx::BackConn {
            server_addr: server.addr.inet(),
            local_addr: server.tcp().local_addr().ok(),
            server_id: i64::from(srv.id()),
            up: srv.is_up(),
            initial_weight: srv.initial_weight,
            weight: srv.weight(),
            reused,
            http2_streams: conn.http2_streams(),
            tls: tls.and_then(|t| t.negotiated()).map(session_of),
        },
        alpn: tls.and_then(|t| t.alpn()),
        cert_chain: tls.and_then(|t| t.peer_chain_der()),
        sni: tls.and_then(|t| t.sent_sni()).map(str::as_bytes),
        keys: tls.and_then(|t| t.session_keys()),
        socket: server.tcp(),
        usage: conn.usage(),
    }
}

/// The server's `Content-Length` on a response without a body, where it describes the would-be
/// body (HEAD, 304), since clients use it. `emptied`: it does not (the body was never asked
/// for).
/// How the body follows a head with `status` that was to have one of `kind`. A client that reads
/// one more or one less than we send takes the rest for its next answer.
pub(super) fn kind_after(status: u16, kind: BodyKind, client_head: bool) -> BodyKind {
    match (status, kind) {
        (204 | 304, _) => BodyKind::None,
        (_, BodyKind::None) if !client_head => BodyKind::Length(0),
        (_, kind) => kind,
    }
}

fn keep_length<'a>(resp: &Response<'a, '_>, body: BodyKind, emptied: bool) -> Option<&'a [u8]> {
    if emptied || body != BodyKind::None || resp.status == 204 || resp.status < 200 {
        return None;
    }
    let told = resp.headers.iter().find(|h| h.name.eq_ignore_ascii_case(b"content-length")).map(|h| h.value);
    // A rule may have written it: what is no number is left out, as in HAProxy, and so is one that is larger than
    // clients can count.
    told.filter(|v| v.iter().all(u8::is_ascii_digit) && std::str::from_utf8(v).is_ok_and(|v| v.parse::<i64>().is_ok()))
}

/// The header list the cache stores: what the client gets, with the length when it is known: `length`, whatever a rule
/// has made of that field.
fn stored_fields<'a>(shown: &'a Head<'_>, length: &'a Digits) -> Vec<(&'a [u8], &'a [u8])> {
    let mut out = Vec::with_capacity(shown.resp.headers.len());
    shown.lasting(false, |n, v| out.push((n, v)));
    if let BodyKind::Length(_) = shown.body {
        out.push((b"content-length", length.as_bytes()));
    }
    out
}
