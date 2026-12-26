//! An answer from the disk. It goes the way of a server's answer: through the rules, `compress`,
//! the headers and the limits of its route.

use std::pin::pin;
use std::io;
use std::rc::Rc;
use std::sync::Arc;

use uniproxy_core::pace::Way;
use uniproxy_core::sessions::Session;
use uniproxy_files::Content::Stretch;
use uniproxy_files::{Answer, Named, Options, name};
use uniproxy_h1::{BodyKind, Header, Response, Status, Version, parse_response};
use uniproxy_route::RouteId;
use uniproxy_rt::{self as rt, note};

use super::live;
use super::opened::{Opened, Raw};
use super::recode::{Bounds, Change, Recoder};
use super::respond::{Edited, Ruled, after_rules, after_rules_apply, borrowed, kind_after, rendered, response_rules};
use super::{Body, Exchange, Fail, Head, Outlet, Source, compress};
use crate::decide::Plan;
use crate::fields::Room;
use crate::files::{Ask, Changes, Content, Entry, Files, Found, Reader, Wanted};
use crate::head::{Digits, date_now, own_response, reason};
use crate::io::BodyError;
use crate::reply::Pages;
use crate::service::ProxyRoute;

/// An answer as it is before the rules.
enum Own {
    /// `None`: the whole file.
    File(Rc<Entry>, Option<Answer>),
    /// A message with its head.
    Page(Vec<u8>),
}

/// Answers `ask`, and returns whether the client connection can take another request. `None`: that
/// is not a file, and the servers of the route may know it.
pub(super) async fn serve<O: Outlet>(
    out: &mut O,
    ask: Ask,
    plan: &mut Plan,
    (route, files): (&ProxyRoute, &Arc<Files>),
    session: &Session,
    pages: Pages<'_>,
    ex: &mut Exchange,
) -> Option<Result<bool, Fail>> {
    let own = match ask {
        Ask::Here(entry, answer) => Own::File(entry, answer),
        // Boxed: few requests have to wait for it.
        ask => Box::pin(find(ask, (plan.route, files, Changes::of(route)), pages)).await?,
    };
    Some(send(out, &own, plan, route, session, pages, ex).await)
}

async fn find(ask: Ask, (route, files, changes): (usize, &Arc<Files>, Changes<'_>), pages: Pages<'_>) -> Option<Own> {
    let page = |status, extra: &[(&str, &str)]| Some(Own::Page(pages.w.svc.errors.generated(Some(pages.site), status, extra, false)));
    let elsewhere = |at: &[u8]| {
        // (The address of a client may have a signature in it, which ends.)
        let is_signed = pages.w.svc.signed.of(pages.site, route).next().is_some();
        let fields = [("location", &*as_uri(at)), ("cache-control", "no-store")];
        Some(Own::Page(own_response(308, &fields[..if is_signed { 2 } else { 1 }], false)))
    };
    let wanted = match ask {
        Ask::Here(entry, answer) => return Some(Own::File(entry, answer)),
        Ask::File(wanted) => wanted,
        Ask::Elsewhere(at) => return elsewhere(&at),
        Ask::NotFound => return page(404, &[]),
        Ask::NotAllowed => return page(405, &[("allow", "GET, HEAD")]),
    };
    match pages.w.shelf.find(route, files, &wanted).await {
        Ok(Found::File(entry)) => {
            let conditions = wanted.conditions.iter().map(|(n, v)| (n.as_slice(), v.as_slice()));
            let answer = changes.answer(&entry, conditions, wanted.head);
            Some(Own::File(entry, answer))
        }
        Ok(Found::Dir) => elsewhere(&with_slash(&wanted)),
        Ok(Found::List(list)) => Some(Own::Page(list_page(&list))),
        Ok(Found::Refused(status)) => page(status, &[]),
        Ok(Found::Nothing) if files.alone => page(404, &[]),
        Ok(Found::Nothing) => None,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => page(403, &[]),
        Err(e) => {
            note!("files: {}: {e}", String::from_utf8_lossy(&wanted.name).escape_debug());
            page(500, &[])
        }
    }
}

async fn send<O: Outlet>(out: &mut O, own: &Own, plan: &mut Plan, route: &ProxyRoute, session: &Session, pages: Pages<'_>, ex: &mut Exchange) -> Result<bool, Fail> {
    let w = pages.w;
    // Nobody reads the body of a request for a file.
    let close = plan.client_close || plan.body != BodyKind::None;
    let (date, length, mut room);
    let mut page_fields = Vec::new();
    let (status, line, len, body, of_file) = match own {
        Own::File(entry, answer) => {
            let answer = answer.as_ref().unwrap_or(&entry.whole);
            (answer.status, reason(answer.status).as_bytes(), answer.len, Reader::of(entry, &answer.content), &answer.headers[..])
        }
        Own::Page(bytes) => {
            let (mut room, limits) = Room::for_own(bytes);
            let Ok(Status::Complete { value: page, head_len }) = parse_response(bytes, &limits, room.get()) else { return Err(Fail::Gone("ID")) };
            let framed = |h: &&Header<'_>| [&b"content-length"[..], b"date"].iter().any(|n| h.name.eq_ignore_ascii_case(n));
            page_fields.extend(page.headers.iter().filter(|h| !framed(h)));
            let body = &bytes[head_len..];
            let len = body.len() as u64;
            (page.status, page.reason, len, Reader::new(Content::Memory(body.into()), &Stretch { from: 0, len }), &[][..])
        }
    };
    // A 304 has no body, and tells nothing of one.
    let bodyless = status == 304;
    (date, length, room) = (date_now(), Digits::of(len), Room::new());
    let fields = room.hold(
        std::iter::once(Header { name: b"date", value: &date })
            .chain(of_file.iter().map(|(n, v)| Header { name: n.as_bytes(), value: v.as_bytes() }))
            .chain(page_fields)
            .chain((!bodyless).then(|| Header { name: b"content-length", value: length.as_bytes() })),
    );
    let resp = Response { version: Version::Http11, status, reason: line, headers: fields };
    let kind = if bodyless || plan.client_head { BodyKind::None } else { BodyKind::Length(len) };
    let composed = match (&route.ssi, &plan.ssi) {
        // (No page is given in parts here.)
        (Some(ssi), Some(host)) if status != 206 => ssi.compose(&resp, kind, plan.client_head, (w, host)).map_err(|status| Fail::Answer(status, "PR"))?,
        _ => None,
    };
    let is_composed = composed.is_some();
    let (composed_fields, composer) = composed.map_or((None, None), |c| (Some(c.headers), c.composer));
    let composed_fields = composed_fields.as_deref().map(borrowed);
    let resp = match &composed_fields {
        Some(fields) => Response { headers: fields, ..resp },
        None => resp,
    };
    let retold = route.replace.as_ref().and_then(|r| r.retell(&resp, kind, plan.client_head, |format| rendered(format, &pages, &resp, None, ex)));
    let is_retold = is_composed || retold.is_some();
    let (retold_fields, replacer) = retold.map_or((None, None), |r| (Some(r.headers), r.replacer.map(|replacer| (replacer, r.is_for_one))));
    let retold_fields = retold_fields.as_deref().map(borrowed);
    let resp = match &retold_fields {
        Some(fields) => Response { headers: fields, ..resp },
        None => resp,
    };
    let recoder = (composer.is_some() || replacer.is_some()).then(|| Recoder::new(kind, Change::Keep, Bounds::default(), w.svc.limits));
    let recoder = match (recoder, composer) {
        (Some(recoder), Some(composer)) => Some(recoder.composing(composer)),
        (recoder, _) => recoder,
    };
    let recoder = match (recoder, replacer) {
        (Some(recoder), Some((replacer, is_personal))) => Some(recoder.with(replacer, is_personal)),
        (recoder, _) => recoder,
    };
    let recoder = if plan.chunks { recoder } else { recoder.map(Recoder::bare) };
    let kind = recoder.as_ref().map_or(kind, Recoder::gives);
    ex.status = status;
    if let Some(txn) = &plan.txn {
        txn.stick.answered(status);
        txn.capture(true, &w.svc.site_ext[plan.site].captures[1], resp.headers);
    }

    let pace = std::mem::take(&mut plan.pace);
    let ruled = response_rules(&pages, &resp, None, None, plan, ex).await;
    pace.follow(&ruled.bandwidth);
    let edited = match ruled.edited {
        Some(Edited::Reply(bytes)) => return Ok(out.answer(bytes, plan.client_head, &pace).await.is_ok() && !close),
        Some(Edited::Part(how)) => {
            session.part(how);
            ex.parted();
            return Ok(false);
        }
        Some(Edited::Head { status, reason, headers }) => Some((status, reason, headers)),
        Some(Edited::Fail(fail)) => return Err(fail),
        None => None,
    };
    let edited_fields;
    let resp = match &edited {
        None => resp,
        Some((status, reason, headers)) => {
            edited_fields = headers.as_deref().map(borrowed);
            Response { status: *status, reason, headers: edited_fields.as_deref().unwrap_or(resp.headers), ..resp }
        }
    };
    // `http-after-response` over what goes out.
    let (id, router) = (RouteId::from_index(plan.route), &w.svc.router);
    let adds = [&router.sites()[plan.site].response_headers, &router.route_config(id).response_headers];
    let after = if after_rules_apply(&pages, plan) {
        Box::pin(after_rules(&pages, (&resp, &adds), None, plan, ex)).await
    } else {
        Ruled::default()
    };
    pace.follow(&after.bandwidth);
    let after_fields;
    let mut resp = match &after.edited {
        // (Nobody waits for a body in these rules.)
        None | Some(Edited::Fail(_)) => resp,
        Some(Edited::Reply(bytes)) => return Ok(out.answer(bytes.clone(), plan.client_head, &pace).await.is_ok() && !close),
        Some(Edited::Part(how)) => {
            session.part(*how);
            ex.parted();
            return Ok(false);
        }
        Some(Edited::Head { status, reason, headers }) => {
            after_fields = headers.as_deref().map(borrowed);
            Response { status: *status, reason, headers: after_fields.as_deref().unwrap_or(resp.headers), ..resp }
        }
    };
    let idle = plan.times.towards_client().or(after.server.or(ruled.server), after.client.or(ruled.client)).at(&pace, Way::Down);
    let kind = kind_after(resp.status, kind, plan.client_head);
    ex.status = resp.status;
    ex.stages.answered = Some(rt::now());

    let coded = match (&route.compress, &plan.compress) {
        (Some(policy), Some(req)) if kind != BodyKind::None => compress::compression(&w.svc, policy, req, &resp, kind),
        _ => None,
    };
    // A 304 has no type to tell whether it would be compressed: it says `Vary` whenever it could be (RFC
    // 9110 15.4.5 wants the `Vary` of the answer it stands for).
    let varies = coded.is_some() || route.compress.as_ref().is_some_and(|policy| resp.status == 304 || compress::may_compress(policy, &resp));
    let (mut coding, coded_fields) = coded.map_or((None, None), |(coding, fields)| (Some(coding), Some(fields)));
    ex.coding = coding.as_ref().map(|c| c.token());
    let coded_fields = coded_fields.as_deref().map(borrowed);
    if let Some(fields) = &coded_fields {
        resp.headers = fields;
    }

    let shown = Head {
        resp,
        rules: adds,
        body: if coding.is_some() { BodyKind::Chunked } else { kind },
        keep_length: (kind == BodyKind::None && !bodyless && !is_retold && resp.status != 204 && resp.status >= 200).then_some(length.as_bytes()),
        close: close || session.stops(w.svc.opts.close_spread),
        upgrade: false,
        alt_svc: plan.alt_svc.then_some(w.svc.alt_svc.as_deref()).flatten(),
        varies,
        goes_on: false,
    };
    let open = !shown.close;
    out.start(&shown).map_err(|()| Fail::Answer(500, "ID"))?;
    let retold = recoder.filter(|_| kind != BodyKind::None).map(|recoder| Opened::new(Raw::Files(&body), recoder, Some(rt::buf_pool().get())));
    let mut buf = Some(rt::small_buf_pool().get());
    let relay = pin!(out.relay(Body {
        source: retold.as_ref().map_or(Source::Files(&body), Source::Opened),
        buf: &mut buf,
        kind,
        limits: &w.svc.limits,
        idle,
        coding: coding.as_mut(),
        tap: None,
        trailers: false,
        sent: &ex.bytes_out,
    }));
    let relayed = live::telling(plan.txn.as_deref(), |s| s.moved_so_far(None, Some(ex.bytes_out.get())), relay).await;
    // HAProxy: "the session was locally processed and was not passed to a server".
    ex.term = "LR";
    relayed.map(|()| open).map_err(|e| {
        Fail::Gone(match e {
            BodyError::Sink => "CD",
            BodyError::SinkTimeout => "cD",
            _ => "ID",
        })
    })
}

fn list_page(list: &str) -> Vec<u8> {
    // The names are not ours: whatever they look like, nothing in the page is run or loaded.
    let head = "HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-security-policy: default-src 'none'; style-src 'unsafe-inline'\r\nx-content-type-options: nosniff\r\n\r\n";
    [head.as_bytes(), list.as_bytes()].concat()
}

/// The path of the directory that `wanted` is, as a client has to ask for it.
fn with_slash(wanted: &Wanted) -> Vec<u8> {
    // A rule may have made a good name of a path that is none, like `//other.host`: to repeat that
    // would send the client there.
    let path = match name(&wanted.path, Options { hidden: true }) {
        Named::File { .. } => wanted.path.clone(),
        Named::Elsewhere(at) => at,
        Named::NotFound => b"/".to_vec(),
    };
    let slash: &[u8] = if path.ends_with(b"/") { b"" } else { b"/" };
    [&path, slash, &wanted.query].concat()
}

/// What may stand in a header: the rest is escaped.
fn as_uri(target: &[u8]) -> String {
    let mut out = String::with_capacity(target.len());
    for b in target {
        match b {
            b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}' => out.push_str(&format!("%{b:02X}")),
            b if b.is_ascii_graphic() => out.push(char::from(*b)),
            b => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wanted(path: &str, query: &str) -> Wanted {
        Wanted {
            name: Vec::new(),
            dir: false,
            path: path.into(),
            query: query.into(),
            codings: Default::default(),
            head: false,
            conditions: Vec::new(),
        }
    }

    #[test]
    fn a_redirect_stays_on_this_host() {
        let to = |path, query| String::from_utf8(with_slash(&wanted(path, query))).unwrap();
        assert_eq!(to("/a", "?x=1"), "/a/?x=1");
        assert_eq!(to("//evil.example/a", ""), "/evil.example/a/");
        assert_eq!(to("/\\evil.example", ""), "/");
        assert_eq!(to("/%2f%2fevil.example", ""), "/");
    }

    #[test]
    fn a_location_has_no_bytes_that_are_not_for_one() {
        assert_eq!(as_uri(b"/a%20b/?q=\xc3\xbc&x=<\"a\">|"), "/a%20b/?q=%C3%BC&x=%3C%22a%22%3E%7C");
    }
}
