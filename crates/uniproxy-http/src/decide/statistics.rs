//! A request for the statistics page of a site, once the rules have let it through. The page is made
//! elsewhere (`stats_page::Office`): here it is decided what is asked for, and what the answer means.

use uniproxy_acl::ctx::Ctx as _;
use uniproxy_core::stats_page::{Form, Told};
use uniproxy_h1::BodyKind;
use uniproxy_rules::Edits;

use super::{BODY_SEEN, unix_now};
use super::rules::Eval;
use crate::exchange::Exchange;
use crate::head::{own_response, split_target};
use crate::reply::{self, Halt, Over, OwnReply, ResumeStage, Shared, Wait};
use crate::stats_page::{self, Answer, Ask, StatsRoute, Visitor, act_of, is_from_here, is_post};

/// Over a page that nobody could read in one piece.
const TOO_LARGE: &str = "The statistics are too large for one page: ask for a part of them, with ;scope= and a part of the name of a backend, or for ;csv\n";

impl Eval<'_> {
    pub(super) fn statistics(&mut self, page: &StatsRoute, route: usize) -> Halt {
        let d = self.d;
        let Some(office) = &d.w.svc.stats_office else { return d.error(Some(route), 503) };
        let target = self.edits.as_ref().and_then(Edits::uri).unwrap_or(d.parts.req.target);
        let mut view = page.view(&split_target(target).1);
        match &self.memo.statistics {
            Some(Answer::Text(text)) => {
                let fields = page.fields(office, &view);
                let fields = fields.iter().map(|(name, value)| (name.as_bytes(), value.as_bytes()));
                let head = reply::serialize_head(200, b"OK", fields, Some(text.len() as u64), d.close);
                let mut ctx = d.parts.ctx();
                ctx.place.route = Some(route);
                let mut ex = Exchange::new(0);
                ex.answered(&head);
                let (bytes, shared) = reply::after_response_with_body(&ctx, &ex, head, Some(Shared::Page(text.clone())), d.close);
                return Halt::Over(Over::Reply(OwnReply { shared, ..OwnReply::of(bytes, d.close) }));
            }
            Some(Answer::Told(told)) => return self.back(page, route, *told),
            Some(Answer::Busy) => return d.error(Some(route), 503),
            Some(Answer::TooLarge) => {
                let fields = [(&b"content-type"[..], &b"text/plain; charset=utf-8"[..]), (b"cache-control", b"no-store")];
                let bytes = reply::serialize(503, b"Service Unavailable", fields.into_iter(), TOO_LARGE.as_bytes(), d.close);
                return d.answer(Some(route), bytes, d.close);
            }
            None => {}
        }
        let all_ran = d.w.svc.route_rules[route].0.len();
        let stage = ResumeStage::RouteReq(route);
        let admin = !page.admin.is_empty() && self.seen(|ctx, scratch| page.admin.iter().any(|c| c.eval(ctx, scratch)));
        if self.ctx.undecided() {
            return self.wait(self.password(), stage, all_ran);
        }
        let certificate = || Some(Visitor::Certified(d.conn.tls.as_ref()?.cert.as_deref()?));
        let who = self.memo.user.get().map(|name| Visitor::User(name)).or_else(certificate).unwrap_or(Visitor::Nameless);
        if !is_post(&d.parts.req.method) {
            view.token = if admin && view.form == Form::Html { stats_page::token(page.number, who, unix_now()) } else { None };
            return self.wait(Wait::Statistics(Ask::Page(page.number, view)), stage, all_ran);
        }
        if !admin || !is_from_here(d.parts.req.headers, d.target.host) {
            return self.back(page, route, Told::Denied);
        }
        // One buffer, as in HAProxy: what is longer is not even read.
        if matches!(d.body, BodyKind::Length(n) if n > BODY_SEEN as u64) {
            return self.back(page, route, Told::TooMuch);
        }
        if d.body != BodyKind::None && self.memo.sought < BODY_SEEN {
            let why = Wait::Body { enough: BODY_SEEN, time: d.w.svc.opts.head_timeout, no_fail: false };
            return self.wait(why, stage, all_ran);
        }
        let body = self.memo.body.as_deref().filter(|_| d.body != BodyKind::None).unwrap_or_default();
        if d.body == BodyKind::Chunked && body.len() >= BODY_SEEN {
            return self.back(page, route, Told::TooMuch);
        }
        match act_of(body, page.number, who, unix_now(), &d.conn.peer) {
            Ok(act) => self.wait(Wait::Statistics(Ask::Act(page.number, act)), stage, all_ran),
            Err(told) => self.back(page, route, told),
        }
    }

    /// Sends the browser back to the page.
    fn back(&self, page: &StatsRoute, route: usize, told: Told) -> Halt {
        let d = self.d;
        let target = self.edits.as_ref().and_then(Edits::uri).unwrap_or(d.parts.req.target);
        let to = page.back(&page.view(&split_target(target).1), told);
        let bytes = own_response(303, &[("location", &to), ("cache-control", "no-store")], d.close);
        match d.answer(Some(route), bytes, d.close) {
            Halt::Over(Over::Reply(own)) => Halt::Over(Over::Reply(OwnReply { denied: told == Told::Denied, ..own })),
            other => other,
        }
    }
}
