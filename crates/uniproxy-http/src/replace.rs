//! `replace`: texts in the place of others in the bodies of answers (`sub_filter` of nginx). This says which
//! answers are meant and what their heads become; [`uniproxy_replace`] does the work on the bodies, on their
//! way through the `Recoder` of the exchange.
//!
//! It comes first: the rules on the answer, the cache and the compression have the new text.

use std::sync::Arc;

use uniproxy_compress::{Algo, Opening, tells_of_the_coding};
use uniproxy_config::model::ReplaceUse;
use uniproxy_h1::{BodyKind, Header, Response};
use uniproxy_replace::{Change, Replacer, Strings};
use uniproxy_route::Router;
use uniproxy_rules::LogFmt;

use crate::service::{RouteRt, SiteRules};

/// A text that a format has made is not put in when it is longer: its string stays.
const LONGEST: usize = 64 * 1024;

/// So many times as large as it came may an answer become that a server has compressed unasked.
const RATIO: u32 = 100;

/// The `replace` of a route.
pub(crate) struct Replace {
    strings: Arc<Strings>,
    /// In the order of the strings.
    to: Vec<To>,
    types: Vec<String>,
    /// For a server that compresses though it was asked not to.
    pub(crate) opening: Opening,
}

struct To {
    what: What,
    once: bool,
}

enum What {
    Text(Arc<[u8]>),
    Format(Box<LogFmt>),
}

/// A header list of our own.
type Owned = Vec<(Vec<u8>, Vec<u8>)>;

/// Compiles what the routes, or else their sites, say into `routes`.
pub(crate) fn compile(router: &Router, routes: &mut [RouteRt], sites: &[SiteRules], errors: &mut Vec<String>) {
    for (id, route) in router.route_ids().zip(routes) {
        let RouteRt::Proxy(route) = route else { continue };
        let site = router.site_of(id);
        let Some(ReplaceUse::On(replace)) = router.route_config(id).replace.as_ref().or(router.site_config(site).replace.as_ref()) else { continue };
        let mut to = Vec::with_capacity(replace.strings.len());
        for one in &replace.strings {
            let what = match one.is_format() {
                false => What::Text(one.to.text.as_bytes().into()),
                true => match LogFmt::compile(&one.to.text, &sites[site.index()].acls, false) {
                    Ok(format) => What::Format(Box::new(format)),
                    Err(e) => {
                        errors.push(format!("{}:{}:{}: replace: {e}", one.to.file, one.to.line, one.to.col));
                        continue;
                    }
                },
            };
            to.push(To { what, once: one.once });
        }
        let strings: Vec<&str> = replace.strings.iter().map(|r| r.from.as_str()).collect();
        match Strings::new(&strings, replace.ignore_case) {
            Ok(strings) => {
                let opening = Opening { algorithms: vec![Algo::Gzip, Algo::Deflate], always: false, ratio: Some(RATIO) };
                route.replace = Some(Arc::new(Replace { strings: Arc::new(strings), to, types: replace.types.clone(), opening }));
            }
            Err(e) => errors.push(format!("site {}: replace: {e}", router.site_config(site).host)),
        }
    }
}

/// An answer with another text.
pub(crate) struct Retold {
    pub headers: Owned,
    /// `None`: it has no body.
    pub replacer: Option<Box<Replacer>>,
}

impl Replace {
    /// Whether a text depends on the request or the answer.
    pub(crate) fn asks(&self) -> bool {
        self.to.iter().any(|to| matches!(to.what, What::Format(_)))
    }

    /// Whether the body of an answer with this head is one of those that are meant.
    pub(crate) fn takes(&self, resp: &Response<'_, '_>) -> bool {
        // A part of a body is left alone: a string may begin in one and end in another.
        resp.status >= 200 && !matches!(resp.status, 204 | 206 | 304) && self.is_meant(resp.headers)
    }

    fn is_meant(&self, headers: &[Header<'_>]) -> bool {
        is_one_of(&self.types, headers)
    }

    /// What becomes of an answer whose body follows as `body` says; `head`: that is to a HEAD, whose head tells
    /// of the body that a GET would have. `value` gives the text of a format. `None`: it stays as it is.
    pub(crate) fn retell(&self, resp: &Response<'_, '_>, body: BodyKind, head: bool, mut value: impl FnMut(&LogFmt) -> Vec<u8>) -> Option<Retold> {
        // A 304 speaks of an answer that we have changed, if it is one of those; mostly it does not say.
        let of_kept = resp.status == 304 && (self.is_meant(resp.headers) || !resp.headers.iter().any(|h| h.name.eq_ignore_ascii_case(b"content-type")));
        let has_body = !matches!(body, BodyKind::None | BodyKind::Length(0));
        if !(of_kept || (self.takes(resp) && (has_body || head) && !is_coded(resp.headers))) {
            return None;
        }
        let replacer = has_body.then(|| {
            let changes = self.to.iter().map(|to| {
                let text = match &to.what {
                    What::Text(text) => Some(text.clone()),
                    What::Format(format) => Some(value(format)).filter(|text| text.len() <= LONGEST).map(Arc::from),
                };
                Change { to: text, once: to.once }
            });
            Box::new(Replacer::new(self.strings.clone(), changes.collect()))
        });
        Some(Retold { headers: retold(resp.headers, has_body), replacer })
    }
}

/// Whether the type of the content is one of `types` (`text/html`, `text/*`).
pub(crate) fn is_one_of(types: &[String], headers: &[Header<'_>]) -> bool {
    let mut said = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(b"content-type"));
    let (Some(only), None) = (said.next(), said.next()) else { return false };
    let essence = only.value.split(|&b| b == b';').next().unwrap_or_default().trim_ascii();
    types.iter().any(|t| match t.strip_suffix("/*") {
        Some("*") => true,
        Some(kind) => essence.get(..kind.len()).is_some_and(|k| k.eq_ignore_ascii_case(kind.as_bytes())) && essence.get(kind.len()) == Some(&b'/'),
        None => essence.eq_ignore_ascii_case(t.as_bytes()),
    })
}

/// Whether the body is compressed.
pub(crate) fn is_coded(headers: &[Header<'_>]) -> bool {
    headers.iter().any(|h| h.name.eq_ignore_ascii_case(b"content-encoding") && !matches!(h.value.trim_ascii(), b"") && !h.value.trim_ascii().eq_ignore_ascii_case(b"identity"))
}

/// The fields without what they say of bytes that are others now: their length and checksums, and when they
/// were last changed, which the server cannot know. There are no parts of them to ask for, and the tag only
/// says that the page means the same.
pub(crate) fn retold(headers: &[Header<'_>], has_body: bool) -> Owned {
    let gone = |name: &[u8]| tells_of_the_coding(name) || name.eq_ignore_ascii_case(b"last-modified") || name.eq_ignore_ascii_case(b"accept-ranges");
    let kept = headers.iter().filter(|h| !gone(h.name)).map(|h| {
        let is_strong_tag = h.name.eq_ignore_ascii_case(b"etag") && h.value.first() == Some(&b'"');
        (h.name.to_vec(), if is_strong_tag { [b"W/", h.value].concat() } else { h.value.to_vec() })
    });
    let mut out: Owned = kept.collect();
    if has_body && !out.iter().any(|(n, _)| n.eq_ignore_ascii_case(b"transfer-encoding")) {
        out.push((b"transfer-encoding".to_vec(), b"chunked".to_vec()));
    }
    out
}
