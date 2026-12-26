//! `replace`: texts in the place of others in the bodies of answers (`sub_filter` of nginx). This says which
//! answers are meant and what their heads become; [`uniproxy_replace`] does the work on the bodies, on their
//! way through the `Recoder` of the exchange.
//!
//! It comes first: the rules on the answer, the cache and the compression have the new text.

use std::sync::Arc;

use uniproxy_compress::{Algo, Opening, tells_of_the_coding};
use uniproxy_config::model::{ReplaceUse, RuleText, is_format};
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
    /// What the bodies begin and end with.
    before: Option<What>,
    after: Option<What>,
    strings: Arc<Strings>,
    /// In the order of the strings.
    to: Vec<To>,
    types: Vec<String>,
    /// One of the texts is a format.
    asks: bool,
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
        let mut what = |text: &RuleText| {
            if !is_format(text) {
                return Some(What::Text(text.text.as_bytes().into()));
            }
            let format = LogFmt::compile(&text.text, &sites[site.index()].acls, false);
            format.map(|format| What::Format(Box::new(format))).map_err(|e| errors.push(format!("{}:{}:{}: replace: {e}", text.file, text.line, text.col))).ok()
        };
        let (before, after) = (replace.before.as_ref().and_then(&mut what), replace.after.as_ref().and_then(&mut what));
        // (With an error in one of them the configuration is not used.)
        let to: Vec<To> = replace.strings.iter().filter_map(|one| Some(To { what: what(&one.to)?, once: one.once })).collect();
        let strings: Vec<&str> = replace.strings.iter().map(|r| r.from.as_str()).collect();
        match if strings.is_empty() { Ok(Strings::none()) } else { Strings::new(&strings, replace.ignore_case) } {
            Ok(strings) => {
                let opening = Opening { algorithms: vec![Algo::Gzip, Algo::Deflate], always: false, ratio: Some(RATIO) };
                let asks = to.iter().map(|to| &to.what).chain(&before).chain(&after).any(|what| matches!(what, What::Format(_)));
                route.replace = Some(Arc::new(Replace { before, after, strings: Arc::new(strings), to, types: replace.types.clone(), asks, opening }));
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
    /// The texts were made for this request.
    pub is_for_one: bool,
}

impl Replace {
    /// Whether a text depends on the request or the answer.
    pub(crate) fn asks(&self) -> bool {
        self.asks
    }

    /// Whether something becomes of a file of this type.
    pub(crate) fn changes(&self, content_type: &str) -> bool {
        has_type(&self.types, content_type.as_bytes())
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
            let mut text = |what: &What| match what {
                What::Text(text) => Some(text.clone()),
                What::Format(format) => Some(value(format)).filter(|text| text.len() <= LONGEST).map(Arc::from),
            };
            let changes = self.to.iter().map(|to| Change { to: text(&to.what), once: to.once }).collect();
            let (before, after) = (self.before.as_ref().and_then(&mut text), self.after.as_ref().and_then(&mut text));
            Box::new(Replacer::new(self.strings.clone(), changes).around(before, after))
        });
        let mut headers = retold(resp.headers, has_body);
        if self.asks {
            // Nobody can say whether it has changed: the server knows nothing of our texts.
            headers.retain(|(name, _)| !name.eq_ignore_ascii_case(b"etag"));
        }
        Some(Retold { headers, replacer, is_for_one: self.asks })
    }
}

/// Whether the type of the content is one of `types` (`text/html`, `text/*`).
pub(crate) fn is_one_of(types: &[String], headers: &[Header<'_>]) -> bool {
    let mut said = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(b"content-type"));
    let (Some(only), None) = (said.next(), said.next()) else { return false };
    has_type(types, only.value)
}

/// The same for the value of a `Content-Type`.
pub(crate) fn has_type(types: &[String], value: &[u8]) -> bool {
    let essence = value.split(|&b| b == b';').next().unwrap_or_default().trim_ascii();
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
