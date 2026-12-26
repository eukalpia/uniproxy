//! A route that answers with the statistics page of the process (`stats`, HAProxy `stats enable`).
//!
//! Who may see it is for the rules of the site and of the route, which run before. Who may change
//! servers with it is for `admin`; besides, the request has to come from the page itself: it brings
//! the token that the page had for this user, and no other origin.

pub mod ask;
mod office;

use std::sync::{Arc, OnceLock};

use uniproxy_acl::cond::Condition;
use uniproxy_config::Config;
use uniproxy_config::model::{Action, Shown, StatsPage};
use uniproxy_core::stats_page::{Act, Form, Page, Told, View};
use uniproxy_h1::{Header, Method};
use uniproxy_route::Router;

pub(crate) use office::{Answer, Ask, Office, Text};

use crate::service::{RouteRt, SiteRules};

/// The route of a page.
pub(crate) struct StatsRoute {
    /// Its number at the [`Office`].
    pub number: usize,
    pub uri: Box<[u8]>,
    /// Seconds until a browser asks again.
    refresh: Option<u64>,
    /// Who fits one of them may change servers.
    pub admin: Vec<Condition>,
}

impl StatsRoute {
    pub(crate) fn new(page: &StatsPage, number: usize) -> StatsRoute {
        StatsRoute { number, uri: page.uri.as_bytes().into(), refresh: page.refresh.map(|r| r.as_secs()), admin: Vec::new() }
    }

    /// Whether a request is for the page. (HAProxy looks at no other methods either.)
    pub(crate) fn takes(&self, method: &[u8], origin: &[u8]) -> bool {
        matches!(method, b"GET" | b"HEAD" | b"POST") && origin.starts_with(&self.uri)
    }

    /// How the visitor wants to see the page. `origin` begins with its address, unless a rule has
    /// changed it since.
    pub(crate) fn view(&self, origin: &[u8]) -> View {
        ask::view_of(origin.strip_prefix(&*self.uri).unwrap_or_default())
    }

    /// The fields of the answer with the page.
    pub(crate) fn fields<'a>(&self, office: &'a Office, view: &View) -> Vec<(&'static str, std::borrow::Cow<'a, str>)> {
        let kind = match view.form {
            Form::Html => "text/html; charset=utf-8",
            Form::Csv | Form::Typed => "text/plain; charset=utf-8",
            Form::Json | Form::Schema => "application/json",
        };
        let mut fields = vec![
            ("content-type", kind.into()),
            ("cache-control", "no-store".into()),
            ("x-content-type-options", "nosniff".into()),
            ("x-frame-options", "DENY".into()),
            ("cross-origin-resource-policy", "same-origin".into()),
            ("content-security-policy", office.policy().into()),
            // (Not `no-referrer`: the browser would not say where the form comes from.)
            ("referrer-policy", "same-origin".into()),
        ];
        if let Some(secs) = self.refresh.filter(|_| view.form == Form::Html && !view.no_refresh) {
            fields.push(("refresh", secs.to_string().into()));
        }
        fields
    }

    /// Where the browser goes after an action: back to the page, which tells what has become of it.
    /// (A page that answers to the form itself would send it again when it is reloaded.)
    pub(crate) fn back(&self, view: &View, told: Told) -> String {
        let mut to = String::from_utf8_lossy(&self.uri).into_owned();
        to.push_str(";st=");
        to.push_str(told.code());
        for (on, option) in [(view.only_up, ";up"), (view.no_maint, ";no-maint"), (view.no_refresh, ";norefresh")] {
            to.push_str(if on { option } else { "" });
        }
        if let Some(find) = &view.find {
            to.push_str(";scope=");
            to.push_str(find);
        }
        to
    }
}

/// The pages of the configuration, in the order of the routes, as [`StatsRoute::new`] numbers them.
pub(crate) fn pages(config: &Config, router: &Router) -> Vec<Arc<Page>> {
    let run = &config.run;
    let node = || run.node.clone().or_else(uniproxy_log::system_hostname);
    let text = |shown: &Shown, own: &dyn Fn() -> Option<String>| match shown {
        Shown::No => None,
        Shown::Own => own(),
        Shown::Text(t) => Some(t.clone()),
    };
    let page = |p: &StatsPage| Page {
        uri: p.uri.clone(),
        title: p.title.clone(),
        description: text(&p.description, &|| run.description.clone()),
        node: text(&p.node, &node),
        version: p.version,
        refreshes: p.refresh.is_some(),
        scope: p.scope.clone(),
        legends: p.legends,
    };
    let of_route = |id| if let Action::Stats(p) = &router.route_config(id).action { Some(Arc::new(page(p))) } else { None };
    router.route_ids().filter_map(of_route).collect()
}

/// Compiles the `admin` conditions of the pages with the ACLs of their sites.
pub(crate) fn compile_admin(router: &Router, routes: &mut [RouteRt], sites: &[SiteRules], errors: &mut Vec<String>) {
    for (id, route) in router.route_ids().zip(routes) {
        let (Action::Stats(page), RouteRt::Stats(rt)) = (&router.route_config(id).action, route) else { continue };
        let acls = &sites[router.site_of(id).index()].acls;
        for c in &page.admin {
            match acls.condition(&c.text) {
                Ok(cond) => rt.admin.push(cond),
                Err(e) => errors.push(format!("{}:{}:{}: stats: admin: \"{}\": {}", c.file, c.line, c.col, c.text, e.message)),
            }
        }
    }
}

/// The key of the tokens: another one in each process. `None`: there are no random bytes, and so no tokens.
fn key() -> Option<&'static ring::hmac::Key> {
    static KEY: OnceLock<Option<ring::hmac::Key>> = OnceLock::new();
    let new = || {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).ok()?;
        Some(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret))
    };
    KEY.get_or_init(new).as_ref()
}

/// Who has a page open, as far as it is known here.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Visitor<'a> {
    /// The user who has logged in with a password.
    User(&'a str),
    /// The one with this client certificate (DER).
    Certified(&'a [u8]),
    /// A network, a token or another service has let him in, or the page is open to all.
    Nameless,
}

/// The tokens of a day are good on this day and on the next one: a page may stay open overnight, and whoever has
/// lost the right to see it does not know its token for ever. (In seconds.)
const DAY: u64 = 24 * 60 * 60;

/// What a token stands for: the page, who has it open, and the day.
fn meaning(number: usize, who: Visitor<'_>, day: u64) -> Vec<u8> {
    let (kind, name) = match who {
        Visitor::User(name) => ("user", name.as_bytes()),
        Visitor::Certified(cert) => ("certificate", cert),
        Visitor::Nameless => ("nobody", &b""[..]),
    };
    let mut m = format!("statistics page {number} day {day} {kind} ").into_bytes();
    m.extend_from_slice(name);
    m
}

/// What the page has in its forms for `who`, and nobody else can know. `now`: in seconds.
pub(crate) fn token(number: usize, who: Visitor<'_>, now: u64) -> Option<String> {
    let tag = ring::hmac::sign(key()?, &meaning(number, who, now / DAY));
    Some(tag.as_ref().iter().map(|b| format!("{b:02x}")).collect())
}

pub(crate) fn is_token(shown: &str, number: usize, who: Visitor<'_>, now: u64) -> bool {
    let hex = |b: u8| char::from(b).to_digit(16).map(|d| d as u8);
    let tag: Option<Vec<u8>> = shown.as_bytes().chunks(2).map(|two| Some(hex(two[0])? * 16 + hex(*two.get(1)?)?)).collect();
    let today = now / DAY;
    // (It compares in the same time wherever they differ.)
    key().zip(tag).is_some_and(|(key, tag)| [today, today.saturating_sub(1)].iter().any(|day| ring::hmac::verify(key, &meaning(number, who, *day), &tag).is_ok()))
}

/// Whether nothing says that a form comes from another place than `host`: `Sec-Fetch-Site`, `Origin`,
/// or, without one, `Referer`. (What is no browser sends none of them. Whether the address begins with `http` or
/// `https` says nothing here: another one before us may speak TLS with the browser, or not. A browser that does
/// tells the two apart by itself, in `Sec-Fetch-Site`.)
pub(crate) fn is_from_here(headers: &[Header<'_>], host: &[u8]) -> bool {
    let all = |name: &'static [u8]| headers.iter().filter(move |h| h.name.eq_ignore_ascii_case(name)).map(|h| h.value);
    let here = |url: &[u8]| {
        let rest = url.strip_prefix(b"https://").or_else(|| url.strip_prefix(b"http://"));
        let authority = rest.map(|r| &r[..r.iter().position(|b| matches!(b, b'/' | b'?' | b'#')).unwrap_or(r.len())]);
        !host.is_empty() && authority.is_some_and(|a| a.eq_ignore_ascii_case(host))
    };
    let from = if all(b"origin").next().is_some() { b"origin".as_slice() } else { b"referer" };
    all(b"sec-fetch-site").all(|site| matches!(site, b"same-origin" | b"none")) && all(from).all(here)
}

/// What is done with the form in `body`, which came to page `number` from `who` at `address`.
pub(crate) fn act_of(body: &[u8], number: usize, who: Visitor<'_>, now: u64, address: &dyn std::fmt::Display) -> Result<Act, Told> {
    let filled = ask::form_of(body);
    if !filled.token.is_some_and(|t| is_token(&t, number, who, now)) {
        return Err(Told::Denied);
    }
    let (backend, deed, servers) = filled.wish?;
    let who = match who {
        Visitor::User(user) => format!("user {user} at {address}"),
        Visitor::Certified(_) | Visitor::Nameless => format!("somebody at {address}"),
    };
    Ok(Act { backend, servers, deed, who })
}

pub(crate) fn is_post(method: &Method<'_>) -> bool {
    *method == Method::Post
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 20_000 * DAY + 5;
    const OPS: Visitor<'_> = Visitor::User("ops");

    #[test]
    fn a_token_is_for_one_page_and_one_visitor() {
        let t = token(1, OPS, NOW).unwrap();
        assert!(t.len() == 64 && is_token(&t, 1, OPS, NOW));
        for (number, who) in [(2, OPS), (1, Visitor::User("op")), (1, Visitor::User("")), (1, Visitor::Nameless), (1, Visitor::Certified(b"ops"))] {
            assert!(!is_token(&t, number, who, NOW), "{number} {who:?}");
        }
        for shown in ["", "0", "zz", &t[..62], &format!("{t}00"), &t.replace(|c: char| c.is_ascii_digit(), "a"), "é"] {
            assert!(!is_token(shown, 1, OPS, NOW), "{shown}");
        }
        assert_ne!(token(1, Visitor::Nameless, NOW), token(1, Visitor::User(""), NOW));
        assert_ne!(token(1, Visitor::Certified(b"a"), NOW), token(1, Visitor::Certified(b"b"), NOW));
    }

    #[test]
    fn a_token_is_good_for_a_day_and_not_for_ever() {
        for who in [OPS, Visitor::Certified(b"der"), Visitor::Nameless] {
            let t = token(1, who, NOW).unwrap();
            assert!([NOW, NOW + 60, NOW + DAY].iter().all(|now| is_token(&t, 1, who, *now)), "{who:?}");
            assert!([NOW + 2 * DAY, NOW + 300 * DAY, NOW - DAY].iter().all(|now| !is_token(&t, 1, who, *now)), "{who:?}");
        }
        assert!(is_token(&token(1, OPS, 0).unwrap(), 1, OPS, 0), "a clock that has not been set");
    }

    #[test]
    fn a_form_of_another_place_is_told_by_its_headers() {
        let from = |fields: &[(&str, &str)]| {
            let headers: Vec<Header<'_>> = fields.iter().map(|(n, v)| Header { name: n.as_bytes(), value: v.as_bytes() }).collect();
            is_from_here(&headers, b"lb.test:8404")
        };
        for fine in [
            &[][..],
            &[("Origin", "http://lb.test:8404")],
            &[("Origin", "https://LB.test:8404"), ("Sec-Fetch-Site", "same-origin")],
            &[("Referer", "http://lb.test:8404/haproxy?stats")],
            // With an `Origin` nobody looks at the other one.
            &[("Origin", "http://lb.test:8404"), ("Referer", "http://evil.test/")],
        ] {
            assert!(from(fine), "{fine:?}");
        }
        for foreign in [
            &[("Origin", "null")][..],
            &[("Origin", "http://evil.test")],
            &[("Origin", "http://lb.test")],
            &[("Origin", "http://lb.test:8404.evil.test")],
            &[("Origin", "http://lb.test:8404"), ("Origin", "http://evil.test")],
            &[("Origin", "ftp://lb.test:8404")],
            &[("Origin", "")],
            &[("Referer", "http://evil.test/?http://lb.test:8404/")],
            &[("Referer", "http://lb.test:8404@evil.test/")],
            &[("Sec-Fetch-Site", "cross-site")],
            &[("Origin", "http://lb.test:8404"), ("Sec-Fetch-Site", "same-site")],
            // The same name without TLS, as a browser sees it that has the page over TLS.
            &[("Origin", "http://lb.test:8404"), ("Sec-Fetch-Site", "cross-site")],
        ] {
            assert!(!from(foreign), "{foreign:?}");
        }
        assert!(!is_from_here(&[Header { name: b"origin", value: b"http://" }], b""));
    }

    #[test]
    fn without_the_right_token_a_form_says_nothing() {
        let body = |t: &str| format!("s=web1&action=drain&b=api&token={t}").into_bytes();
        let good = token(3, OPS, NOW).unwrap();
        let act = act_of(&body(&good), 3, OPS, NOW, &"10.0.0.1").unwrap();
        assert_eq!((act.backend.as_str(), act.who.as_str()), ("api", "user ops at 10.0.0.1"));
        assert_eq!(act_of(&body(&good), 3, Visitor::User("eve"), NOW, &""), Err(Told::Denied));
        assert_eq!(act_of(&body("x"), 3, OPS, NOW, &""), Err(Told::Denied));
        // Also when the rest is wrong: that is not for everybody to know.
        assert_eq!(act_of(b"s=web1&action=reboot&b=api", 3, OPS, NOW, &""), Err(Told::Denied));
    }
}
