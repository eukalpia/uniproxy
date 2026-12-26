//! Whether anything stands between a statistics page and whoever asks for it. This looks at what is
//! written, for the one who has forgotten it. It proves nothing about a condition that is wrong.

use std::ops::Not;

use crate::model::{Action, AuthUse, NamedText, PathMatch, Route, RuleText, Site, StatsPage};

/// What tells who a client is: its address, its password or its certificate.
const IDENTITY: &[&str] = &["src", "fc_src", "src_is_local", "fc_src_is_local", "http_auth", "http_auth_group", "http_auth_bearer", "ssl_fc_has_crt"];

/// Those of them that are true or false: true of a client that is known.
const TRUE_OR_FALSE: &[&str] = &["src_is_local", "fc_src_is_local", "http_auth", "ssl_fc_has_crt", "ssl_c_used"];

/// What a client without a certificate has as well: 0, as if all was well.
const NO_IDENTITY: &[&str] = &["ssl_c_verify", "ssl_c_err", "ssl_c_ca_err", "ssl_c_ca_err_depth"];

/// Actions that let nobody through.
const REFUSALS: &[&str] = &["auth", "deny", "reject", "silent-drop", "tarpit"];
/// Those after which the rest of the list is not asked.
const PASSES: &[&str] = &["accept", "allow"];

/// Whether the page of `route` asks who the client is: by a rule of the site, of the route or of the
/// listener (`front`, with its ACLs), by the condition of the route, a certificate or a service.
pub fn is_guarded(site: &Site, route: &Route, front: &[RuleText], front_acls: &[NamedText]) -> bool {
    let asks_service = match &route.forward_auth {
        AuthUse::On(_) => true,
        AuthUse::Off => false,
        AuthUse::Unset => matches!(site.forward_auth, AuthUse::On(_)),
    };
    let own = Of { acls: &site.acls, page: Page::of(route) };
    // (The first word says when, and each time has its own list.)
    let of_front = |when: &str| {
        let rules = front.iter().filter_map(|r| r.text.trim_start().split_once(char::is_whitespace)).filter(|(first, _)| *first == when);
        Of { acls: front_acls, page: own.page }.turns_away(rules.map(|(_, rule)| rule))
    };
    asks_service
        || site.client_auth.as_ref().is_some_and(|c| c.required && c.ignored.is_none())
        || route.matcher.cond.as_ref().is_some_and(|c| own.admits_only_known(&c.text))
        || [&site.http_request, &route.http_request].iter().any(|rules| own.turns_away(rules.iter().map(|r| r.text.as_str())))
        || ["connection", "session", "content"].into_iter().any(of_front)
}

/// Whether each of the conditions of `admin` asks who the client is: one that is met is enough.
pub fn admin_is_guarded(page: &StatsPage, acls: &[NamedText]) -> bool {
    let own = Of { acls, page: Page { uri: &page.uri, path: None } };
    !page.admin.is_empty() && page.admin.iter().all(|c| own.admits_only_known(&c.text))
}

/// Which requests get to the page.
#[derive(Clone, Copy)]
struct Page<'a> {
    /// The path and the query begin with this.
    uri: &'a str,
    /// The whole path, if there is only one.
    path: Option<&'a str>,
}

impl Page<'_> {
    fn of(route: &Route) -> Page<'_> {
        let Action::Stats(page) = &route.action else { return Page { uri: "", path: None } };
        let of_route = if let PathMatch::Exact(path) = &route.matcher.path { Some(path.as_str()) } else { None };
        Page { uri: &page.uri, path: page.uri.split_once('?').map(|(path, _)| path).or(of_route) }
    }
}

/// When a term of a condition is met by a request for the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Met {
    /// If it is clear who asks.
    Known,
    /// If it is not.
    Strangers,
    Always,
    Never,
    /// Nobody can tell from here.
    Sometimes,
}

impl Not for Met {
    type Output = Met;
    fn not(self) -> Met {
        match self {
            Met::Known => Met::Strangers,
            Met::Strangers => Met::Known,
            Met::Always => Met::Never,
            Met::Never => Met::Always,
            Met::Sometimes => Met::Sometimes,
        }
    }
}

/// A condition: groups of terms, of which one has to be met with all of its terms.
struct Cond(Vec<Vec<Met>>);

impl Cond {
    /// Whether it asks who the client is.
    fn asks(&self) -> bool {
        self.0.iter().flatten().any(|t| matches!(t, Met::Known | Met::Strangers))
    }

    /// Whether everybody meets it who is not known.
    fn all_strangers(&self) -> bool {
        self.0.iter().any(|terms| terms.iter().all(|t| matches!(t, Met::Strangers | Met::Always)))
    }

    /// Whether nobody does.
    fn no_stranger(&self) -> bool {
        self.0.iter().all(|terms| terms.iter().any(|t| matches!(t, Met::Known | Met::Never)))
    }
}

/// What the names in a condition mean, and what it is about.
#[derive(Clone, Copy)]
struct Of<'a> {
    acls: &'a [NamedText],
    page: Page<'a>,
}

impl Of<'_> {
    /// `if <known>` or `unless <not known>`.
    fn admits_only_known(self, cond: &str) -> bool {
        let Some((word, cond)) = cond.trim_start().split_once(char::is_whitespace) else { return false };
        let cond = self.cond(cond);
        cond.asks() && if word == "if" { cond.no_stranger() } else { cond.all_strangers() }
    }

    /// Whether these rules, one after the other, leave nobody but those they know.
    fn turns_away<'r>(self, rules: impl Iterator<Item = &'r str>) -> bool {
        for rule in rules {
            let mut words = rule.split_whitespace();
            let Some(action) = words.next() else { continue };
            let mut rest = words.skip_while(|w| !matches!(*w, "if" | "unless"));
            let when = rest.next().map(|word| (word == "if", self.cond(&rest.collect::<Vec<_>>().join(" "))));
            // (One stranger who may get through here is enough.)
            if PASSES.contains(&action) && !when.as_ref().is_some_and(|(holds, c)| if *holds { c.no_stranger() } else { c.all_strangers() }) {
                return false;
            }
            if REFUSALS.contains(&action) && when.is_none_or(|(holds, c)| c.asks() && if holds { c.all_strangers() } else { c.no_stranger() }) {
                return true;
            }
        }
        false
    }

    fn cond(self, text: &str) -> Cond {
        let mut words = text.split_whitespace();
        let (mut groups, mut not) = (vec![Vec::new()], false);
        while let Some(word) = words.next() {
            let bare = word.trim_start_matches('!');
            not ^= (word.len() - bare.len()) % 2 == 1;
            let met = match bare {
                "" => continue,
                "||" | "or" => {
                    groups.push(Vec::new());
                    not = false;
                    continue;
                }
                "{" => self.met(&words.by_ref().take_while(|w| *w != "}").collect::<Vec<_>>()),
                name => self.named(name),
            };
            if let Some(group) = groups.last_mut() {
                group.push(if not { !met } else { met });
            }
            not = false;
        }
        Cond(groups)
    }

    /// An ACL with several bodies is met by any of them.
    fn named(self, name: &str) -> Met {
        let mut bodies = self.acls.iter().filter(|a| a.name == name).map(|a| self.met(&a.body.text.split_whitespace().collect::<Vec<_>>())).peekable();
        if bodies.peek().is_none() {
            return match name {
                "LOCALHOST" => Met::Known,
                "TRUE" => Met::Always,
                "FALSE" => Met::Never,
                _ => Met::Sometimes,
            };
        }
        bodies.fold(Met::Never, |one, other| match (one, other) {
            (Met::Always, _) | (_, Met::Always) => Met::Always,
            (Met::Never, met) | (met, Met::Never) => met,
            (Met::Known, Met::Known) => Met::Known,
            _ => Met::Sometimes,
        })
    }

    /// `src 10.0.0.0/8`, `src,ipmask(24) 10.0.0.0`, `http_auth(list)`, `ssl_c_s_dn(cn) -m str x`, `path_beg /stats`...
    fn met(self, words: &[&str]) -> Met {
        let Some((fetch, rest)) = words.split_first() else { return Met::Sometimes };
        let name = fetch.split(['(', ',']).next().unwrap_or("");
        if IDENTITY.contains(&name) || (name.starts_with("ssl_c_") && !NO_IDENTITY.contains(&name)) {
            return identity(name, fetch, rest);
        }
        match *fetch {
            "always_true" => Met::Always,
            "always_false" => Met::Never,
            "path" => self.at(rest, false, self.page.path),
            "path_beg" => self.at(rest, true, self.page.path),
            "url_beg" => self.at(rest, true, None),
            _ => Met::Sometimes,
        }
    }

    /// Whether what is asked for is one of the values of `words`, or begins with one. `whole`: all of it, if
    /// that is known.
    fn at(self, words: &[&str], mut begins: bool, whole: Option<&str>) -> Met {
        let (mut any_case, mut values) = (false, Vec::new());
        let mut words = words.iter();
        while let Some(word) = words.next() {
            match *word {
                "-i" if values.is_empty() => any_case = true,
                "-m" if values.is_empty() => match words.next() {
                    Some(&"beg") => begins = true,
                    Some(&"str") => begins = false,
                    _ => return Met::Sometimes,
                },
                "--" if values.is_empty() => {}
                flag if values.is_empty() && flag.starts_with('-') => return Met::Sometimes,
                value => values.push(value.trim_matches(['"', '\''])),
            }
        }
        let same = |text: &str| if any_case { text.to_ascii_lowercase() } else { text.to_owned() };
        let (is, open) = (same(whole.unwrap_or(self.page.uri)), whole.is_none());
        let values: Vec<String> = values.into_iter().map(same).collect();
        // What it may go on with is not known: it is certain what it begins with, and what it does not begin with.
        if values.iter().any(|v| if begins { is.starts_with(v.as_str()) } else { !open && is == *v }) {
            Met::Always
        } else if open && values.iter().any(|v| v.starts_with(is.as_str())) {
            Met::Sometimes
        } else {
            Met::Never
        }
    }
}

/// When a term about who the client is is met: `fetch` with its converters, and what it is compared with.
fn identity(name: &str, fetch: &str, words: &[&str]) -> Met {
    let turned = fetch.split(',').filter(|converter| *converter == "not").count();
    if TRUE_OR_FALSE.contains(&name) {
        let met = match words {
            [] | ["1"] => Met::Known,
            ["0"] => Met::Strangers,
            _ => return Met::Sometimes,
        };
        return if turned % 2 == 1 { !met } else { met };
    }
    // Every client has an address, and anybody can send a token. Only a certificate says something by being there.
    let is_there = words.windows(2).any(|w| w == ["-m", "found"]) && !name.starts_with("ssl_c_");
    let is_any = matches!(name, "src" | "fc_src") && words.iter().any(|w| w.ends_with("/0"));
    if is_there || is_any || turned > 0 || words == ["0"] { Met::Sometimes } else { Met::Known }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acl(name: &str, body: &str) -> NamedText {
        NamedText { name: name.into(), body: RuleText { text: body.into(), file: String::new(), line: 1, col: 1 } }
    }

    const PAGE: Page<'_> = Page { uri: "/stats", path: None };

    fn of(acls: &[NamedText]) -> Of<'_> {
        Of { acls, page: PAGE }
    }

    #[test]
    fn a_rule_that_lets_in_only_those_it_knows_is_a_guard() {
        let acls = [acl("office", "src 10.0.0.0/8"), acl("page", "path_beg /stats"), acl("other", "path /x"), acl("two", "src 10.0.0.0/8"), acl("two", "path_beg /stats")];
        for (rule, guards) in [
            ("auth realm Stats unless { http_auth(ops) }", true),
            ("auth", true),
            ("deny", true),
            ("deny unless { src 10.0.0.0/8 }", true),
            ("deny if !{ src 10.0.0.0/8 }", true),
            ("deny if ! { src 10.0.0.0/8 }", true),
            ("deny status 404 unless office", true),
            ("deny if page !office", true),
            ("deny if !other !office", true),
            ("deny if !office !{ http_auth(ops) }", true),
            ("deny if { always_true } !office", true),
            ("deny if other || !office", true),
            ("deny unless other || office", true),
            ("deny unless office || { http_auth(ops) }", true),
            ("deny if { path_beg -i /STATS } !office", true),
            ("deny if { path -m beg /s /t } !office", true),
            ("deny if { url_beg /stat } !office", true),
            ("reject unless { ssl_c_used }", true),
            ("deny unless { ssl_c_used 1 } { ssl_c_verify 0 }", true),
            // These turn away a few and let everybody else in.
            ("deny if { src 192.0.2.7 }", false),
            ("deny if office", false),
            ("deny unless page", false),
            ("deny if { path_beg /admin }", false),
            ("deny if { src_conn_rate gt 100 }", false),
            ("set-header x-src unless { src 10.0.0.0/8 }", false),
            ("", false),
            ("deny if { ssl_c_used 0 }", true),
            ("deny if { http_auth(ops),not }", true),
            ("deny unless { ssl_fc_has_crt 1 }", true),
            ("deny unless { http_auth_bearer,jwt_verify(txn.alg,key.pem) 1 }", true),
            ("deny unless { ssl_c_s_dn(cn) -m found }", true),
            // The other way round, and what is true of everybody.
            ("deny unless { ssl_c_used 0 }", false),
            ("deny unless { http_auth(ops),not }", false),
            ("deny if { src_is_local,not,not }", false),
            ("deny unless { src -m found }", false),
            ("deny unless { src 0.0.0.0/0 ::/0 }", false),
            ("deny unless { http_auth_bearer -m found }", false),
            ("deny unless { http_auth_bearer,jwt_verify(txn.alg,key.pem) 0 }", false),
            // Who shows no certificate has made no mistake with it.
            ("deny unless { ssl_c_verify 0 }", false),
            ("deny if { ssl_c_err gt 0 }", false),
            // These are about something else, or let others in as well.
            ("deny if { path_beg /internal } !office", false),
            ("deny if { dst_port 8443 } !office", false),
            ("deny if { method POST } !office", false),
            ("deny if { path_beg -f list } !office", false),
            ("deny if office !{ http_auth(ops) }", false),
            ("deny unless office || { always_true }", false),
            ("deny unless office or page", false),
            ("deny unless two", false),
            // The page is at /stats;csv as well.
            ("deny if { path /stats } !office", false),
        ] {
            assert_eq!(of(&acls).turns_away([rule].into_iter()), guards, "{rule}");
        }
    }

    #[test]
    fn a_page_with_one_path_is_guarded_by_a_rule_for_that_path() {
        for (uri, path) in [("/haproxy?stats", "/haproxy"), ("/stats", "/stats")] {
            let of = Of { acls: &[], page: Page { uri, path: Some(path) } };
            assert!(of.turns_away([format!("deny if {{ path {path} }} !{{ src 10.0.0.0/8 }}").as_str()].into_iter()));
            assert!(!of.turns_away(["deny if { path /x } !{ src 10.0.0.0/8 }"].into_iter()));
        }
    }

    #[test]
    fn what_is_let_through_before_is_not_asked() {
        let acls = [acl("office", "src 10.0.0.0/8")];
        for (first, guards) in [
            ("allow", false),
            ("allow if { path_beg /stats }", false),
            ("allow unless { path_beg /admin }", false),
            ("allow if !office", false),
            // Whoever sends that gets through, and he chooses what he sends.
            ("allow if { method GET }", false),
            ("allow if { path /stats }", false),
            ("allow unless { hdr(x-deny) 1 }", false),
            ("allow if office || { method GET }", false),
            ("allow if { ssl_c_used 0 }", false),
            ("allow if { http_auth(ops),not }", false),
            ("allow if { src -m found }", false),
            ("allow if { ssl_c_used,not } office", true),
            ("allow if { method GET } office", true),
            ("allow unless !office", true),
            ("allow if office", true),
            ("allow if { path /health }", true),
            ("allow if { path_beg /stats } office", true),
            ("set-var(txn.x) int(1)", true),
        ] {
            assert_eq!(of(&acls).turns_away([first, "deny unless office"].into_iter()), guards, "{first}");
        }
    }

    #[test]
    fn a_condition_that_only_those_fit_who_are_known_is_a_guard() {
        let acls = [acl("office", "src,ipmask(8) 10.0.0.0")];
        for (cond, guards) in [
            ("if { src 10.0.0.0/8 }", true),
            ("if { path /x } office", true),
            ("if LOCALHOST", true),
            ("if LOCALHOST || office", true),
            ("unless !office", true),
            ("unless !office || { path /x }", true),
            ("if !office", false),
            ("unless office", false),
            ("if { always_true }", false),
            ("if office || { path /stats }", false),
            ("if office or { always_true }", false),
            ("unless !office { method POST }", false),
            ("if", false),
        ] {
            assert_eq!(of(&acls).admits_only_known(cond), guards, "{cond}");
        }
    }
}
