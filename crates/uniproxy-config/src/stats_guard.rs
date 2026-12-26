//! Whether anything stands between a statistics page and whoever asks for it. This looks at what is
//! written, for the one who has forgotten it. It proves nothing about a condition that is wrong.

use crate::model::{AuthUse, NamedText, Route, RuleText, Site, StatsPage};

/// What tells who a client is: its address, its password or its certificate.
const IDENTITY: &[&str] = &["src", "fc_src", "src_is_local", "fc_src_is_local", "http_auth", "http_auth_group", "http_auth_bearer", "ssl_fc_has_crt"];

/// Actions that let nobody through.
const REFUSALS: &[&str] = &["auth", "deny", "reject", "silent-drop", "tarpit"];

/// Whether the page of `route` asks who the client is: by a rule of the site, of the route or of the
/// listener (`front`, with its ACLs), by the condition of the route, a certificate or a service.
pub fn is_guarded(site: &Site, route: &Route, front: &[RuleText], front_acls: &[NamedText]) -> bool {
    let asks_service = match &route.forward_auth {
        AuthUse::On(_) => true,
        AuthUse::Off => false,
        AuthUse::Unset => matches!(site.forward_auth, AuthUse::On(_)),
    };
    asks_service
        || site.client_auth.as_ref().is_some_and(|c| c.required)
        || route.matcher.cond.as_ref().is_some_and(|c| admits_known(&c.text, &site.acls))
        || site.http_request.iter().chain(&route.http_request).any(|r| refuses_unknown(&r.text, &site.acls))
        // (The first word says when: `connection`, `session`.)
        || front.iter().any(|r| refuses_unknown(r.text.trim_start().split_once(char::is_whitespace).map_or("", |(_, rule)| rule), front_acls))
}

/// Whether one of the conditions of `admin` asks who the client is.
pub fn admin_is_guarded(page: &StatsPage, acls: &[NamedText]) -> bool {
    page.admin.iter().any(|c| admits_known(&c.text, acls))
}

/// `if <known>` or `unless <not known>`.
fn admits_known(cond: &str, acls: &[NamedText]) -> bool {
    match cond.trim_start().split_once(char::is_whitespace) {
        Some(("if", cond)) => names_client(cond, false, acls),
        Some(("unless", cond)) => names_client(cond, true, acls),
        _ => false,
    }
}

/// A rule that turns away everybody but those it knows.
fn refuses_unknown(rule: &str, acls: &[NamedText]) -> bool {
    let mut words = rule.split_whitespace();
    if !words.next().is_some_and(|action| REFUSALS.contains(&action)) {
        return false;
    }
    let mut rest = words.skip_while(|w| !matches!(*w, "if" | "unless"));
    match rest.next() {
        None => true,
        Some(word) => names_client(&rest.collect::<Vec<_>>().join(" "), word == "if", acls),
    }
}

/// Whether a term of the condition, negated or not, asks who the client is.
fn names_client(cond: &str, negated: bool, acls: &[NamedText]) -> bool {
    let mut words = cond.split_whitespace();
    let mut not = false;
    while let Some(word) = words.next() {
        let bare = word.trim_start_matches('!');
        not ^= (word.len() - bare.len()) % 2 == 1;
        let known = match bare {
            "" => continue,
            "||" | "or" => false,
            "{" => {
                let known = words.next().is_some_and(asks_who);
                words.by_ref().take_while(|w| *w != "}").for_each(drop);
                known
            }
            "LOCALHOST" => true,
            name => acls.iter().filter(|a| a.name == name).any(|a| a.body.text.split_whitespace().next().is_some_and(asks_who)),
        };
        if known && not == negated {
            return true;
        }
        not = false;
    }
    false
}

/// `src`, `src,ipmask(24)`, `http_auth(list)`, `ssl_c_s_dn(cn)`...
fn asks_who(fetch: &str) -> bool {
    let name = fetch.split(['(', ',']).next().unwrap_or("");
    IDENTITY.contains(&name) || name.starts_with("ssl_c_")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acl(name: &str, body: &str) -> NamedText {
        NamedText { name: name.into(), body: RuleText { text: body.into(), file: String::new(), line: 1, col: 1 } }
    }

    #[test]
    fn a_rule_that_lets_in_only_those_it_knows_is_a_guard() {
        let acls = [acl("office", "src 10.0.0.0/8"), acl("page", "path /stats")];
        for (rule, guards) in [
            ("auth realm Stats unless { http_auth(ops) }", true),
            ("auth", true),
            ("deny", true),
            ("deny unless { src 10.0.0.0/8 }", true),
            ("deny if !{ src 10.0.0.0/8 }", true),
            ("deny if ! { src 10.0.0.0/8 }", true),
            ("deny status 404 unless office", true),
            ("deny if page !office", true),
            ("reject unless { ssl_c_used }", true),
            // These turn away a few and let everybody else in.
            ("deny if { src 192.0.2.7 }", false),
            ("deny if office", false),
            ("deny unless page", false),
            ("deny if { path_beg /admin }", false),
            ("deny if { src_conn_rate gt 100 }", false),
            ("set-header x-src unless { src 10.0.0.0/8 }", false),
            ("", false),
        ] {
            assert_eq!(refuses_unknown(rule, &acls), guards, "{rule}");
        }
    }

    #[test]
    fn a_condition_that_only_those_fit_who_are_known_is_a_guard() {
        let acls = [acl("office", "src,ipmask(8) 10.0.0.0")];
        for (cond, guards) in [
            ("if { src 10.0.0.0/8 }", true),
            ("if { path /x } office", true),
            ("if LOCALHOST", true),
            ("unless !office", true),
            ("if !office", false),
            ("unless office", false),
            ("if { always_true }", false),
            ("if", false),
        ] {
            assert_eq!(admits_known(cond, &acls), guards, "{cond}");
        }
    }
}
