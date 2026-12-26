//! The external agents (SPOE) of sites and routes: at which events they are asked, and what they ask for.

use std::sync::Arc;

use uniproxy_config::Config;
use uniproxy_config::model::{RuleText, Site};
use uniproxy_route::Router;
use uniproxy_rules::spoe::SpoeRegistry;
use uniproxy_rules::{Phase, RuleSet};

use super::{RouteRules, SiteRules};

/// Binds `send-spoe-group` and puts the questions of the events before the rules that may read the answers,
/// in the order of HAProxy (`flt_spoe.c`). The engines of a site are asked about the requests that come to
/// the site, whichever route takes them (`use_route`); those of a route about all that it takes. Returns
/// the `on-server-session` of each route.
pub(super) fn attach(
    config: &Config,
    router: &Router,
    registry: &SpoeRegistry,
    site_rules: &mut [SiteRules],
    route_rules: &mut [RouteRules],
    errors: &mut Vec<String>,
) -> Vec<RuleSet> {
    let sets = site_rules.iter_mut().flat_map(|s| [&mut s.req, &mut s.resp, &mut s.after]).chain(route_rules.iter_mut().flat_map(|r| [&mut r.req, &mut r.resp, &mut r.after]));
    for set in sets {
        if let Err(es) = set.bind_spoe(registry) {
            errors.extend(es.iter().map(|e| format!("{}: {}", e.pos, e.message)));
        }
    }
    let mut on_server: Vec<RuleSet> = (0..route_rules.len()).map(|_| RuleSet::empty(Phase::Request)).collect();
    if registry.is_empty() {
        return on_server;
    }
    let asked = |names: &[RuleText], event: &'static str, once: bool| -> Vec<_> {
        names.iter().filter_map(|e| registry.get(&e.text).cloned()).map(|engine| (Arc::clone(&engine), event, once)).collect()
    };
    for (site, rules) in config.sites.iter().zip(site_rules) {
        // In the short form the rules of the site are those of its only route.
        let short = matches!(&site.routes[..], [r, rest @ ..] if rest.iter().all(|r| r.for_copies) && r.name.is_none() && r.http_request.is_empty() && r.spoe.is_empty());
        let mut first = asked(&site.spoe, "on-client-session", true);
        first.extend(asked(&site.spoe, "on-frontend-http-request", false));
        let backend = asked(&site.spoe, "on-backend-http-request", false);
        if short {
            first.extend(backend);
        } else {
            rules.backend.prepend_spoe_events(backend);
        }
        rules.req.prepend_spoe_events(first);
        rules.switching.prepend_spoe_events(asked(&site.spoe, "on-switching-rules", false));
        rules.on_server.prepend_spoe_events(asked(&site.spoe, "on-server-session", false));
        rules.on_response.prepend_spoe_events(asked(&site.spoe, "on-http-response", false));
    }
    for (id, (rules, on_server)) in router.route_ids().zip(route_rules.iter_mut().zip(&mut on_server)) {
        let names = &router.route_config(id).spoe;
        rules.req.prepend_spoe_events(asked(names, "on-backend-http-request", false));
        on_server.prepend_spoe_events(asked(names, "on-server-session", false));
        rules.resp.prepend_spoe_events(asked(names, "on-http-response", false));
    }
    on_server
}

/// `rules`, and what the messages say that go to the engines `attached` and to those that the rules name:
/// who asks an agent about a body has to wait for it as a rule does.
pub(super) fn with_messages<'c>(config: &'c Config, attached: &[RuleText], rules: &'c [RuleText]) -> Vec<&'c RuleText> {
    let named = |text: &'c RuleText| {
        let mut words = text.text.split_whitespace();
        (words.next() == Some("send-spoe-group")).then(|| words.next()).flatten()
    };
    let mut texts: Vec<&RuleText> = rules.iter().collect();
    for engine in &config.spoe {
        if attached.iter().any(|a| a.text == engine.name) || rules.iter().filter_map(named).any(|name| name == engine.name) {
            texts.extend(engine.messages.iter().flat_map(|m| m.args.iter().map(|a| &a.expr).chain(&m.cond).chain(m.acls.iter().map(|a| &a.body))));
        }
    }
    texts
}

/// The same for the responses of a site and its routes.
pub(super) fn for_responses<'c>(config: &'c Config, site: &'c Site) -> Vec<&'c RuleText> {
    let of_routes = site.routes.iter().flat_map(|r| with_messages(config, &r.spoe, &r.http_response));
    with_messages(config, &site.spoe, &site.http_response).into_iter().chain(of_routes).collect()
}
