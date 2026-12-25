use crate::support;

use support::{backend_name, config, headers, proxy_action, redirect_action, site};
use uniproxy_config::model::{PathMatch, ValueMatch};
use uniproxy_route::{RequestView, Router, SiteId};

fn get(r: &Router, s: SiteId, method: &[u8], path: &[u8], query: &[u8], hs: &[(&str, &str)]) -> Option<String> {
    let h = headers(hs);
    let req = RequestView { method, path, query, headers: &h };
    r.route(s, &req).map(|id| backend_name(r.action(id)).to_string())
}

fn one_site(routes: Vec<uniproxy_config::model::Route>) -> Router {
    Router::build(&config(vec![site("example.com", routes)]))
}

fn sid(r: &Router) -> SiteId {
    r.site(b"example.com").unwrap()
}

fn exact(p: &str, be: &str) -> uniproxy_config::model::Route {
    support::proxy_route(PathMatch::Exact(p.to_string()), be)
}

fn prefix(p: &str, be: &str) -> uniproxy_config::model::Route {
    support::proxy_route(PathMatch::Prefix(p.to_string()), be)
}

#[test]
fn first_matching_route_in_config_order_wins() {
    let r = one_site(vec![prefix("/v1", "first"), prefix("/v1", "second")]);
    assert_eq!(get(&r, sid(&r), b"GET", b"/v1/x", b"", &[]).as_deref(), Some("first"));
}

#[test]
fn route_order_is_declaration_order_not_specificity() {
    // Широкий префикс объявлен раньше точного: побеждает широкий (как у Caddy и Traefik).
    let r = one_site(vec![prefix("", "catch"), exact("/a", "exact")]);
    assert_eq!(get(&r, sid(&r), b"GET", b"/a", b"", &[]).as_deref(), Some("catch"));
    let r2 = one_site(vec![exact("/a", "exact"), prefix("", "catch")]);
    assert_eq!(get(&r2, sid(&r2), b"GET", b"/a", b"", &[]).as_deref(), Some("exact"));
}

#[test]
fn exact_path_matches_only_the_whole_path() {
    let r = one_site(vec![exact("/a", "x")]);
    let s = sid(&r);
    assert_eq!(get(&r, s, b"GET", b"/a", b"", &[]).as_deref(), Some("x"));
    assert!(get(&r, s, b"GET", b"/a/", b"", &[]).is_none());
    assert!(get(&r, s, b"GET", b"/ab", b"", &[]).is_none());
    assert!(get(&r, s, b"GET", b"/", b"", &[]).is_none());
}

#[test]
fn prefix_matches_segment_children_only() {
    let r = one_site(vec![prefix("/v1", "api")]);
    let s = sid(&r);
    assert_eq!(get(&r, s, b"GET", b"/v1/", b"", &[]).as_deref(), Some("api"));
    assert_eq!(get(&r, s, b"GET", b"/v1/x/y", b"", &[]).as_deref(), Some("api"));
}

#[test]
fn prefix_matches_bare_prefix_but_not_partial_segment() {
    // `/v1/*` совпадает с `/v1` (как PathPrefix в Traefik и как обещает docs/config.md),
    // но не с `/v1x` и `/v10/`.
    let r = one_site(vec![prefix("/v1", "api")]);
    let s = sid(&r);
    assert_eq!(get(&r, s, b"GET", b"/v1", b"", &[]).as_deref(), Some("api"));
    assert!(get(&r, s, b"GET", b"/v1x", b"", &[]).is_none());
    assert!(get(&r, s, b"GET", b"/v10/", b"", &[]).is_none());
}

#[test]
fn empty_prefix_matches_every_path() {
    let r = one_site(vec![prefix("", "all")]);
    let s = sid(&r);
    assert_eq!(get(&r, s, b"GET", b"/", b"", &[]).as_deref(), Some("all"));
    assert_eq!(get(&r, s, b"GET", b"/anything/at/all", b"", &[]).as_deref(), Some("all"));
    assert_eq!(get(&r, s, b"OPTIONS", b"*", b"", &[]).as_deref(), Some("all"));
}

#[test]
fn query_is_not_part_of_the_path() {
    let r = one_site(vec![exact("/a", "x")]);
    assert_eq!(get(&r, sid(&r), b"GET", b"/a", b"b=1", &[]).as_deref(), Some("x"));
}

#[test]
fn method_matcher_is_case_sensitive_and_exact() {
    let r = one_site(vec![support::route(
        PathMatch::Prefix(String::new()),
        vec!["GET".into(), "POST".into()],
        vec![],
        vec![],
        proxy_action("m"),
    )]);
    let s = sid(&r);
    assert_eq!(get(&r, s, b"GET", b"/", b"", &[]).as_deref(), Some("m"));
    assert_eq!(get(&r, s, b"POST", b"/", b"", &[]).as_deref(), Some("m"));
    assert!(get(&r, s, b"PUT", b"/", b"", &[]).is_none());
    assert!(get(&r, s, b"get", b"/", b"", &[]).is_none());
}

#[test]
fn empty_methods_matches_any_method() {
    let r = one_site(vec![prefix("", "any")]);
    assert_eq!(get(&r, sid(&r), b"BREW", b"/", b"", &[]).as_deref(), Some("any"));
}

#[test]
fn header_present_requires_the_header() {
    let r = one_site(vec![support::route(
        PathMatch::Prefix(String::new()),
        vec![],
        vec![("x-api-key".into(), ValueMatch::Present)],
        vec![],
        proxy_action("keyed"),
    )]);
    let s = sid(&r);
    assert_eq!(get(&r, s, b"GET", b"/", b"", &[("X-API-Key", "")]).as_deref(), Some("keyed"));
    assert!(get(&r, s, b"GET", b"/", b"", &[("x-other", "1")]).is_none());
}

#[test]
fn header_exact_requires_equal_value_case_sensitive() {
    let r = one_site(vec![support::route(
        PathMatch::Prefix(String::new()),
        vec![],
        vec![("x-tenant".into(), ValueMatch::Exact("Acme".into()))],
        vec![],
        proxy_action("acme"),
    )]);
    let s = sid(&r);
    assert_eq!(get(&r, s, b"GET", b"/", b"", &[("X-Tenant", "Acme")]).as_deref(), Some("acme"));
    assert!(get(&r, s, b"GET", b"/", b"", &[("x-tenant", "acme")]).is_none());
    assert!(get(&r, s, b"GET", b"/", b"", &[]).is_none());
}

#[test]
fn query_present_and_exact() {
    let r = one_site(vec![
        support::route(
            PathMatch::Prefix(String::new()),
            vec![],
            vec![],
            vec![("beta".into(), ValueMatch::Present)],
            proxy_action("beta"),
        ),
        support::route(
            PathMatch::Prefix(String::new()),
            vec![],
            vec![],
            vec![("fmt".into(), ValueMatch::Exact("json".into()))],
            proxy_action("json"),
        ),
    ]);
    let s = sid(&r);
    assert_eq!(get(&r, s, b"GET", b"/", b"x=1&beta", &[]).as_deref(), Some("beta"));
    assert_eq!(get(&r, s, b"GET", b"/", b"beta=", &[]).as_deref(), Some("beta"));
    assert_eq!(get(&r, s, b"GET", b"/", b"fmt=json", &[]).as_deref(), Some("json"));
    assert!(get(&r, s, b"GET", b"/", b"fmt=xml", &[]).is_none());
    assert!(get(&r, s, b"GET", b"/", b"", &[]).is_none());
}

#[test]
fn query_matches_when_any_occurrence_matches() {
    let r = one_site(vec![support::route(
        PathMatch::Prefix(String::new()),
        vec![],
        vec![],
        vec![("k".into(), ValueMatch::Exact("2".into()))],
        proxy_action("k2"),
    )]);
    assert_eq!(get(&r, sid(&r), b"GET", b"/", b"k=1&k=2", &[]).as_deref(), Some("k2"));
}

#[test]
fn query_is_matched_raw_without_percent_decoding() {
    let r = one_site(vec![support::route(
        PathMatch::Prefix(String::new()),
        vec![],
        vec![],
        vec![("q".into(), ValueMatch::Exact("a b".into()))],
        proxy_action("q"),
    )]);
    let s = sid(&r);
    assert!(get(&r, s, b"GET", b"/", b"q=a%20b", &[]).is_none());
    assert!(get(&r, s, b"GET", b"/", b"q=a b", &[]).is_some());
}

#[test]
fn all_matchers_must_hold() {
    let r = one_site(vec![support::route(
        PathMatch::Exact("/p".into()),
        vec!["POST".into()],
        vec![("x-a".into(), ValueMatch::Present)],
        vec![("q".into(), ValueMatch::Present)],
        proxy_action("all"),
    )]);
    let s = sid(&r);
    assert_eq!(get(&r, s, b"POST", b"/p", b"q=1", &[("x-a", "1")]).as_deref(), Some("all"));
    assert!(get(&r, s, b"GET", b"/p", b"q=1", &[("x-a", "1")]).is_none());
    assert!(get(&r, s, b"POST", b"/p", b"", &[("x-a", "1")]).is_none());
    assert!(get(&r, s, b"POST", b"/p", b"q=1", &[]).is_none());
    assert!(get(&r, s, b"POST", b"/q", b"q=1", &[("x-a", "1")]).is_none());
}

#[test]
fn no_matching_route_returns_none() {
    let r = one_site(vec![exact("/only", "x")]);
    assert!(get(&r, sid(&r), b"GET", b"/other", b"", &[]).is_none());
}

#[test]
fn routes_do_not_leak_between_sites() {
    let r = Router::build(&config(vec![
        site("a.test", vec![prefix("", "a")]),
        site("b.test", vec![prefix("", "b")]),
    ]));
    let a = r.site(b"a.test").unwrap();
    let b = r.site(b"b.test").unwrap();
    assert_eq!(get(&r, a, b"GET", b"/", b"", &[]).as_deref(), Some("a"));
    assert_eq!(get(&r, b, b"GET", b"/", b"", &[]).as_deref(), Some("b"));
}

#[test]
fn route_ids_are_unique_across_sites_and_resolve_to_their_action() {
    let r = Router::build(&config(vec![
        site("a.test", vec![prefix("/x", "a1"), prefix("", "a2")]),
        site("b.test", vec![redirect_route("/y", "https://b.test/new")]),
    ]));
    let a = r.site(b"a.test").unwrap();
    let b = r.site(b"b.test").unwrap();
    let h = headers(&[]);
    let a2 = r
        .route(a, &RequestView { method: b"GET", path: b"/zz", query: b"", headers: &h })
        .unwrap();
    let b1 = r
        .route(b, &RequestView { method: b"GET", path: b"/y", query: b"", headers: &h })
        .unwrap();
    assert_ne!(a2, b1);
    assert_eq!(backend_name(r.action(a2)), "a2");
    assert!(matches!(r.action(b1), uniproxy_config::model::Action::Redirect(_)));
}

fn redirect_route(p: &str, to: &str) -> uniproxy_config::model::Route {
    support::route(PathMatch::Exact(p.to_string()), vec![], vec![], vec![], redirect_action(to))
}

#[test]
fn route_config_exposes_header_rules() {
    let mut rt = prefix("", "h");
    rt.headers.set.push(("x-a".into(), "b".into()));
    let r = one_site(vec![rt]);
    let h = headers(&[]);
    let id = r
        .route(sid(&r), &RequestView { method: b"GET", path: b"/", query: b"", headers: &h })
        .unwrap();
    assert_eq!(r.route_config(id).headers.set, vec![("x-a".to_string(), "b".to_string())]);
}

#[test]
fn suspicious_path_never_routes() {
    let r = one_site(vec![prefix("", "catch-all")]);
    let s = sid(&r);
    assert!(get(&r, s, b"GET", b"/public/../admin", b"", &[]).is_none());
    assert!(get(&r, s, b"GET", b"/a%2fb", b"", &[]).is_none());
    assert_eq!(get(&r, s, b"GET", b"/public/a", b"", &[]).as_deref(), Some("catch-all"));
}

#[test]
fn router_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Router>();
}

/// A server may take each of these for `/admin`: they are not to come to it by the route for the rest.
#[test]
fn a_route_is_not_walked_around_by_another_spelling() {
    let r = one_site(vec![exact("/admin", "guarded"), prefix("/admin", "guarded"), prefix("/%d0%bf/x", "ru"), prefix("", "open")]);
    let to = |path: &str| get(&r, sid(&r), b"GET", path.as_bytes(), b"", &[]);
    for path in ["/admin", "//admin", "/%61dmin/x", "/admin;v=1", "/admin;v=1/x", "/;a/admin/", "///admin//x"] {
        assert_eq!(to(path).as_deref(), Some("guarded"), "{path}");
    }
    for path in ["/administrator", "/a/admin", "/admin%2Bx", "/ADMIN"] {
        assert_eq!(to(path).as_deref(), Some("open"), "{path}");
    }
    assert_eq!(to("/%D0%BF/x/y").as_deref(), Some("ru"), "the path of a route has the same spelling");
    assert_eq!(to("/admin/..;/x"), None);
}

#[test]
fn a_prefix_that_ends_in_a_slash_matches_the_paths_below_it() {
    // `//*` and `/a//*` give prefixes with the slash of the boundary already in them.
    let r = one_site(vec![prefix("/a/", "a")]);
    let s = sid(&r);
    assert_eq!(get(&r, s, b"GET", b"/a/x", b"", &[]).as_deref(), Some("a"));
    assert_eq!(get(&r, s, b"GET", b"/a/x/y", b"", &[]).as_deref(), Some("a"));
    assert_eq!(get(&r, s, b"GET", b"/a/", b"", &[]).as_deref(), Some("a"));
    assert!(get(&r, s, b"GET", b"/a", b"", &[]).is_none());
    assert!(get(&r, s, b"GET", b"/ab/x", b"", &[]).is_none());
    let root = one_site(vec![prefix("/", "root")]);
    assert_eq!(get(&root, sid(&root), b"GET", b"/x/y", b"", &[]).as_deref(), Some("root"));
}

#[test]
fn header_exact_is_met_by_any_field_of_that_name() {
    // HAProxy's `req.hdr` ACLs try every field of the name: a field sent twice cannot hide the one
    // that the route is for, nor does a first field decide for the others.
    let r = one_site(vec![support::route(
        PathMatch::Prefix(String::new()),
        vec![],
        vec![("x-tenant".into(), ValueMatch::Exact("acme".into()))],
        vec![],
        proxy_action("acme"),
    )]);
    let s = sid(&r);
    assert_eq!(get(&r, s, b"GET", b"/", b"", &[("X-Tenant", "other"), ("x-tenant", "acme")]).as_deref(), Some("acme"));
    assert_eq!(get(&r, s, b"GET", b"/", b"", &[("x-tenant", "acme"), ("x-tenant", "other")]).as_deref(), Some("acme"));
    assert!(get(&r, s, b"GET", b"/", b"", &[("x-tenant", "other"), ("x-tenant", "acmes")]).is_none());
}

#[test]
fn header_present_holds_for_a_field_sent_twice() {
    let r = one_site(vec![support::route(
        PathMatch::Prefix(String::new()),
        vec![],
        vec![("x-api-key".into(), ValueMatch::Present)],
        vec![],
        proxy_action("keyed"),
    )]);
    let s = sid(&r);
    assert_eq!(get(&r, s, b"GET", b"/", b"", &[("x-api-key", "a"), ("x-api-key", "b")]).as_deref(), Some("keyed"));
    assert_eq!(get(&r, s, b"GET", b"/", b"", &[("x-other", "a"), ("x-api-key", "")]).as_deref(), Some("keyed"));
    assert!(get(&r, s, b"GET", b"/", b"", &[("x-other", "a")]).is_none());
}
