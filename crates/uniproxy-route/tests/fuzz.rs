//! Свойство: поиск никогда не паникует на произвольных байтах.

use crate::support;

use proptest::prelude::*;
use support::{config, headers, proxy_action, proxy_route, route, site};
use uniproxy_config::model::{PathMatch, ValueMatch};
use uniproxy_route::{is_suspicious_path, RequestView, Router};

fn router() -> Router {
    Router::build(&config(vec![
        site(
            "example.com",
            vec![
                route(
                    PathMatch::Exact("/a".into()),
                    vec!["GET".into()],
                    vec![("x-k".into(), ValueMatch::Present)],
                    vec![("q".into(), ValueMatch::Exact("1".into()))],
                    proxy_action("exact"),
                ),
                proxy_route(PathMatch::Prefix("/v1".into()), "v1"),
            ],
        ),
        site("*.example.com", vec![proxy_route(PathMatch::Prefix(String::new()), "wild")]),
    ]))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn site_lookup_never_panics(host in proptest::collection::vec(any::<u8>(), 0..600)) {
        let r = router();
        let _ = r.site(&host);
    }

    #[test]
    fn route_lookup_never_panics(
        method in proptest::collection::vec(any::<u8>(), 0..32),
        path in proptest::collection::vec(any::<u8>(), 0..300),
        query in proptest::collection::vec(any::<u8>(), 0..300),
        hname in proptest::collection::vec(any::<u8>(), 0..40),
    ) {
        let r = router();
        let hs = [("x-k", "v")];
        let h = headers(&hs);
        let req = RequestView { method: &method, path: &path, query: &query, headers: &h };
        if let Some(site) = r.site(&hname) {
            let _ = r.route(site, &req);
        }
        let _ = is_suspicious_path(&path);
    }
}
