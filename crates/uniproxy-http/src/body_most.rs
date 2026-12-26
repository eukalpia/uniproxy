//! How large the body of a request may be: `limits.max_body`, and the `max_body` of sites and routes in its
//! place.

use uniproxy_config::Config;
use uniproxy_config::model::{ByName, MaxBody};
use uniproxy_route::Router;

use crate::policies::{OfRoute, Policies};
use crate::service::{RouteRt, UseRoute};

/// Bytes; `None`: as many as there are.
type Most = Option<u64>;

pub(crate) struct BodyMost {
    said: Policies<Most>,
    /// Where nobody says anything.
    common: Most,
    /// Per site: more than this none of the routes takes that a request may get to.
    before: Vec<Most>,
}

impl BodyMost {
    /// `by_request`: the routes that a request may name.
    pub(crate) fn of(config: &Config, router: &Router, routes: &[RouteRt], by_request: impl Iterator<Item = usize> + Clone) -> BodyMost {
        let own = |max: &Option<MaxBody>| {
            max.map(|max| match max {
                MaxBody::Off => None,
                MaxBody::Of(size) => Some(size.0),
            })
        };
        let sites: Vec<Option<Most>> = config.sites.iter().map(|s| own(&s.max_body)).collect();
        let of_route = |id| (router.site_of(id).index(), own(&router.route_config(id).max_body).map_or(OfRoute::Site, OfRoute::Own));
        let said = Policies::new(sites.clone(), router.route_ids().map(of_route).collect());
        let mut all = BodyMost { said, common: config.limits.max_body.map(|size| size.0), before: Vec::new() };
        let mut before: Vec<Option<Most>> = vec![None; sites.len()];
        for id in router.route_ids().filter(|id| router.route_config(*id).by_name != ByName::Only) {
            let site = router.site_of(id).index();
            let mut may_be = |route| {
                let most = all.most(site, Some(route));
                before[site] = Some(before[site].map_or(most, |other| other.zip(most).map(|(a, b)| a.max(b))));
            };
            match &routes[id.index()] {
                RouteRt::Use(UseRoute::Known(route)) => may_be(*route),
                RouteRt::Use(UseRoute::Named(_)) => by_request.clone().for_each(may_be),
                _ => may_be(id.index()),
            }
        }
        all.before = before.into_iter().zip(sites).map(|(before, own)| before.or(own).unwrap_or(all.common)).collect();
        all
    }

    /// For a request to `site` that has this route. Without one: what is too much wherever it goes.
    pub(crate) fn most(&self, site: usize, route: Option<usize>) -> Most {
        let Some(route) = route else { return self.before[site] };
        // (Of two that hold, the smaller one.)
        self.said.of(site, route).copied().reduce(|a, b| if let (Some(a), Some(b)) = (a, b) { Some(a.min(b)) } else { a.or(b) }).unwrap_or(self.common)
    }
}
