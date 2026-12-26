//! What a site or one of its routes demands of requests, and what of it holds for one: `signed`, `forward_auth`,
//! `max_body`.
//!
//! A request that came to one site may be given to the route of another one (`use_route`). What the route says holds
//! for everybody then. If it says nothing, its own site speaks for it, whoever sends the request there; and so does the
//! site that was asked for. Neither of the two takes back what the other one demands.

/// What the sites and the routes say. Without any route when nobody says anything.
pub(crate) struct Policies<T> {
    sites: Vec<Option<T>>,
    /// With the site that each stands in.
    routes: Vec<(usize, OfRoute<T>)>,
}

pub(crate) enum OfRoute<T> {
    /// It says nothing.
    Site,
    /// Nothing is demanded here.
    Off,
    Own(T),
}

impl<T> Default for Policies<T> {
    fn default() -> Policies<T> {
        Policies { sites: Vec::new(), routes: Vec::new() }
    }
}

impl<T: PartialEq> Policies<T> {
    pub(crate) fn new(sites: Vec<Option<T>>, routes: Vec<(usize, OfRoute<T>)>) -> Policies<T> {
        Policies { sites, routes }
    }

    /// All that holds for a request that came to `site` and has the route `route`, in the order in which it is to be
    /// looked at.
    pub(crate) fn of(&self, site: usize, route: usize) -> impl Iterator<Item = &T> {
        let said = match self.routes.get(route) {
            None | Some((_, OfRoute::Off)) => [None, None],
            Some((_, OfRoute::Own(own))) => [Some(own), None],
            Some((home, OfRoute::Site)) => self.of_sites(site, *home),
        };
        said.into_iter().flatten()
    }

    /// What the two sites say, and the route does not heed.
    pub(crate) fn overruled(&self, site: usize, route: usize) -> impl Iterator<Item = &T> {
        let said = match self.routes.get(route) {
            None | Some((_, OfRoute::Site)) => [None, None],
            Some((home, _)) => self.of_sites(site, *home),
        };
        said.into_iter().flatten()
    }

    /// First the site that was asked for. The same is not demanded twice.
    fn of_sites(&self, asked: usize, home: usize) -> [Option<&T>; 2] {
        let of = |site: usize| self.sites.get(site)?.as_ref();
        let first = of(asked);
        [first, if home == asked { None } else { of(home).filter(|second| first != Some(*second)) }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_route_speaks_for_itself_and_else_both_sites_do() {
        let routes = vec![(0, OfRoute::Site), (1, OfRoute::Site), (1, OfRoute::Off), (1, OfRoute::Own('r')), (2, OfRoute::Site), (3, OfRoute::Site)];
        let all = Policies::new(vec![Some('a'), Some('b'), None, Some('a')], routes);
        let of = |site, route| (all.of(site, route).collect::<String>(), all.overruled(site, route).collect::<String>());
        let said = |of: &str, overruled: &str| (of.to_owned(), overruled.to_owned());
        assert_eq!(of(0, 0), said("a", ""));
        assert_eq!(of(0, 1), said("ab", ""));
        assert_eq!(of(2, 1), said("b", ""));
        assert_eq!(of(0, 2), said("", "ab"));
        assert_eq!(of(0, 3), said("r", "ab"));
        assert_eq!(of(0, 4), said("a", ""));
        assert_eq!(of(0, 5), said("a", ""), "the same once");
        assert_eq!(Policies::<char>::default().of(0, 0).count(), 0);
    }
}
