//! What a server wants of the addresses of its name itself (HAProxy `resolve-prefer`, `resolve-net` and
//! `resolve-opts` of a server). What it does not say is as the source of the name has it.

use std::net::SocketAddr;

use uniproxy_dns::{Family, Network};

use super::Target;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Wish {
    /// Addresses of this family go first.
    pub prefer: Option<Family>,
    /// Addresses in these networks go first.
    pub networks: Option<Vec<Network>>,
    /// The weights that SRV records have are not taken.
    pub ignore_weight: bool,
}

/// Servers, and what they want.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    pub target: Target,
    pub wish: Wish,
}

impl From<Target> for Wanted {
    fn from(target: Target) -> Wanted {
        Wanted { target, wish: Wish::default() }
    }
}

impl Wish {
    pub(super) fn is_plain(&self) -> bool {
        *self == Wish::default()
    }

    /// Brings `list`, as the system gave it, into this order.
    pub(super) fn order(&self, list: &mut [SocketAddr]) {
        let foreign = |a: &SocketAddr| match self.prefer {
            Some(Family::Ipv4) => a.is_ipv6(),
            Some(Family::Ipv6) => a.is_ipv4(),
            None => false,
        };
        let far = |a: &SocketAddr| self.networks.as_ref().is_some_and(|nets| !nets.iter().any(|n| n.contains(a.ip())));
        list.sort_by_key(|a| (foreign(a), far(a)));
    }
}

impl Wanted {
    /// Tells its servers from others of the same names that want something else.
    pub(super) fn mark(&self) -> String {
        match (&self.target, self.wish.is_plain()) {
            (Target::Apart { .. }, _) => format!(" {self:?}"),
            (_, true) => String::new(),
            (_, false) => format!(" {:?}", self.wish),
        }
    }
}
