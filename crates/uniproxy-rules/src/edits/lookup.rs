//! `do-resolve`: the address of a name, looked up off the rules. The rules stop until the answer
//! is there, then go on with it; the answer is kept here for the rest of the evaluation.

use std::net::IpAddr;

use super::Edits;

/// What `do-resolve` asks for: the name, the `resolvers` section that answers, and whether IPv4
/// addresses go first (`ipv4`; `ipv6` is the default, as in HAProxy).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Lookup {
    pub resolvers: String,
    pub name: String,
    pub ipv4_first: bool,
}

/// The lookups of one evaluation: the one that stopped it, and the answers that came.
#[derive(Clone, Default)]
pub(crate) struct Lookups {
    wanted: Option<Lookup>,
    answers: Vec<(Lookup, Option<IpAddr>)>,
}

impl Edits {
    /// The lookup that stopped the evaluation ([`Suspend::Lookup`](super::Suspend::Lookup)).
    pub fn wanted_lookup(&self) -> Option<&Lookup> {
        self.lookups.as_ref()?.wanted.as_ref()
    }

    /// The answer to `key` if one is known: `Some(None)` when the name has no address.
    pub fn lookup_answer(&self, key: &Lookup) -> Option<Option<IpAddr>> {
        let found = self.lookups.as_ref()?.answers.iter().find(|(k, _)| k == key);
        found.map(|(_, ip)| *ip)
    }

    /// Keeps the answer to a lookup that the evaluation waited for.
    pub fn learn_lookup(&mut self, key: Lookup, ip: Option<IpAddr>) {
        if self.lookup_answer(&key).is_none() {
            self.lookups.get_or_insert_with(Default::default).answers.push((key, ip));
        }
    }

    pub(crate) fn want_lookup(&mut self, key: Lookup) {
        self.lookups.get_or_insert_with(Default::default).wanted = Some(key);
    }
}
