//! What the system knows of the way to a client or a server, as the rules read it.

use uniproxy_acl::fact::Path;
use uniproxy_acl::sample::Sample;
use uniproxy_rt::PathState;

/// One value of the state, if the system tells it.
pub fn sample(state: &PathState, which: Path) -> Option<Sample<'static>> {
    let value = match which {
        Path::Rtt => state.rtt,
        Path::RttVar => state.rtt_var,
        Path::Unacked => state.unacked,
        Path::Sacked => state.sacked,
        Path::Lost => state.lost,
        Path::Retrans => state.retrans,
        Path::Fackets => state.fackets,
        Path::Reordering => state.reordering,
    };
    value.map(|n| Sample::Int(i64::from(n)))
}
