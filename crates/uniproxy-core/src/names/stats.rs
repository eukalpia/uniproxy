//! What became of the queries to each DNS server: `show resolvers`.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use uniproxy_dns::{DropReason, Failure, Verdict};

/// The DNS servers that are asked about one part of the names.
#[derive(Debug, Clone)]
pub struct Resolver {
    /// `dns`; the zone; or `system`, for SRV records that the system's servers are asked for.
    pub name: String,
    pub servers: Vec<(String, Arc<Counts>)>,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum Count {
    Sent,
    /// It cannot be reached.
    SendError,
    Valid,
    /// An answer has changed the address of a server.
    Update,
    CnameError,
    NoRecords,
    Nx,
    Timeout,
    Refused,
    Other,
    Invalid,
    TooBig,
    Truncated,
    TcpFallback,
    Outdated,
}

const COUNTS: usize = Count::Outdated as usize + 1;

#[derive(Debug, Default)]
pub struct Counts([AtomicU64; COUNTS]);

impl Counts {
    /// All of them, by the names and in the order of HAProxy. It has a `cname` too, which it
    /// never counts.
    pub fn all(&self) -> Vec<(&'static str, u64)> {
        use Count::*;
        let named = [
            ("sent", Some(Sent)),
            ("snd_error", Some(SendError)),
            ("valid", Some(Valid)),
            ("update", Some(Update)),
            ("cname", None),
            ("cname_error", Some(CnameError)),
            ("any_err", Some(NoRecords)),
            ("nx", Some(Nx)),
            ("timeout", Some(Timeout)),
            ("refused", Some(Refused)),
            ("other", Some(Other)),
            ("invalid", Some(Invalid)),
            ("too_big", Some(TooBig)),
            ("truncated", Some(Truncated)),
            ("tcp_fallback", Some(TcpFallback)),
            ("outdated", Some(Outdated)),
        ];
        named.map(|(name, c)| (name, c.map_or(0, |c| self.0[c as usize].load(Relaxed)))).to_vec()
    }

    pub(super) fn add(&self, c: Count) {
        self.0[c as usize].fetch_add(1, Relaxed);
    }

    pub(super) fn add_verdict(&self, v: Verdict) {
        self.add(match v {
            Verdict::Valid => Count::Valid,
            Verdict::Failed(f) => match f {
                Failure::Nx => Count::Nx,
                Failure::Refused => Count::Refused,
                Failure::ServFail | Failure::OtherRcode(_) => Count::Other,
                Failure::Truncated => Count::Truncated,
                Failure::Malformed => Count::Invalid,
                Failure::NoAnswer => Count::NoRecords,
                Failure::CnameChain => Count::CnameError,
            },
            Verdict::Dropped(d) => match d {
                DropReason::TooLarge => Count::TooBig,
                DropReason::UnknownId | DropReason::Duplicate => Count::Outdated,
                DropReason::Malformed | DropReason::NotResponse | DropReason::QuestionMismatch => Count::Invalid,
                DropReason::UnknownNameserver => return,
            },
        });
    }
}
