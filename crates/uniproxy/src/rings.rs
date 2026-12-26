//! The `rings` of the configuration at run time: each one is created with its size and settings,
//! and each of its `servers` gets a thread that sends the lines of the ring.

use std::sync::Arc;
use std::time::Duration;

use uniproxy_config::model::{LogProto, RingDef};
use uniproxy_log::{Around, ForwardSpec, Proto, RingSet, RingSpec};
use uniproxy_rt::note;

use crate::lifecycle;

/// How long the end of the process waits for a server that has not got all lines: enough for one more try
/// to connect.
const LAST_LINES: Duration = Duration::from_millis(1500);

/// The rings, empty of servers, by name. Checks the names and sizes the same way at load time and
/// when the configuration is only checked.
pub(crate) fn create(defs: &[RingDef]) -> Result<RingSet, String> {
    let set = RingSet::new();
    for d in defs {
        let spec = RingSpec { capacity: d.size, maxlen: d.maxlen, format: d.format };
        set.create_with(&d.name, spec).map_err(|e| format!("ring {}: {e}", d.name))?;
    }
    Ok(set)
}

/// Starts the forwarding threads of the rings: one per `server` line.
pub(crate) fn forward(around: &Around, defs: &[RingDef]) -> Result<(), String> {
    for d in defs {
        let Some(ring) = around.rings.get(&d.name) else { continue };
        for s in &d.servers {
            let spec = ForwardSpec {
                server: s.server.clone(),
                addrs: around.names.of(&s.server).unwrap_or_default(),
                proto: match s.proto {
                    LogProto::Legacy => Proto::Legacy,
                    LogProto::OctetCount => Proto::OctetCount,
                },
                connect_timeout: d.connect,
                write_timeout: d.server,
                max_reuse: s.max_reuse,
            };
            let forwarding = uniproxy_log::forward(Arc::clone(&ring), spec).map_err(|e| format!("ring {} server {}: {e}", d.name, s.name))?;
            lifecycle::after_the_logs(move || forwarding.finish(LAST_LINES));
            note!("ring {} -> {} ({})", d.name, s.name, s.server);
        }
    }
    Ok(())
}

/// Most bytes one `show events` gives. A ring may hold a gigabyte; one reply must not.
const MAX_EVENT_BYTES: usize = 8 << 20;

/// The rings of the process as `show events` reads them.
pub(crate) struct RingEvents {
    rings: Arc<RingSet>,
    /// The name and the description of each.
    named: Vec<(String, String)>,
}

impl RingEvents {
    pub(crate) fn new(rings: Arc<RingSet>, defs: &[RingDef]) -> RingEvents {
        RingEvents { rings, named: defs.iter().map(|d| (d.name.clone(), d.description.clone())).collect() }
    }
}

impl uniproxy_admin::Events for RingEvents {
    fn rings(&self) -> Vec<(String, String, u64)> {
        let dropped = |name: &str| self.rings.get(name).map_or(0, |r| r.stats().dropped);
        self.named.iter().map(|(name, about)| (name.clone(), about.clone(), dropped(name))).collect()
    }

    /// The newest lines, so that a dump of a full ring shows what is most recent.
    fn lines(&self, ring: &str) -> Option<Vec<Vec<u8>>> {
        let newest = self.rings.get(ring)?.newest(uniproxy_admin::MAX_EVENT_LINES, MAX_EVENT_BYTES);
        Some(newest.iter().map(|line| line.to_vec()).collect())
    }

    fn follow(&self, ring: &str, is_new: bool) -> Option<uniproxy_admin::Follower> {
        const AT_ONCE: usize = 256 << 10;
        let ring = self.rings.get(ring)?;
        let mut reader = if is_new { ring.reader_at_end() } else { ring.reader() };
        Some(Box::new(move || reader.next_batch(AT_ONCE).0.iter().map(|line| line.to_vec()).collect()))
    }
}
