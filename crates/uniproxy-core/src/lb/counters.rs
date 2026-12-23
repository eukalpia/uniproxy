//! How full a pool and its servers are, by the names of HAProxy's fetches (`be_conn`, `nbsrv`,
//! `srv_conn`, ...; configuration.txt 7.3.2). The rules of the sites and of the TCP listeners
//! read them here.

use super::{Pool, Server};

impl Pool {
    /// The counter of the whole pool that the fetch `name` gives.
    pub fn counter(&self, name: &str) -> Option<i64> {
        Some(match name {
            "be_conn" => self.servers().iter().map(|s| i64::from(s.active())).sum(),
            "nbsrv" => self.in_use() as i64,
            "queue" => self.queued() as i64,
            // Nobody there to serve it: twice as long as it is.
            "avg_queue" => match (self.in_use(), self.queued()) {
                (0, waiting) => waiting as i64 * 2,
                (servers, waiting) => waiting.div_ceil(servers) as i64,
            },
            "be_conn_free" => self.sum(|s| s.usable() && (!s.backup || !self.has_active()), Server::free),
            "connslots" => self.sum(Server::is_up, |s| {
                let waiting = u32::try_from(s.queued()).unwrap_or(u32::MAX);
                s.free().filter(|_| s.maxqueue > 0).map(|n| n + s.maxqueue.saturating_sub(waiting))
            }),
            _ => return None,
        })
    }

    fn has_active(&self) -> bool {
        self.servers().iter().any(|s| s.usable() && !s.backup)
    }

    /// How many servers get requests now: those that are no backups, or else the backups.
    fn in_use(&self) -> usize {
        let servers = self.servers();
        let usable = |backup| servers.iter().filter(|s| s.usable() && s.backup == backup).count();
        match usable(false) {
            0 if self.allbackups => usable(true),
            0 => usable(true).min(1),
            n => n,
        }
    }

    /// The sum over the servers that `of` picks; -1 when one of them has no limit.
    fn sum(&self, of: impl Fn(&Server) -> bool, count: impl Fn(&Server) -> Option<u32>) -> i64 {
        let servers = self.servers();
        let counts = servers.iter().filter(|s| of(s)).map(|s| count(s).map(i64::from));
        counts.sum::<Option<i64>>().unwrap_or(-1)
    }
}

impl Server {
    /// The counter that the fetch `name` gives.
    pub fn counter(&self, name: &str) -> Option<i64> {
        Some(match name {
            "srv_conn" => i64::from(self.active()),
            "srv_conn_free" => self.free().map_or(-1, i64::from),
            "srv_queue" => self.queued() as i64,
            "srv_is_up" => i64::from(self.is_up()),
            "srv_iweight" => i64::from(self.initial_weight),
            "srv_uweight" => i64::from(self.weight()),
            "srv_weight" => i64::from(self.effective_weight()),
            _ => return None,
        })
    }

    /// How many more connections it takes; `None`: any number.
    fn free(&self) -> Option<u32> {
        let most = self.max_connections();
        (most > 0).then(|| most.saturating_sub(self.active()))
    }
}
