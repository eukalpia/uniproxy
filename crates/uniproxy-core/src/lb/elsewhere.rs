//! Where the checks of a server and its agent are asked, once the operator has said so while the proxy runs
//! (`set server <b>/<s> check-addr`, `check-port`, `agent-addr`, `agent-port`, `agent-send`).

use std::net::IpAddr;
use std::sync::{Arc, PoisonError};

use super::server::Server;

/// `None`: as the configuration says. A port of 0 is that of the server.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Elsewhere {
    pub check_addr: Option<IpAddr>,
    pub check_port: Option<u16>,
    pub agent_addr: Option<IpAddr>,
    pub agent_port: Option<u16>,
    /// What the agent is sent.
    pub agent_send: Option<Arc<[u8]>>,
}

impl Elsewhere {
    /// Where checks go that the configuration sends to `addr` and `port`.
    pub(crate) fn of_check(&self, addr: Option<IpAddr>, port: Option<u16>) -> (Option<IpAddr>, Option<u16>) {
        (self.check_addr.or(addr), self.check_port.map_or(port, |p| (p != 0).then_some(p)))
    }
}

impl Server {
    /// Counts from the next check on.
    pub fn send_checks(&self, change: impl FnOnce(&mut Elsewhere)) {
        change(&mut self.elsewhere.lock().unwrap_or_else(PoisonError::into_inner));
    }

    pub fn checks_elsewhere(&self) -> Elsewhere {
        self.elsewhere.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_said_later_counts_and_port_0_is_that_of_the_server() {
        let ip = |n| Some(IpAddr::from([10, 0, 0, n]));
        let said = |addr, port| Elsewhere { check_addr: addr, check_port: port, ..Elsewhere::default() };
        assert_eq!(said(None, None).of_check(ip(1), Some(80)), (ip(1), Some(80)));
        assert_eq!(said(ip(2), None).of_check(ip(1), Some(80)), (ip(2), Some(80)));
        assert_eq!(said(ip(2), Some(81)).of_check(None, None), (ip(2), Some(81)));
        assert_eq!(said(None, Some(0)).of_check(ip(1), Some(80)), (ip(1), None));
    }
}
