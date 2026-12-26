//! `dns.accept` (HAProxy `dns-accept-family`): which addresses of names are of use here at all. It is one
//! setting for the whole process, whoever looks a name up.

use std::net::UdpSocket;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};
use std::time::{Duration, Instant};

use uniproxy_config::model::AcceptFamily;
use uniproxy_dns::Accept;

static WANTED: AtomicU8 = AtomicU8::new(AcceptFamily::Both as u8);

/// When it was looked last whether there is a way to IPv6 addresses, and the answer.
static ROUTE: Mutex<Option<(Instant, bool)>> = Mutex::new(None);

/// How long that answer is good.
const LOOK_AGAIN: Duration = Duration::from_secs(30);

/// Sets it for the process.
pub fn accept_only(family: AcceptFamily) {
    WANTED.store(family as u8, Relaxed);
}

/// The families whose addresses count now.
pub fn accepted() -> Accept {
    const AUTO: u8 = AcceptFamily::Auto as u8;
    const IPV4: u8 = AcceptFamily::Ipv4 as u8;
    const IPV6: u8 = AcceptFamily::Ipv6 as u8;
    match WANTED.load(Relaxed) {
        IPV4 => Accept::Ipv4,
        IPV6 => Accept::Ipv6,
        AUTO if !leads_to_ipv6() => Accept::Ipv4,
        _ => Accept::Both,
    }
}

fn leads_to_ipv6() -> bool {
    let mut route = ROUTE.lock().unwrap_or_else(|p| p.into_inner());
    match *route {
        Some((at, answer)) if at.elapsed() < LOOK_AGAIN => answer,
        _ => {
            let answer = has_route();
            *route = Some((Instant::now(), answer));
            answer
        }
    }
}

/// Whether the system knows a way to some address of the internet. (Nothing is sent: to connect a
/// datagram socket only looks the route up.)
fn has_route() -> bool {
    UdpSocket::bind("[::]:0").and_then(|s| s.connect("[2001:4860:4860::8888]:53")).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (One test for all: the setting is that of the process.)
    #[test]
    fn the_setting_says_which_addresses_count() {
        assert_eq!(accepted(), Accept::Both, "unless it is said");
        for (family, want) in [(AcceptFamily::Ipv4, Accept::Ipv4), (AcceptFamily::Ipv6, Accept::Ipv6), (AcceptFamily::Both, Accept::Both)] {
            accept_only(family);
            assert_eq!(accepted(), want);
        }
        accept_only(AcceptFamily::Auto);
        for (leads, want) in [(true, Accept::Both), (false, Accept::Ipv4)] {
            *ROUTE.lock().unwrap() = Some((Instant::now(), leads));
            assert_eq!(accepted(), want);
        }
        accept_only(AcceptFamily::Ipv4);
        assert!(super::super::system("localhost", 80).unwrap().iter().all(|a| a.is_ipv4()));
        accept_only(AcceptFamily::Both);
        assert_eq!(super::super::system("::1", 80).unwrap().len(), 1);
    }
}
