//! `parse-resolv-conf`: nameserver lines of `/etc/resolv.conf`.

use std::net::{IpAddr, SocketAddr};

/// Returns the nameservers of a resolv.conf file, on port 53, in file order.
///
/// Only `nameserver` lines are used. Comments (`#`, `;`), other keywords and
/// malformed addresses are ignored.
pub fn parse_resolv_conf(text: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        // Drop comments: `#` and `;` start one anywhere on the line.
        let line = line.split(['#', ';']).next().unwrap_or("");
        let mut words = line.split_whitespace();
        if words.next() != Some("nameserver") {
            continue;
        }
        let Some(word) = words.next() else { continue };
        if let Ok(ip) = word.parse::<IpAddr>() {
            out.push(SocketAddr::new(ip, 53));
        }
    }
    out
}
