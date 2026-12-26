//! What is told to the machines around when an address has moved here: each of them keeps for a while to
//! which network card the packets for an address go.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// The address of a network card.
pub type Mac = [u8; 6];

/// How long to wait before each time that it is told, after an address has been taken: five times in the
/// first five seconds. One packet may be lost, and a switch may just be learning its ports.
pub const ROUNDS: [Duration; 5] = [Duration::ZERO, Duration::from_millis(200), Duration::from_millis(800), Duration::from_secs(1), Duration::from_secs(3)];

/// How often it is told after that. There are routers that remember for hours what they have heard once,
/// though it may have been another machine that was the master for a moment.
pub const AGAIN: Duration = Duration::from_secs(60);

/// The two messages of ARP that say `ip` is at `mac`: as a question for the own address (RFC 5227) and as
/// an answer that nobody has asked for. There are machines that listen to only one of them.
pub fn arp(mac: Mac, ip: Ipv4Addr) -> [[u8; 28]; 2] {
    let message = |operation: u8, to: Mac| {
        let mut out = [0; 28];
        // Ethernet and IPv4, addresses of 6 and 4 bytes.
        out[..8].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, operation]);
        out[8..14].copy_from_slice(&mac);
        out[14..18].copy_from_slice(&ip.octets());
        out[18..24].copy_from_slice(&to);
        out[24..].copy_from_slice(&ip.octets());
        out
    };
    [message(1, [0; 6]), message(2, mac)]
}

/// The neighbour advertisement (RFC 4861, 4.4) that says the same of an address of IPv6, without its
/// checksum, which the kernel fills in. `router`: this machine passes packets on.
pub fn advertisement(mac: Mac, ip: Ipv6Addr, router: bool) -> [u8; 32] {
    const OVERRIDE: u8 = 0x20;
    const ROUTER: u8 = 0x80;
    let mut out = [0; 32];
    out[0] = 136;
    out[4] = OVERRIDE | if router { ROUTER } else { 0 };
    out[8..24].copy_from_slice(&ip.octets());
    // The option with the address of the card, 8 bytes long.
    out[24..26].copy_from_slice(&[2, 1]);
    out[26..].copy_from_slice(&mac);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: Mac = [2, 0, 0, 0, 0, 7];

    #[test]
    fn arp_names_the_address_and_the_card_twice() {
        let [question, answer] = arp(MAC, Ipv4Addr::new(10, 0, 0, 100));
        assert_eq!(question, [0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 7, 10, 0, 0, 100, 0, 0, 0, 0, 0, 0, 10, 0, 0, 100]);
        assert_eq!(answer, [0, 1, 8, 0, 6, 4, 0, 2, 2, 0, 0, 0, 0, 7, 10, 0, 0, 100, 2, 0, 0, 0, 0, 7, 10, 0, 0, 100]);
    }

    #[test]
    fn an_advertisement_overrides_what_was_known() {
        let ip = "fe80::64".parse().unwrap();
        let said = advertisement(MAC, ip, false);
        assert_eq!((said[0], said[1], said[4]), (136, 0, 0x20));
        assert_eq!(said[8..24], ip.octets());
        assert_eq!(said[24..], [2, 1, 2, 0, 0, 0, 0, 7]);
        assert_eq!(advertisement(MAC, ip, true)[4], 0xa0);
    }
}
