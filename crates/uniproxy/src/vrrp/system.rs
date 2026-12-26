//! The network and the interfaces of this machine, for the sections of `vrrp`.

use std::io;
use std::net::IpAddr;
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_io::vrrp::{self as net, Addresses, Announcer, Interface, Packet, Receiver, Sender, own_address};
use uniproxy_rt::note;
use uniproxy_vrrp::limit::Intake;
use uniproxy_vrrp::packet::{LONGEST, PROTOCOL, group, open_ipv4};
use uniproxy_vrrp::{Envelope, Look, Section, Shared, World, neighbour};

use super::Ground;

/// Sections of one interface share what was seen there, for less than the time between two looks.
const FRESH: Duration = Duration::from_millis(500);

/// An address with more seconds than this before it was not put there by this program.
const LONG: u32 = 200;

/// The interface of a section, or why there is none.
pub(super) fn interface(section: &str, name: &str) -> Result<Interface, String> {
    net::interface(name).map_err(|e| match e.kind() {
        io::ErrorKind::Unsupported => "vrrp: only Linux can share addresses with other machines".into(),
        _ => format!("vrrp {section}: there is no interface {name} ({e})"),
    })
}

/// Whether this process and this machine can do what the sections want.
pub(super) fn check(sections: &[Section]) -> Result<(), String> {
    for s in sections {
        let i = interface(&s.name, &s.interface)?;
        let refused = |what: &str, e: &io::Error| {
            let hint = if e.kind() == io::ErrorKind::PermissionDenied { ": it takes root, or CAP_NET_RAW and CAP_NET_ADMIN" } else { "" };
            format!("vrrp {}: this process cannot {what} {} ({e}){hint}", s.name, s.interface)
        };
        Receiver::open(&s.interface, i.index, group(s.is_v6()), PROTOCOL).map_err(|e| refused("listen for other machines on", &e))?;
        let change = |e| refused("change the addresses of", &e);
        let mut addresses = Addresses::open().map_err(change)?;
        addresses.may_change(i.index).map_err(change)?;
        let fixed = addresses.list(i.index, s.is_v6()).map_err(change)?.into_iter().filter(|a| a.seconds.is_none_or(|s| s > LONG));
        if let Some(a) = fixed.into_iter().find(|a| s.addresses.iter().any(|shared| shared.ip == a.ip)) {
            return Err(format!(
                "vrrp {}: {} has the address {} already, and not from uniproxy. A shared address must not be in the network settings of \
                 the system: this machine would answer for it even when another one has it. Take it away there, and with: ip addr del {}/{} dev {}",
                s.name, s.interface, a.ip, a.ip, a.prefix, s.interface
            ));
        }
    }
    Ok(())
}

/// The sockets for one family on one interface.
struct Port {
    name: Arc<str>,
    v6: bool,
    here: Interface,
    receiver: Receiver,
    /// It has failed: it is not used until it has been opened again.
    broken: bool,
    intake: Intake,
    speaker: Option<Speaker>,
    looked: Option<(Instant, Look)>,
}

/// What speaks from the address `own`.
struct Speaker {
    own: IpAddr,
    sender: Sender,
    announcer: Announcer,
}

pub(super) struct System {
    addresses: Addresses,
    ports: Vec<Port>,
    /// The port that is read, until there is nothing more in any of them.
    turn: usize,
    /// For one packet.
    buf: Vec<u8>,
}

impl System {
    pub(super) fn new() -> io::Result<System> {
        Ok(System { addresses: Addresses::open()?, ports: Vec::new(), turn: 0, buf: vec![0; LONGEST] })
    }

    fn port(&self, name: &str, v6: bool) -> Option<&Port> {
        self.ports.iter().find(|p| &*p.name == name && p.v6 == v6)
    }

    fn index(&self, name: &str, v6: bool) -> io::Result<u32> {
        self.port(name, v6).map_or_else(|| net::interface(name).map(|i| i.index), |p| Ok(p.here.index))
    }

    fn speaker(&self, name: &str, v6: bool) -> io::Result<(&Port, &Speaker)> {
        let port = self.port(name, v6);
        port.and_then(|p| Some((p, p.speaker.as_ref()?))).ok_or_else(|| io::ErrorKind::AddrNotAvailable.into())
    }

    /// The port as it is now, opened if need be.
    fn refresh(&mut self, name: &str, v6: bool, shared: &[IpAddr]) -> io::Result<Look> {
        let here = net::interface(name)?;
        let known = self.ports.iter().position(|p| &*p.name == name && p.v6 == v6);
        let at = match known.filter(|at| !self.ports[*at].broken && self.ports[*at].here.index == here.index) {
            Some(at) => at,
            None => {
                known.into_iter().for_each(|at| drop(self.ports.swap_remove(at)));
                let receiver = Receiver::open(name, here.index, group(v6), PROTOCOL)?;
                self.ports.push(Port { name: name.into(), v6, here, receiver, broken: false, intake: Intake::new(Instant::now()), speaker: None, looked: None });
                self.ports.len() - 1
            }
        };
        let port = &mut self.ports[at];
        port.here = here;
        let own = own_address(&self.addresses.list(here.index, v6)?, v6, shared);
        if let Some(own) = own.filter(|own| port.speaker.as_ref().is_none_or(|s| s.own != *own)) {
            port.speaker = None;
            let sender = Sender::open(name, here.index, own, PROTOCOL)?;
            port.speaker = Some(Speaker { own, sender, announcer: Announcer::open(name, here.index, own)? });
        }
        Ok(Look { up: here.up, own })
    }
}

impl World for System {
    fn look(&mut self, interface: &str, v6: bool, shared: &[IpAddr]) -> io::Result<Look> {
        let now = Instant::now();
        let fresh = |p: &Port| p.looked.filter(|(at, _)| now.saturating_duration_since(*at) < FRESH).map(|(_, look)| look);
        if let Some(look) = self.port(interface, v6).and_then(fresh) {
            return Ok(look);
        }
        let look = self.refresh(interface, v6, shared)?;
        if let Some(port) = self.ports.iter_mut().find(|p| &*p.name == interface && p.v6 == v6) {
            port.looked = Some((now, look));
        }
        Ok(look)
    }

    fn send(&mut self, interface: &str, to: IpAddr, message: &[u8]) -> io::Result<()> {
        self.speaker(interface, to.is_ipv6())?.1.sender.send(to, message)
    }

    fn put(&mut self, interface: &str, address: Shared, seconds: u32) -> io::Result<()> {
        let index = self.index(interface, address.ip.is_ipv6())?;
        self.addresses.put(index, address.ip, address.prefix, seconds)
    }

    fn remove(&mut self, interface: &str, address: Shared) -> io::Result<()> {
        // Without the interface the address is not there either.
        let Ok(index) = self.index(interface, address.ip.is_ipv6()) else { return Ok(()) };
        self.addresses.remove(index, address.ip, address.prefix)
    }

    fn announce(&mut self, interface: &str, ip: IpAddr) -> io::Result<()> {
        let (port, speaker) = self.speaker(interface, ip.is_ipv6())?;
        // (What is no Ethernet has nobody to tell it to.)
        let Some(mac) = port.here.mac else { return Ok(()) };
        match ip {
            IpAddr::V4(ip) => neighbour::arp(mac, ip).iter().try_for_each(|message| speaker.announcer.arp(message)),
            IpAddr::V6(ip) => speaker.announcer.neighbours(&neighbour::advertisement(mac, ip, is_router(interface))),
        }
    }

    fn say(&mut self, line: String) {
        note!("{line}");
    }
}

impl Ground for System {
    fn take(&mut self, now: Instant) -> Option<(Arc<str>, Envelope, Vec<u8>)> {
        while let Some(port) = self.ports.get_mut(self.turn) {
            while !port.broken && port.intake.take(now) {
                let packet = match port.receiver.receive(&mut self.buf) {
                    Ok(Some(packet)) => packet,
                    Ok(None) => break,
                    // The interface is gone, for example: the next look opens it again.
                    Err(_) => {
                        port.broken = true;
                        continue;
                    }
                };
                let (envelope, message) = match packet {
                    Packet::V4 { len } => match open_ipv4(&self.buf[..len]) {
                        Some(opened) => opened,
                        None => continue,
                    },
                    Packet::V6 { len, from, to, hops } => (Envelope { from: from.into(), to: to.into(), ttl: hops }, &self.buf[..len]),
                };
                return Some((port.name.clone(), envelope, message.to_vec()));
            }
            self.turn += 1;
        }
        self.turn = 0;
        None
    }

    fn sockets(&self, now: Instant) -> (Vec<BorrowedFd<'_>>, Option<Instant>) {
        let mut opens = None;
        let mut open = Vec::new();
        for port in self.ports.iter().filter(|p| !p.broken) {
            match port.intake.closed_until(now) {
                None => open.push(port.receiver.as_fd()),
                Some(at) => opens = Some(opens.map_or(at, |first: Instant| first.min(at))),
            }
        }
        (open, opens)
    }

    fn keep(&mut self, sections: &[Section]) {
        self.ports.retain(|p| sections.iter().any(|s| s.interface == *p.name && s.is_v6() == p.v6));
    }
}

/// Whether the system passes packets of IPv6 on, and says so itself when it is asked.
fn is_router(interface: &str) -> bool {
    std::fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{interface}/forwarding")).is_ok_and(|on| on.trim() != "0")
}
