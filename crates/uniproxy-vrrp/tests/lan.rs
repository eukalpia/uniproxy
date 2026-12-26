//! A network that exists only here: machines with a [`Node`] each, the packets between them, and a clock
//! that is moved on in steps of ten milliseconds.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use uniproxy_vrrp::packet::{Every, TTL};
use uniproxy_vrrp::{Envelope, Look, Node, Phase, Section, Settings, Shared, World};

pub const STEP: Duration = Duration::from_millis(10);

pub fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// A section named `web` with the id 51 and the address 10.0.0.100, on `eth0`.
pub fn section(priority: u8) -> Section {
    Section {
        name: "web".into(),
        interface: "eth0".into(),
        id: 51,
        addresses: vec![Shared { ip: ip("10.0.0.100"), prefix: 24 }],
        settings: Settings { priority, every: Every::new(Duration::from_secs(1)).unwrap(), preempt: true, preempt_delay: Duration::ZERO },
        peers: Vec::new(),
        down_after: Duration::from_secs(3),
    }
}

/// The system of one machine.
pub struct System {
    pub now: Instant,
    pub own: Option<IpAddr>,
    pub up: bool,
    /// What the interface has, and until when.
    pub addresses: HashMap<IpAddr, Instant>,
    pub out: Vec<(IpAddr, Vec<u8>)>,
    pub announced: Vec<IpAddr>,
    pub said: Vec<String>,
    /// What the system refuses.
    pub refuses: bool,
    /// Calls that change an address.
    pub calls: usize,
    /// The system takes all others away with this one, as it is the first one of their network.
    pub first_of_all: Option<IpAddr>,
}

impl World for System {
    fn look(&mut self, interface: &str, _: bool, shared: &[IpAddr]) -> io::Result<Look> {
        assert_eq!(interface, "eth0");
        assert!(self.own.is_none_or(|own| !shared.contains(&own)));
        Ok(Look { up: self.up, own: self.own })
    }

    fn send(&mut self, _: &str, to: IpAddr, message: &[u8]) -> io::Result<()> {
        if !self.up {
            return Err(io::ErrorKind::NetworkDown.into());
        }
        self.out.push((to, message.to_vec()));
        Ok(())
    }

    fn put(&mut self, _: &str, address: Shared, seconds: u32) -> io::Result<()> {
        self.calls += 1;
        if self.refuses {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.addresses.insert(address.ip, self.now + Duration::from_secs(seconds.into()));
        Ok(())
    }

    fn remove(&mut self, _: &str, address: Shared) -> io::Result<()> {
        self.calls += 1;
        if self.addresses.remove(&address.ip).is_some() && self.first_of_all == Some(address.ip) {
            self.addresses.clear();
        }
        Ok(())
    }

    fn announce(&mut self, _: &str, ip: IpAddr) -> io::Result<()> {
        assert!(self.addresses.contains_key(&ip), "only what is here is told");
        self.announced.push(ip);
        Ok(())
    }

    fn say(&mut self, line: String) {
        self.said.push(line);
    }
}

pub struct Machine {
    pub node: Node,
    pub system: System,
    /// `false`: its process has died. What the system has, it keeps.
    pub alive: bool,
    /// Machines hear each other that are in the same part of the network.
    pub part: u8,
}

impl Machine {
    pub fn phase(&self) -> Phase {
        self.node.reports()[0].phase
    }

    /// Whether it answers for the address.
    pub fn has(&self, address: &str) -> bool {
        self.system.addresses.get(&ip(address)).is_some_and(|until| *until > self.system.now)
    }
}

pub struct Lan {
    pub now: Instant,
    pub machines: Vec<Machine>,
    /// For how long, in the last call of [`Lan::pass`], the address was nowhere, and at several places.
    pub nowhere: Duration,
    pub twice: Duration,
    /// To which machine a client in the part 0 sends what is for the address.
    pub believed: usize,
}

impl Lan {
    /// One machine for each of these configurations, at 10.0.0.1 and so on. Somebody serves at all of them.
    pub fn new(configurations: Vec<Vec<Section>>) -> Lan {
        let now = Instant::now();
        let mut lan = Lan { now, machines: Vec::new(), nowhere: Duration::ZERO, twice: Duration::ZERO, believed: usize::MAX };
        for (i, sections) in configurations.into_iter().enumerate() {
            let own = Some(IpAddr::from([10, 0, 0, i as u8 + 1]));
            let system = System { now, own, up: true, addresses: HashMap::new(), out: Vec::new(), announced: Vec::new(), said: Vec::new(), refuses: false, calls: 0, first_of_all: None };
            lan.machines.push(Machine { node: Node::default(), system, alive: true, part: 0 });
            lan.start(i, sections);
        }
        lan
    }

    /// The process of the machine `i` begins.
    pub fn start(&mut self, i: usize, sections: Vec<Section>) {
        let m = &mut self.machines[i];
        (m.node, m.alive) = (Node::default(), true);
        m.node.configure(self.now, &mut m.system, sections);
        m.node.serves(self.now, true);
    }

    /// Lets time pass.
    pub fn pass(&mut self, time: Duration) {
        (self.nowhere, self.twice) = (Duration::ZERO, Duration::ZERO);
        let end = self.now + time;
        while self.now < end {
            self.now += STEP;
            let mut sent = Vec::new();
            for (i, m) in self.machines.iter_mut().enumerate() {
                m.system.now = self.now;
                let told = m.system.announced.len();
                if m.alive {
                    m.node.run(self.now, &mut m.system);
                }
                if m.system.announced.len() > told && m.part == 0 && m.system.up {
                    self.believed = i;
                }
                let (from, part) = (m.system.own, m.part);
                sent.extend(m.system.out.drain(..).map(|(to, message)| (from, to, part, message)));
            }
            for (from, to, part, message) in sent {
                self.deliver(from, to, part, &message);
            }
            match self.machines.iter().filter(|m| m.has("10.0.0.100")).count() {
                0 => self.nowhere += STEP,
                1 => {}
                _ => self.twice += STEP,
            }
        }
    }

    /// A packet arrives at everybody in this part of the network but its sender.
    pub fn deliver(&mut self, from: Option<IpAddr>, to: IpAddr, part: u8, message: &[u8]) {
        let Some(from) = from else { return };
        for m in self.machines.iter_mut().filter(|m| m.alive && m.part == part && m.system.up) {
            if m.system.own != Some(from) && (to.is_multicast() || m.system.own == Some(to)) {
                m.node.receive(self.now, &mut m.system, "eth0", &Envelope { from, to, ttl: TTL }, message);
            }
        }
    }

    pub fn phases(&self) -> Vec<Phase> {
        self.machines.iter().map(Machine::phase).collect()
    }
}
