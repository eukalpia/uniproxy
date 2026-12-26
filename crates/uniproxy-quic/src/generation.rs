//! What the connections of a process need when another one takes its place.
//!
//! With a reload, a new worker reads the sockets that the old one has read, whose connections go
//! on. Only one of them can: the new one, and it passes on what is not for its own connections.
//! The identifiers of a connection tell whose it is, as every worker has a number, its
//! *generation*. All of them have the same secret. So if a worker is gone, the next one can tell
//! its clients that their connections are lost; they do not have to wait until they give up.
//!
//! The master has [`Generations`] and gives a [`Generation`] to every worker.

use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use quinn_proto::EcnCodepoint;
use ring::rand::{SecureRandom, SystemRandom};
use uniproxy_io::inbox::{self, Inbox, LONGEST, Outbox, Sent};

use crate::socket::Arrival;

/// How many numbers there are. A number is used again when its worker is gone.
pub(crate) const COUNT: u8 = 64;

/// The environment variable that tells a worker its number, and the descriptors it has inherited:
/// `5=12,4=13,3=15`, its own first.
pub const ENV: &str = "UNIPROXY_QUIC_GENERATIONS";

pub(crate) type Secret = [u8; 32];

fn random() -> Secret {
    let mut secret = [0; 32];
    SystemRandom::new().fill(&mut secret).expect("the system has random numbers");
    secret
}

/// The workers of a master that may still have connections.
pub struct Generations {
    secret: Secret,
    next: u8,
    alive: Vec<(u8, Outbox)>,
}

impl Default for Generations {
    fn default() -> Self {
        Generations { secret: random(), next: 0, alive: Vec::new() }
    }
}

impl Generations {
    /// For the next worker, which will pass on what is for those that are still alive.
    pub fn of_next_worker(&mut self) -> io::Result<Generation> {
        let free = (0..COUNT).map(|i| (self.next + i) % COUNT).find(|n| self.alive.iter().all(|(taken, _)| taken != n));
        let number = free.ok_or_else(|| io::Error::other("too many workers have not finished yet"))?;
        let (to, from) = inbox::pair()?;
        let older = self.alive.iter().map(|(n, to)| Ok((*n, to.try_clone()?))).collect::<io::Result<_>>()?;
        to.send(&self.secret); // the first message
        self.next = (number + 1) % COUNT;
        self.alive.push((number, to));
        Ok(Generation { number, secret: self.secret, inbox: Mutex::new(Some(from)), older })
    }

    /// The worker with this number has ended.
    pub fn ended(&mut self, number: u8) {
        self.alive.retain(|(n, _)| *n != number);
    }
}

/// The place of a process among those that read the same sockets one after another.
pub struct Generation {
    number: u8,
    secret: Secret,
    /// What newer ones pass on to this one, until a thread takes it.
    inbox: Mutex<Option<Inbox>>,
    /// Older ones that may still have connections.
    older: Vec<(u8, Outbox)>,
}

/// Whose a datagram is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Whose {
    Ours,
    /// An older process has got it.
    Passed,
    /// A newer process reads the socket as well, and will get the next one.
    Newer,
    /// The process whose it was is gone.
    Nobodys,
}

impl Generation {
    /// Of a process without a master.
    pub fn only() -> Generation {
        Generation { number: 0, secret: random(), inbox: Mutex::default(), older: Vec::new() }
    }

    /// What the master has passed on to this process, if it has. Once.
    pub fn inherited() -> Option<Generation> {
        static TAKEN: AtomicBool = AtomicBool::new(false);
        let text = std::env::var(ENV).ok()?;
        if TAKEN.swap(true, Ordering::Relaxed) { None } else { Generation::adopt(&text) }
    }

    fn adopt(text: &str) -> Option<Generation> {
        let ((number, fd), older_fds) = parse_env(text)?;
        let inbox = Inbox::adopt(fd)?;
        let mut secret = [0; 32];
        if inbox.recv(&mut secret).ok()? != secret.len() {
            return None;
        }
        let older = older_fds.into_iter().filter_map(|(n, fd)| Some((n, Outbox::adopt(fd)?))).collect();
        Some(Generation { number, secret, inbox: Mutex::new(Some(inbox)), older })
    }

    /// For the process that it is made for: the value of [`ENV`], and the descriptors to start it with. This
    /// one is to be dropped after the start.
    pub fn pass_on(&self) -> io::Result<(String, Vec<RawFd>)> {
        let inbox = self.inbox.lock().unwrap_or_else(|p| p.into_inner());
        let own = inbox.as_ref().ok_or(io::ErrorKind::NotFound)?.as_raw_fd();
        let ends: Vec<End> = std::iter::once((self.number, own)).chain(self.older.iter().map(|(n, to)| (*n, to.as_raw_fd()))).collect();
        let text: Vec<String> = ends.iter().map(|(number, fd)| format!("{number}={fd}")).collect();
        Ok((text.join(","), ends.into_iter().map(|(_, fd)| fd).collect()))
    }

    pub fn number(&self) -> u8 {
        self.number
    }

    pub(crate) fn secret(&self) -> &Secret {
        &self.secret
    }

    pub(crate) fn take_inbox(&self) -> Option<Inbox> {
        self.inbox.lock().unwrap_or_else(|p| p.into_inner()).take()
    }

    /// Tells the older ones that this one reads the sockets of `addr` from now on.
    pub(crate) fn announce(&self, addr: SocketAddr) {
        let mut message = Vec::new();
        Word::Reads(addr).write(&mut message);
        for (_, to) in &self.older {
            to.send(&message);
        }
    }

    /// Finds the process that `generation` belongs to, and passes the datagram on to an older one.
    pub(crate) fn sort(&self, generation: u8, arrival: Arrival, datagram: &[u8], out: &mut Vec<u8>) -> Whose {
        if generation == self.number {
            return Whose::Ours;
        }
        if let Some((_, to)) = self.older.iter().find(|(n, _)| *n == generation) {
            // Longer than any client was told that it may send.
            if datagram.len() > LONGEST - BEFORE_DATAGRAM {
                return Whose::Passed;
            }
            out.clear();
            Word::Datagram(arrival, datagram).write(out);
            return if to.send(out) == Sent::Gone { Whose::Nobodys } else { Whose::Passed };
        }
        let ahead = (generation + COUNT - self.number) % COUNT;
        if ahead < COUNT / 2 { Whose::Newer } else { Whose::Nobodys }
    }
}

/// What a newer process says to an older one.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Word<'a> {
    /// It reads the sockets of this address from now on.
    Reads(SocketAddr),
    /// This has come for a connection of the older one.
    Datagram(Arrival, &'a [u8]),
}

/// The number of a generation and the descriptor of its end.
pub(crate) type End = (u8, RawFd);

/// Parses [`ENV`] into `(own, older)` pairs of `(generation, fd)` without touching any OS file
/// descriptor.
pub(crate) fn parse_env(text: &str) -> Option<(End, Vec<End>)> {
    let mut ends = text.split(',').map(|end| {
        let (number, fd) = end.split_once('=')?;
        Some((number.parse().ok().filter(|n| *n < COUNT)?, fd.parse().ok()?))
    });
    let first = ends.next()??;
    let older = ends.flatten().collect();
    Some((first, older))
}

const READS: u8 = 1;
const DATAGRAM: u8 = 2;
/// What stands before the bytes of a datagram: the kind, two addresses, and two bytes.
pub(crate) const BEFORE_DATAGRAM: usize = 1 + 2 * 23 + 2;

impl<'a> Word<'a> {
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        match self {
            Word::Reads(addr) => {
                out.push(READS);
                write_addr(out, addr);
            }
            Word::Datagram(Arrival { from, to, ecn }, bytes) => {
                out.push(DATAGRAM);
                write_addr(out, from);
                write_addr(out, &SocketAddr::new(to.unwrap_or(from.ip()), 0));
                out.extend([u8::from(to.is_some()), ecn.map_or(0, |e| e as u8)]);
                out.extend_from_slice(bytes);
            }
        }
        debug_assert!(out.len() <= LONGEST);
    }

    pub fn read(message: &'a [u8]) -> Option<Word<'a>> {
        let (kind, rest) = message.split_first()?;
        let (addr, rest) = read_addr(rest)?;
        match *kind {
            READS => Some(Word::Reads(addr)),
            DATAGRAM => {
                let (to, rest) = read_addr(rest)?;
                let ([is_known, ecn], bytes) = rest.split_first_chunk()?;
                let to = (*is_known == 1).then_some(to.ip());
                Some(Word::Datagram(Arrival { from: addr, to, ecn: EcnCodepoint::from_bits(*ecn) }, bytes))
            }
            _ => None,
        }
    }
}

/// Always as long: the address as one of IPv6 (with a mark for those that are not), the port and
/// the scope.
fn write_addr(out: &mut Vec<u8>, addr: &SocketAddr) {
    let (is_v4, ip, scope) = match addr {
        SocketAddr::V4(a) => (1, a.ip().to_ipv6_mapped(), 0),
        SocketAddr::V6(a) => (0, *a.ip(), a.scope_id()),
    };
    out.push(is_v4);
    out.extend(ip.octets());
    out.extend(addr.port().to_be_bytes());
    out.extend(scope.to_be_bytes());
}

fn read_addr(bytes: &[u8]) -> Option<(SocketAddr, &[u8])> {
    let ([is_v4], rest) = bytes.split_first_chunk()?;
    let (ip, rest) = rest.split_first_chunk::<16>()?;
    let (port, rest) = rest.split_first_chunk()?;
    let (scope, rest) = rest.split_first_chunk()?;
    let (ip, port) = (std::net::Ipv6Addr::from(*ip), u16::from_be_bytes(*port));
    let addr = match is_v4 {
        0 => SocketAddrV6::new(ip, port, 0, u32::from_be_bytes(*scope)).into(),
        _ => SocketAddr::new(IpAddr::V4(ip.to_ipv4_mapped()?), port),
    };
    Some((addr, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arrival(from: &str, to: Option<&str>) -> Arrival {
        Arrival { from: from.parse().unwrap(), to: to.map(|t| t.parse().unwrap()), ecn: Some(EcnCodepoint::Ce) }
    }

    /// The next word in an inbox.
    fn next(inbox: &Inbox) -> Option<String> {
        let mut room = [0; LONGEST];
        let len = inbox.recv(&mut room).ok()?;
        Some(Word::read(&room[..len]).map_or_else(|| format!("{len} bytes"), |w| format!("{w:?}")))
    }

    #[test]
    fn the_longest_datagram_just_fits() {
        let mut out = Vec::new();
        let longest = [7; LONGEST - BEFORE_DATAGRAM];
        Word::Datagram(arrival("[fe80::1%7]:65535", Some("1.2.3.4")), &longest).write(&mut out);
        assert_eq!(out.len(), LONGEST);
    }

    #[test]
    fn words_come_back_as_they_were() {
        let mut out = Vec::new();
        for (from, to) in [("1.2.3.4:5", Some("9.8.7.6")), ("[::ffff:1.2.3.4]:5", Some("::ffff:9.8.7.6")), ("[fe80::1%7]:65535", None)] {
            out.clear();
            let word = Word::Datagram(arrival(from, to), b"what came");
            word.write(&mut out);
            assert_eq!(format!("{:?}", Word::read(&out).unwrap()), format!("{word:?}"));
            for len in 0..out.len() - b"what came".len() {
                assert!(Word::read(&out[..len]).is_none(), "{len}");
            }
        }
        assert!(Word::read(&[9; 64]).is_none());
    }

    #[test]
    fn a_datagram_goes_to_the_process_it_is_for() {
        let mut master = Generations::default();
        let (first, second, third) = (master.of_next_worker().unwrap(), master.of_next_worker().unwrap(), master.of_next_worker().unwrap());
        assert_eq!([first.number, second.number, third.number], [0, 1, 2]);
        assert!(first.secret == third.secret);

        let (mut out, from) = (Vec::new(), arrival("1.2.3.4:5", None));
        let mut sort = |by: &Generation, of: u8| by.sort(of, from, b"bytes", &mut out);
        assert_eq!([0, 1, 2, 3, 63].map(|of| sort(&second, of)), [Whose::Passed, Whose::Ours, Whose::Newer, Whose::Newer, Whose::Nobodys]);
        third.announce("[::]:443".parse().unwrap());

        let inbox = first.take_inbox().unwrap();
        assert!(first.take_inbox().is_none());
        assert_eq!(next(&inbox).unwrap(), "32 bytes", "the secret, for a process that has inherited it");
        assert!(next(&inbox).unwrap().starts_with("Datagram(Arrival { from: 1.2.3.4:5, to: None, ecn: Some(Ce) }, [98, "));
        assert_eq!(next(&inbox).unwrap(), "Reads([::]:443)");
        assert_eq!(next(&inbox), None);
        drop(inbox);
        assert_eq!([0, 1].map(|of| sort(&third, of)), [Whose::Nobodys, Whose::Passed]);
    }

    #[test]
    fn a_number_is_free_when_its_process_has_ended() {
        let mut master = Generations::default();
        let all: Vec<_> = (0..COUNT).map(|_| master.of_next_worker().unwrap()).collect();
        assert_eq!(all.last().unwrap().older.len(), usize::from(COUNT) - 1);
        assert!(master.of_next_worker().is_err());
        master.ended(17);
        assert_eq!(master.of_next_worker().unwrap().number, 17);
    }

    #[test]
    fn what_was_passed_on_is_adopted_once_it_is_whole() {
        let mut master = Generations::default();
        let (first, second) = (master.of_next_worker().unwrap(), master.of_next_worker().unwrap());
        let (text, fds) = second.pass_on().unwrap();
        assert_eq!(fds.len(), 2);
        fds.iter().for_each(|fd| uniproxy_io::inherit::as_if_inherited(*fd).unwrap());
        let (inbox, older) = (second.take_inbox().unwrap(), second.older);
        // As if it were another process: the numbers have one owner.
        std::mem::forget((inbox, older));
        let adopted = Generation::adopt(&text).unwrap();
        assert!(adopted.number == 1 && adopted.secret == first.secret && adopted.older.len() == 1);
        adopted.announce("1.2.3.4:5".parse().unwrap());
        let inbox = first.take_inbox().unwrap();
        assert_eq!([next(&inbox).unwrap(), next(&inbox).unwrap()], ["32 bytes", "Reads(1.2.3.4:5)"]);
        for bad in ["", "1", "1=", "1=x", "64=3", "x=3", "1=99999"] {
            assert!(Generation::adopt(bad).is_none(), "{bad}");
        }
    }
}
