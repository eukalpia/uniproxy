//! Where a server is: the name the configuration gives it, and the addresses of that name now.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};
use std::sync::{Mutex, MutexGuard, OnceLock};

use uniproxy_addr::{Addr, UnixAddr};

/// A name and its addresses. An empty list: the name is not known yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Addrs {
    /// As the configuration has it: `app:8080`, `10.0.0.5:80`.
    pub name: String,
    pub list: Vec<SocketAddr>,
    /// A unix socket, and then nothing else.
    pub unix: Option<UnixAddr>,
    /// What the resolver knows it by, if that is more than the name.
    pub asked_as: Option<String>,
}

impl Addrs {
    pub fn named(name: impl Into<String>, list: Vec<SocketAddr>) -> Addrs {
        Addrs { name: name.into(), list, unix: None, asked_as: None }
    }
}

impl From<SocketAddr> for Addrs {
    fn from(addr: SocketAddr) -> Addrs {
        Addrs::named(addr.to_string(), vec![addr])
    }
}

impl From<Addr> for Addrs {
    fn from(addr: Addr) -> Addrs {
        match addr {
            Addr::Ip(addr) => addr.into(),
            Addr::Unix(unix) => Addrs { name: unix.to_string(), list: Vec::new(), unix: Some(unix), asked_as: None },
        }
    }
}

/// What new addresses mean for a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Change {
    Same,
    Appeared(SocketAddr),
    Moved { from: SocketAddr, to: SocketAddr },
    Gone,
}

/// Asks for the name again; see [`Place::ask_with`].
type Ask = Box<dyn Fn() + Send + Sync>;

/// The addresses change while requests are on their way: [`Place::current`] takes no lock.
pub(super) struct Place {
    name: Box<str>,
    asked_as: Option<Box<str>>,
    /// A unix socket never moves.
    unix: Option<UnixAddr>,
    current: AddrCell,
    /// How many addresses there are.
    count: AtomicUsize,
    /// Every address of the name. Whoever changes `current` holds this lock.
    all: Mutex<Vec<SocketAddr>>,
    ask: OnceLock<Ask>,
}

impl Place {
    pub fn new(addrs: Addrs) -> Place {
        let nowhere = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        Place {
            name: addrs.name.into_boxed_str(),
            asked_as: addrs.asked_as.map(String::into_boxed_str),
            unix: addrs.unix,
            current: AddrCell::new(addrs.list.first().copied().unwrap_or(nowhere)),
            count: AtomicUsize::new(addrs.list.len()),
            all: Mutex::new(addrs.list),
            ask: OnceLock::new(),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn asked_as(&self) -> &str {
        self.asked_as.as_deref().unwrap_or(&self.name)
    }

    /// What a request calls it that nobody has given a `Host`: its name and port as the configuration has
    /// them, without the number that each of several servers of one name has. The name of SRV records
    /// has no port and tells a server nothing, so there it is the address in use; and a server at a
    /// unix socket is on this machine.
    pub fn authority(&self) -> String {
        if self.is_unix() {
            return "localhost".into();
        }
        let name = match self.name.rsplit_once('/') {
            Some((name, number)) if number.parse::<u32>().is_ok() => name,
            _ => &self.name,
        };
        match name.rsplit_once(':') {
            Some((_, port)) if port.parse::<u16>().is_ok() => name.into(),
            _ => self.current.get().to_string(),
        }
    }

    pub fn is_known(&self) -> bool {
        // Whoever sees that there is an address sees the address too.
        self.unix.is_some() || self.count.load(Ordering::Acquire) > 0
    }

    pub fn is_unix(&self) -> bool {
        self.unix.is_some()
    }

    pub fn current(&self) -> Addr {
        match self.unix {
            Some(unix) => Addr::Unix(unix),
            None => Addr::Ip(self.current.get()),
        }
    }

    /// The addresses other than `but`, for when nobody answers there. Every new connection
    /// asks: with one address, as most servers have, it takes no lock.
    pub fn others(&self, but: Addr) -> Vec<Addr> {
        if self.count.load(Ordering::Relaxed) < 2 {
            return Vec::new();
        }
        self.all().iter().copied().map(Addr::Ip).filter(|a| *a != but).collect()
    }

    /// `addr` answered: it is asked first from now on.
    pub fn answered(&self, addr: Addr) {
        let Addr::Ip(addr) = addr else { return };
        if self.current.get() == addr {
            return;
        }
        let all = self.all();
        // The name may have moved since the connection began.
        if all.contains(&addr) {
            self.current.set(addr);
        }
    }

    /// The name has these addresses now, or none. The current one stays if it is among them.
    pub fn set(&self, list: Vec<SocketAddr>) -> Change {
        if self.is_unix() {
            return Change::Same;
        }
        let mut all = self.all();
        let before = self.is_known().then(|| self.current.get());
        let change = match (before, list.first()) {
            (Some(b), Some(_)) if list.contains(&b) => Change::Same,
            (None, None) => Change::Same,
            (Some(from), Some(&to)) => Change::Moved { from, to },
            (None, Some(&to)) => Change::Appeared(to),
            (Some(_), None) => Change::Gone,
        };
        if let Change::Moved { to, .. } | Change::Appeared(to) = change {
            self.current.set(to);
        }
        self.count.store(list.len(), Ordering::Release);
        *all = list;
        change
    }

    /// What to do when the server cannot be reached: it may have moved.
    pub fn ask_with(&self, ask: Ask) {
        let _ = self.ask.set(ask);
    }

    /// Whether a resolver gives the addresses of this name.
    pub fn is_asked(&self) -> bool {
        self.ask.get().is_some()
    }

    pub fn ask(&self) {
        if let Some(ask) = self.ask.get() {
            ask();
        }
    }

    fn all(&self) -> MutexGuard<'_, Vec<SocketAddr>> {
        self.all.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// An address that every request reads and that hardly ever changes. A reader never waits: the
/// next value is written beside the one in use and then announced. Writers take turns (the
/// caller sees to it).
struct AddrCell {
    /// Its lowest bit says which slot is in use.
    version: AtomicU32,
    slots: [[AtomicU64; 3]; 2],
}

impl AddrCell {
    fn new(addr: SocketAddr) -> AddrCell {
        let of = |words: [u64; 3]| words.map(AtomicU64::new);
        AddrCell { version: AtomicU32::new(0), slots: [of(pack(addr)), of([0; 3])] }
    }

    fn get(&self) -> SocketAddr {
        loop {
            let version = self.version.load(Ordering::Acquire);
            let slot = &self.slots[(version & 1) as usize];
            let words = [0, 1, 2].map(|i| slot[i].load(Ordering::Relaxed));
            // Pairs with the fence in `set`: if any of the words is from a later write, the
            // version read next is a later one too.
            fence(Ordering::Acquire);
            if self.version.load(Ordering::Relaxed) == version {
                return unpack(words);
            }
        }
    }

    fn set(&self, addr: SocketAddr) {
        let next = self.version.load(Ordering::Relaxed).wrapping_add(1);
        fence(Ordering::Release);
        for (word, value) in self.slots[(next & 1) as usize].iter().zip(pack(addr)) {
            word.store(value, Ordering::Relaxed);
        }
        self.version.store(next, Ordering::Release);
    }
}

const V6: u64 = 1 << 16;

/// The IP in two words; then the port, the family and the scope of a link-local address.
fn pack(addr: SocketAddr) -> [u64; 3] {
    match addr {
        SocketAddr::V4(a) => [0, u64::from(u32::from(*a.ip())), u64::from(a.port())],
        SocketAddr::V6(a) => {
            let ip = u128::from(*a.ip());
            [(ip >> 64) as u64, ip as u64, u64::from(a.port()) | V6 | u64::from(a.scope_id()) << 32]
        }
    }
}

fn unpack([high, low, rest]: [u64; 3]) -> SocketAddr {
    let port = rest as u16;
    if rest & V6 == 0 {
        return SocketAddr::new(IpAddr::V4((low as u32).into()), port);
    }
    let ip = u128::from(high) << 64 | u128::from(low);
    std::net::SocketAddrV6::new(ip.into(), port, 0, (rest >> 32) as u32).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn every_kind_of_address_comes_back_as_it_was() {
        for s in ["0.0.0.0:0", "10.1.2.3:65535", "[::]:1", "[2001:db8::1]:443", "[fe80::1%7]:80", "[::ffff:1.2.3.4]:9"] {
            assert_eq!(unpack(pack(a(s))), a(s), "{s}");
        }
    }

    #[test]
    fn the_address_in_use_stays_while_the_name_has_it() {
        let p = Place::new(Addrs::named("app:80", vec![a("10.0.0.1:80"), a("10.0.0.2:80")]));
        p.answered(a("10.0.0.2:80").into());
        assert_eq!(p.current(), a("10.0.0.2:80").into());
        // DNS servers rotate their answers.
        assert_eq!(p.set(vec![a("10.0.0.3:80"), a("10.0.0.2:80")]), Change::Same);
        assert_eq!((p.current(), p.others(p.current())), (a("10.0.0.2:80").into(), vec![a("10.0.0.3:80").into()]));
        assert_eq!(p.set(vec![a("10.0.0.4:80")]), Change::Moved { from: a("10.0.0.2:80"), to: a("10.0.0.4:80") });
        p.answered(a("10.0.0.2:80").into());
        assert_eq!(p.current(), a("10.0.0.4:80").into(), "a late answer from an address that is gone");
    }

    #[test]
    fn a_name_gets_an_address_and_loses_it() {
        let p = Place::new(Addrs::named("app:80", vec![]));
        assert!(!p.is_known());
        assert_eq!(p.set(vec![]), Change::Same);
        assert_eq!(p.set(vec![a("10.0.0.1:80")]), Change::Appeared(a("10.0.0.1:80")));
        assert!(p.is_known());
        assert_eq!(p.set(vec![]), Change::Gone);
        assert!(!p.is_known());
        assert_eq!(p.set(vec![a("10.0.0.1:80")]), Change::Appeared(a("10.0.0.1:80")));
    }

    #[test]
    fn a_unix_socket_stays_where_it_is() {
        let at: Addr = "unix:/run/app.sock".parse().unwrap();
        let p = Place::new(at.into());
        assert_eq!((p.name(), p.is_known(), p.current()), ("unix:/run/app.sock", true, at));
        assert_eq!(p.set(vec![a("10.0.0.1:80")]), Change::Same);
        assert_eq!((p.current(), p.others(at)), (at, vec![]));
    }

    /// Readers see whole addresses only, never half of one and half of another.
    #[test]
    fn readers_never_see_a_mix() {
        let one = |i: u16| SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::from([i; 8])), i);
        let cell = AddrCell::new(one(1));
        std::thread::scope(|s| {
            let readers: Vec<_> = (0..3)
                .map(|_| {
                    s.spawn(|| {
                        for _ in 0..200_000 {
                            let got = cell.get();
                            assert_eq!(got, one(got.port()));
                        }
                    })
                })
                .collect();
            let mut i = 1u16;
            while readers.iter().any(|r| !r.is_finished()) {
                i = i % 60_000 + 1;
                cell.set(one(i));
            }
        });
    }
}
