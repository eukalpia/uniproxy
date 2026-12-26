//! What sessions of datagrams need when another process takes the place of this one.
//!
//! With a reload the new worker gets the same sockets as the old one, and with them all that the clients
//! send from then on. So the old one gives it the sessions as well: each one's socket to the server, and
//! what is known of it. The server goes on talking to the same address and port, and nothing that is on
//! its way is lost, for it waits in the sockets.
//!
//! The new worker says which listeners it reads ([`Kin::take_over`]). When the old one is told to end, it
//! reads nothing more, sends its sessions and says that these are all; then the new one begins to read. If
//! there is no word for a while, it begins without them, and every client gets a new session.
//!
//! The old one keeps its own hold on the sockets until the new one says that it has them. A socket that is
//! nowhere but in a message is not safe on every system: macOS takes it for lost, and shuts it.
//!
//! The master makes the lines between them: it has a [`Line`], and every worker a [`Kin`].

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use uniproxy_io::ferry::{self, Ferry, LONGEST};
use uniproxy_io::{Sock, sock};
use uniproxy_rt::{self as rt, OwnCalls, Receiver, Sender};

use super::live::{Guards, Live};
use crate::gate::Open;
use super::{Here, Key};

/// The environment variable that tells a worker the descriptors of its lines: `12` or `12,13`, to the one
/// after it and to the one before.
pub const ENV: &str = "UNIPROXY_UDP_SESSIONS";

/// How long the clients of a new worker wait for the sessions of the old one, in the worst case.
const WAIT: Duration = Duration::from_secs(2);
/// So long a thread waits for the others to take in those who talk. They all begin at the same moment.
const FOR_ALL: Duration = Duration::from_millis(250);
/// How long the old one tries to get rid of them.
const LIMIT: Duration = Duration::from_secs(5);
/// How often the new one goes on after an error of the system.
const TRIES: u32 = 200;

/// The master's end of the line to the worker that runs.
#[derive(Default)]
pub struct Line(Option<Ferry>);

/// What the next worker gets.
pub struct Next {
    ours: Ferry,
    its: Ferry,
    before: Option<Ferry>,
    /// It has listeners, and so something to give one day.
    has: bool,
}

impl Line {
    /// For the next worker. `replaces`: the one that runs now is there to give something. `None`: there is nobody
    /// to talk to, as neither this one nor the next `has` listeners.
    pub fn next(&self, has: bool, replaces: bool) -> io::Result<Option<Next>> {
        let before = self.0.as_ref().filter(|_| replaces).map(Ferry::try_clone).transpose()?;
        if !has && before.is_none() {
            return Ok(None);
        }
        let (ours, its) = ferry::pair()?;
        Ok(Some(Next { ours, its, before, has }))
    }

    /// From now on it is this one that runs. (One without listeners has a line only to the one before it: nobody
    /// is to wait for its word.)
    pub fn is_of(&mut self, worker: Option<Next>) {
        self.0 = worker.filter(|next| next.has).map(|next| next.ours);
    }
}

impl Next {
    /// The value of [`ENV`], and the descriptors to start the worker with.
    pub fn pass_on(&self) -> (String, Vec<RawFd>) {
        let fds: Vec<RawFd> = std::iter::once(&self.its).chain(&self.before).map(AsRawFd::as_raw_fd).collect();
        (fds.iter().map(RawFd::to_string).collect::<Vec<_>>().join(","), fds)
    }
}

/// What a worker has of the ones before and after it.
pub struct Kin {
    after: Ferry,
    before: Mutex<Option<Ferry>>,
    /// Somebody was there before.
    replaces: bool,
    /// What the one after this has said.
    heir: Mutex<Heir>,
    desks: Mutex<HashMap<Place, Desk>>,
}

/// A listener on one thread. The system gives a client to the same thread of every worker.
type Place = (SocketAddr, usize);

#[derive(Default)]
struct Heir {
    /// The listeners of this process.
    ours: Vec<SocketAddr>,
    /// Those that it reads now. `None`: nobody has come after this one.
    reads: Option<HashSet<SocketAddr>>,
    /// The places whose sessions it has.
    has: HashSet<Place>,
}

/// What becomes of a listener when its process ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum After {
    /// Another process reads its sockets now.
    Followed,
    /// Another process is there, and has no such listener.
    Closed,
    Nobody,
}

/// Where the sessions for a place wait for it.
struct Desk {
    to: Sender<Arrival>,
    from: Option<Receiver<Arrival>>,
}

enum Arrival {
    Session(Box<Moved>, Sock),
    /// There are no more.
    All,
}

/// A process says that it takes the place of this one; what an earlier one has said does not count.
const HEIR: u8 = 1;
/// It reads the sockets of this address.
const READS: u8 = 2;
/// Sessions of a place, with their sockets.
const SESSIONS: u8 = 3;
/// There are no more of this place.
const ALL: u8 = 4;
/// The answer to it: they have arrived.
const HAS: u8 = 5;
/// How sessions are written. A worker of another version takes none that it cannot read.
const VERSION: u8 = 1;
/// Every thread.
const EVERY: u16 = u16::MAX;

fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Kin {
    /// What the master has passed on to this process, if it has. Once.
    pub fn inherited() -> Option<Kin> {
        static TAKEN: AtomicBool = AtomicBool::new(false);
        let text = std::env::var(ENV).ok()?;
        if TAKEN.swap(true, Ordering::Relaxed) { None } else { Kin::adopt(&text) }
    }

    fn adopt(text: &str) -> Option<Kin> {
        let mut ends = text.split(',').map(|fd| Ferry::adopt(fd.parse().ok()?));
        let after = ends.next()??;
        let before = ends.next().flatten();
        Some(Kin { after, replaces: before.is_some(), before: Mutex::new(before), heir: Mutex::default(), desks: Mutex::default() })
    }

    /// Tells the worker before this one that this one reads the listeners `ours` from now on. Nothing may
    /// fail after it.
    pub fn take_over(&self, ours: Vec<SocketAddr>) {
        if let Some(before) = &*lock(&self.before) {
            let _ = before.send(&[HEIR], &[]);
            for addr in &ours {
                let mut word = vec![READS];
                write_addr(&mut word, addr);
                let _ = before.send(&word, &[]);
            }
        }
        lock(&self.heir).ours = ours;
    }

    /// Reads what the worker after this one has said by now.
    fn hear(&self) -> MutexGuard<'_, Heir> {
        let mut heir = lock(&self.heir);
        let mut room = [0; LONGEST];
        loop {
            let len = match self.after.recv(&mut room) {
                Ok((len, _)) => len,
                Err(e) if e.kind() == io::ErrorKind::InvalidData => continue,
                Err(_) => break,
            };
            match room[..len].split_first() {
                Some((&HEIR, _)) => heir.reads = Some(HashSet::new()),
                Some((&READS, addr)) => {
                    let Some((addr, _)) = read_addr(addr) else { continue };
                    heir.reads.get_or_insert_default().insert(addr);
                    if !heir.ours.contains(&addr) {
                        // It is new there: nobody has to wait for sessions of it.
                        let _ = self.after.send(&place_word(&[ALL], addr, EVERY), &[]);
                    }
                }
                Some((&HAS, place)) => {
                    let Some((addr, thread, _)) = read_place(place) else { continue };
                    heir.has.insert((addr, thread.into()));
                }
                _ => {}
            }
        }
        heir
    }

    /// What becomes of the listener at `addr`. To be asked when this process is told to end.
    pub(super) fn after(&self, addr: SocketAddr) -> After {
        match &self.hear().reads {
            None => After::Nobody,
            Some(reads) if reads.contains(&addr) => After::Followed,
            Some(_) => After::Closed,
        }
    }

    fn desk<T>(&self, place: Place, then: impl FnOnce(&mut Desk) -> T) -> T {
        let mut desks = lock(&self.desks);
        then(desks.entry(place).or_insert_with(|| {
            let (to, from) = rt::channel();
            Desk { to, from: Some(from) }
        }))
    }

    /// Takes what the worker before this one gives, for the threads that it is for. One thread does it.
    pub async fn receive(&self, threads: usize) {
        let Some(before) = lock(&self.before).take() else { return };
        let Ok(calls) = before.sock().map(OwnCalls::from_sock) else { return };
        let (mut room, mut short) = ([0; LONGEST], 0);
        loop {
            // (When the last one has given up waiting, nobody wants any of it.)
            let Ok(got) = rt::timeout(WAIT + LIMIT, calls.read(|_| before.recv(&mut room))).await else { return };
            let (len, socks) = match got {
                Ok(got) => got,
                // The sessions in it are lost, and their clients begin others. Those that come after it are not.
                Err(e) if e.kind() == io::ErrorKind::InvalidData => continue,
                // It may be that this process has no room for more sockets at the moment.
                Err(_) if short < TRIES => {
                    short += 1;
                    rt::sleep(Duration::from_millis(1)).await;
                    continue;
                }
                Err(_) => return,
            };
            if let Some((&ALL, place)) = room[..len].split_first() {
                // Whatever was sent before it has been read before it.
                let _ = before.send(&[&[HAS], place].concat(), &[]);
            }
            self.sort(&room[..len], socks, threads);
        }
    }

    fn sort(&self, word: &[u8], socks: Vec<Sock>, threads: usize) -> Option<()> {
        let (kind, rest) = word.split_first()?;
        match *kind {
            ALL => {
                let (addr, thread, _) = read_place(rest)?;
                let which = if thread == EVERY { 0..threads } else { usize::from(thread)..usize::from(thread) + 1 };
                which.for_each(|thread| self.desk((addr, thread), |desk| desk.to.send(Arrival::All)));
            }
            SESSIONS => {
                let (addr, thread, rest) = read_place(rest.strip_prefix(&[VERSION])?)?;
                let place = (addr, usize::from(thread));
                let (mut rest, mut socks) = (rest, socks.into_iter());
                while let Some((len, more)) = rest.split_first_chunk() {
                    let (one, more) = more.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
                    rest = more;
                    let sock = socks.next()?;
                    if let Some(moved) = Moved::read(one).filter(|_| place.1 < threads) {
                        self.desk(place, |desk| desk.to.send(Arrival::Session(Box::new(moved), sock)));
                    }
                }
            }
            _ => {}
        }
        Some(())
    }
}

/// A session on its way.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Moved {
    client: SocketAddr,
    to: Option<IpAddr>,
    asked: u64,
    answers: u64,
    /// From the client and to it.
    bytes: [u64; 2],
    datagrams: [u64; 2],
    /// Milliseconds since it began, and since it was used.
    age: u64,
    silent: u64,
    server: String,
}

impl Moved {
    fn of(live: &Live, used: Instant) -> Moved {
        let (visit, now) = (live.visit.borrow(), rt::now());
        let since = |then: Instant| now.saturating_duration_since(then).as_millis() as u64;
        let (asked, answers) = live.tally.both();
        Moved {
            client: live.client,
            to: live.to,
            asked,
            answers,
            bytes: [visit.up.get(), visit.down.get()],
            datagrams: visit.datagrams.unwrap_or_default(),
            age: since(visit.since),
            silent: since(used),
            server: live.lease.server().name().to_owned(),
        }
    }

    fn numbers(&self) -> [u64; 8] {
        [self.asked, self.answers, self.bytes[0], self.bytes[1], self.datagrams[0], self.datagrams[1], self.age, self.silent]
    }

    fn write(&self, out: &mut Vec<u8>) {
        write_addr(out, &self.client);
        out.push(self.to.is_some().into());
        write_addr(out, &SocketAddr::new(self.to.unwrap_or(self.client.ip()), 0));
        self.numbers().iter().for_each(|n| out.extend(n.to_be_bytes()));
        out.extend(self.server.as_bytes());
    }

    fn read(bytes: &[u8]) -> Option<Moved> {
        let (client, rest) = read_addr(bytes)?;
        let (&has_to, rest) = rest.split_first()?;
        let (to, mut rest) = read_addr(rest)?;
        let mut number = || {
            let (n, more) = rest.split_first_chunk()?;
            rest = more;
            Some(u64::from_be_bytes(*n))
        };
        let [asked, answers, up, down, sent, heard, age, silent] = [number()?, number()?, number()?, number()?, number()?, number()?, number()?, number()?];
        let to = (has_to == 1).then_some(to.ip());
        let server = String::from_utf8(rest.to_vec()).ok()?;
        Some(Moved { client, to, asked, answers, bytes: [up, down], datagrams: [sent, heard], age, silent, server })
    }
}

fn place_word(kind: &[u8], addr: SocketAddr, thread: u16) -> Vec<u8> {
    let mut word = kind.to_vec();
    write_addr(&mut word, &addr);
    word.extend(thread.to_be_bytes());
    word
}

fn read_place(bytes: &[u8]) -> Option<(SocketAddr, u16, &[u8])> {
    let (addr, rest) = read_addr(bytes)?;
    let (thread, rest) = rest.split_first_chunk()?;
    Some((addr, u16::from_be_bytes(*thread), rest))
}

/// Always as long: the address as one of IPv6 (with a mark for those that are not), the port and the scope.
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
    let (ip, port) = (Ipv6Addr::from(*ip), u16::from_be_bytes(*port));
    let addr = match is_v4 {
        0 => SocketAddrV6::new(ip, port, 0, u32::from_be_bytes(*scope)).into(),
        _ => SocketAddr::new(IpAddr::V4(ip.to_ipv4_mapped()?), port),
    };
    Some((addr, rest))
}

/// The side of the new worker.
impl Here {
    /// Takes in the sessions of the worker before this one. The clients wait meanwhile.
    ///
    /// There may be fewer places than there were, and all threads share them. So first those who talk are taken in on all of
    /// them, and only then the others, who were never answered.
    pub(super) async fn take_in(self: &Rc<Self>, kin: &Kin) {
        let others = self.take_in_who_talks(kin).await;
        // (Whatever has come of it: nobody waits for a thread that has nothing to take in.)
        self.of.moved_in.fetch_add(1, Ordering::SeqCst);
        if others.is_empty() {
            return;
        }
        let until = rt::now() + FOR_ALL;
        while self.of.moved_in.load(Ordering::SeqCst) < self.of.settings.threads && rt::now() < until {
            rt::sleep(Duration::from_millis(1)).await;
        }
        for (moved, sock) in others {
            self.adopt(moved, sock);
        }
    }

    /// What is left are those who were never answered.
    async fn take_in_who_talks(self: &Rc<Self>, kin: &Kin) -> Vec<(Moved, Sock)> {
        let (place, mut others) = ((self.addr, self.thread), Vec::new());
        let Some(desk) = kin.replaces.then(|| kin.desk(place, |desk| desk.from.take())).flatten() else { return others };
        let until = rt::now() + WAIT;
        while let Ok(Some(Arrival::Session(moved, sock))) = rt::timeout(until.saturating_duration_since(rt::now()), desk.recv()).await {
            if moved.answers > 0 {
                self.adopt(*moved, sock);
            } else {
                others.push((*moved, sock));
            }
        }
        others
    }

    /// Goes on with a session, if its server is still one of the listener and the rules and limits let it in.
    /// Otherwise it is over, and the next datagram of the client begins another.
    fn adopt(self: &Rc<Self>, moved: Moved, sock: Sock) -> Option<()> {
        let key = Key::of(moved.client, moved.to);
        if self.table.borrow().get(&key).is_some() {
            return None;
        }
        let lease = self.picker.place_at(&moved.server, sock::peer_addr(&sock).ok()?)?;
        let connected = self.meter.connected();
        let guest = self.admit(moved.client, moved.to).ok()?;
        let seat = self.of.clients.enter(moved.client.ip())?;
        let place = self.place_for_moved(moved.answers > 0)?;
        let guards = Guards { _connected: connected, _seat: seat, place: Some(place).into() };
        let mut visit = self.visit(guest, key);
        let ago = |ms| rt::now().checked_sub(Duration::from_millis(ms)).unwrap_or_else(rt::now);
        (visit.since, visit.datagrams, visit.server) = (ago(moved.age), Some(moved.datagrams), Some(lease.seat().clone()));
        visit.session.asks(lease.server());
        visit.up.set(moved.bytes[0]);
        visit.down.set(moved.bytes[1]);
        let live = Live::new(self, (moved.client, moved.to), OwnCalls::from_sock(sock), lease, visit, guards);
        live.tally.set(moved.asked, moved.answers);
        self.enlist(key, &live, ago(moved.silent));
        if live.is_answered() {
            self.answered(&live, ago(moved.silent));
        }
        Some(())
    }
}

impl Here {
    /// There may be fewer places here than the old worker had. Then those who talk go before those who were never
    /// answered, and of those who talk the ones who did so last, whom the old worker sends last.
    fn place_for_moved(&self, answered: bool) -> Option<Open> {
        if let Some(place) = self.of.settings.gate.try_enter().or_else(|| self.make_room()) {
            return Some(place);
        }
        let live = self.table.borrow().most_silent().filter(|_| answered).map(|(live, _)| live.clone())?;
        let place = live.guards.place.take();
        self.end(&live, "RD");
        place
    }
}

/// The side of the old one.
impl Here {
    /// Gives all sessions to the worker that reads the socket now.
    pub(super) async fn hand_over(&self, kin: &Kin) {
        let Ok(calls) = kin.after.sock().map(OwnCalls::from_sock) else { return self.end_all() };
        let (until, thread) = (rt::now() + LIMIT, self.thread as u16);
        let mut kept = Vec::new();
        loop {
            let mut word = place_word(&[SESSIONS, VERSION], self.addr, thread);
            let few = self.next_ones(&mut word);
            if few.is_empty() {
                break;
            }
            let socks: Vec<_> = few.iter().map(|live| live.io.sock().as_fd()).collect();
            let sent = post(kin, &calls, &word, &socks, until).await;
            // The line of the log is written by the one who sees the end.
            few.iter().for_each(|live| if sent { live.visit.borrow_mut().forget() } else { live.visit.borrow_mut().end = "KD" });
            if !sent {
                return self.end_all();
            }
            kept.extend(few);
        }
        let told = post(kin, &calls, &place_word(&[ALL], self.addr, thread), &[], until).await;
        while told && !kept.is_empty() && rt::now() < until && !kin.hear().has.contains(&(self.addr, self.thread)) {
            rt::sleep(Duration::from_millis(1)).await;
        }
    }

    /// Takes as many sessions from the table as fit into `word`. Those who talk come first: the new worker may have
    /// less time or fewer places than there are sessions.
    fn next_ones(&self, word: &mut Vec<u8>) -> Vec<Rc<Live>> {
        let mut few = Vec::new();
        while few.len() < ferry::MOST {
            let Some((live, used)) = self.table.borrow().next_to_move().map(|(live, used)| (live.clone(), used)) else { break };
            let mut one = Vec::new();
            Moved::of(&live, used).write(&mut one);
            if word.len() + 2 + one.len() > LONGEST {
                if few.is_empty() {
                    self.end(&live, "KD"); // (a name of a server that is longer than any)
                    continue;
                }
                break;
            }
            word.extend((one.len() as u16).to_be_bytes());
            word.extend(one);
            self.detach(&live);
            few.push(live);
        }
        few
    }

    pub(super) fn end_all(&self) {
        loop {
            // (Not in the head of the loop: the table would be borrowed to its end.)
            let Some(live) = self.table.borrow().most_silent().map(|(live, _)| live.clone()) else { return };
            self.end(&live, "KD");
        }
    }
}

/// Sends `word` as soon as there is room for it. False: nobody takes it any more, or not in time.
async fn post(kin: &Kin, calls: &OwnCalls, word: &[u8], socks: &[std::os::fd::BorrowedFd<'_>], until: Instant) -> bool {
    loop {
        match calls.write_now(|_| kin.after.send(word, socks)) {
            Some(Ok(())) => return true,
            Some(Err(e)) if !ferry::is_full(&e) => return false,
            _ if rt::now() >= until => return false,
            Some(Err(_)) => rt::sleep(Duration::from_millis(1)).await,
            // (The reader may be gone for good.)
            None => _ = rt::timeout(Duration::from_millis(50), calls.writable()).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn moved(client: &str, to: Option<&str>) -> Moved {
        Moved {
            client: client.parse().unwrap(),
            to: to.map(|t| t.parse().unwrap()),
            asked: 1,
            answers: 2,
            bytes: [3, u64::MAX],
            datagrams: [5, 6],
            age: 7,
            silent: 8,
            server: "10.0.0.1:53".into(),
        }
    }

    #[test]
    fn sessions_come_back_as_they_were_and_nothing_else_is_one() {
        for m in [moved("1.2.3.4:5", Some("9.8.7.6")), moved("1.2.3.4:5", Some("::ffff:9.8.7.6")), moved("[fe80::1%7]:65535", None)] {
            let mut bytes = Vec::new();
            m.write(&mut bytes);
            assert_eq!(Moved::read(&bytes), Some(m.clone()));
            for len in 0..bytes.len() - m.server.len() {
                assert_eq!(Moved::read(&bytes[..len]), None, "{len}");
            }
            *bytes.last_mut().unwrap() = 0xff;
            assert_eq!(Moved::read(&bytes), None);
        }
    }

    /// A master with a worker, and the one that replaces it.
    fn two() -> (Kin, Kin) {
        let mut master = Line::default();
        let first = master.next(true, true).unwrap().unwrap();
        assert!(first.before.is_none(), "there was nobody");
        let old = adopted(&first);
        master.is_of(Some(first));
        let second = master.next(false, true).unwrap().unwrap();
        assert!(master.next(false, false).unwrap().is_none());
        (old, adopted(&second))
    }

    fn adopted(next: &Next) -> Kin {
        // As if it were another process: there each number has one owner.
        let own = |f: &Ferry| {
            let fd = std::mem::ManuallyDrop::new(f.try_clone().unwrap()).as_raw_fd();
            uniproxy_io::inherit::as_if_inherited(fd).unwrap();
            fd.to_string()
        };
        let text: Vec<String> = std::iter::once(&next.its).chain(&next.before).map(own).collect();
        Kin::adopt(&text.join(",")).unwrap()
    }

    /// Each end has one owner, whatever the text says.
    #[test]
    fn the_same_number_twice_is_one_line() {
        let first = Line::default().next(true, true).unwrap().unwrap();
        let fd = std::mem::ManuallyDrop::new(first.its.try_clone().unwrap()).as_raw_fd();
        uniproxy_io::inherit::as_if_inherited(fd).unwrap();
        let kin = Kin::adopt(&format!("{fd},{fd}")).unwrap();
        assert!(!kin.replaces && lock(&kin.before).is_none());
        assert!(Kin::adopt(&fd.to_string()).is_none());
    }

    #[test]
    fn the_old_one_learns_who_reads_what() {
        let (old, new) = two();
        let [a, b, c]: [SocketAddr; 3] = ["1.2.3.4:53", "[::]:53", "1.2.3.4:54"].map(|a| a.parse().unwrap());
        old.take_over(vec![a, b]);
        assert_eq!(old.after(a), After::Nobody);
        // One that did not come to serve does not count.
        new.take_over(vec![a, b]);
        new.take_over(vec![b, c]);
        assert_eq!([a, b].map(|addr| old.after(addr)), [After::Closed, After::Followed]);
        // For the one that is new there is nothing to wait for.
        rt::block_on(async {
            let reads = new.receive(2);
            let _ = rt::timeout(Duration::from_millis(50), reads).await;
            for thread in 0..2 {
                let desk = new.desk((c, thread), |desk| desk.from.take()).unwrap();
                assert!(matches!(desk.recv().await, Some(Arrival::All)));
            }
        });
    }

    /// With a reload that takes all listeners away, and another one that brings them back.
    #[test]
    fn nobody_waits_for_one_that_has_no_listeners() {
        let mut master = Line::default();
        let first = master.next(true, false).unwrap();
        master.is_of(first);
        let without = master.next(false, true).unwrap().unwrap();
        assert!(without.before.is_some(), "it tells the first one that nobody reads its sockets any more");
        master.is_of(Some(without));
        let third = master.next(true, true).unwrap().unwrap();
        assert!(third.before.is_none());
        assert!(!adopted(&third).replaces);
        master.is_of(Some(third));
        assert!(master.next(true, true).unwrap().unwrap().before.is_some());
    }

    #[test]
    fn a_message_that_is_not_whole_costs_its_own_sessions_only() {
        let (old, new) = two();
        let place: Place = ("1.2.3.4:53".parse().unwrap(), 1);
        let line = std::os::unix::net::UnixDatagram::from(old.after.sock().unwrap().as_fd().try_clone_to_owned().unwrap());
        let too_long = [&place_word(&[SESSIONS, VERSION], place.0, 1)[..], &[0; LONGEST]].concat();
        rt::block_on(async {
            // (More than one, and also as the first word.)
            for _ in 0..3 {
                line.send(&too_long).unwrap();
            }
            old.after.send(&place_word(&[ALL], place.0, 1), &[]).unwrap();
            rt::timeout(Duration::from_millis(50), new.receive(2)).await.unwrap_err();
            let desk = new.desk(place, |desk| desk.from.take()).unwrap();
            assert!(matches!(rt::timeout(Duration::from_secs(5), desk.recv()).await, Ok(Some(Arrival::All))));
        });
        assert_eq!(old.hear().has, HashSet::from([place]));
    }

    /// Where there are fewer places than there were, those who talk have them, and of those the last ones.
    #[test]
    fn who_was_answered_last_has_the_first_claim_on_a_place() {
        use crate::gate::{Gate, Global};
        use crate::lb::{Algo, Pool, ServerSpec};
        use crate::meter::Meter;
        use crate::udp::{Listener, Settings};

        let server: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let pool = Pool::with_limits(vec![ServerSpec::new(server)], Algo::RoundRobin);
        let name = pool.servers()[0].name().to_owned();
        rt::block_on(async {
            let gate = Gate::new("udp:test", 3, Global::new(3));
            let settings = Settings { gate: gate.clone(), rules: None, stick: None, timeout: WAIT, responses: None, per_client: 100, threads: 1, kin: None };
            let sock = sock::udp_open("127.0.0.1:0".parse().unwrap(), 1, &sock::ListenOpts::default()).unwrap().remove(0);
            let here = Here::new(sock, Listener::new(settings), 0, pool.picker(0), Meter::default(), None).unwrap();
            let comes = |port: u16, answers: u64| {
                let session = Moved { answers, server: name.clone(), ..moved(&format!("1.2.3.4:{port}"), None) };
                let sock = uniproxy_io::connect::datagrams_to(&server, &Default::default()).unwrap();
                here.adopt(session, sock).is_some()
            };
            let there = || (1..=20u16).filter(|port| here.table.borrow().get(&Key::of(SocketAddr::from(([1, 2, 3, 4], *port)), None)).is_some()).collect::<Vec<_>>();
            assert!((1..=5).all(|port| comes(port, 1)));
            assert_eq!((there(), gate.open()), (vec![3, 4, 5], 3));
            assert!(!comes(6, 0), "nobody makes room for one who was never answered");
            assert_eq!((there(), gate.open()), (vec![3, 4, 5], 3));
            here.end_all();
            assert!((7..=11).all(|port| comes(port, 0)));
            assert_eq!(there(), [9, 10, 11]);
            assert!(comes(12, 2) && comes(13, 1));
            assert_eq!((there(), gate.open()), (vec![11, 12, 13], 3));
            here.end_all();
            assert_eq!(gate.open(), 0);
        });
    }

    /// Until then the old one keeps its hold on them.
    #[test]
    fn the_new_one_says_that_the_sessions_have_arrived() {
        let (old, new) = two();
        let place: Place = ("1.2.3.4:53".parse().unwrap(), 1);
        old.after.send(&place_word(&[SESSIONS, VERSION], place.0, 1), &[]).unwrap();
        assert!(old.hear().has.is_empty());
        old.after.send(&place_word(&[ALL], place.0, 1), &[]).unwrap();
        rt::block_on(async { rt::timeout(Duration::from_millis(50), new.receive(2)).await.unwrap_err() });
        assert_eq!(old.hear().has, HashSet::from([place]));
    }

    #[test]
    fn a_word_that_is_not_right_brings_nothing() {
        let (_old, new) = two();
        let addr: SocketAddr = "1.2.3.4:53".parse().unwrap();
        let sock = || Sock::from(std::os::fd::OwnedFd::from(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()));
        let mut one = Vec::new();
        moved("1.2.3.4:5", None).write(&mut one);
        let word = |version: u8, thread: u16, len: usize| {
            let mut word = place_word(&[SESSIONS, version], addr, thread);
            word.extend((len as u16).to_be_bytes());
            word.extend(&one);
            word
        };
        new.sort(&word(VERSION + 1, 0, one.len()), vec![sock()], 1);
        new.sort(&word(VERSION, 0, one.len() + 1), vec![sock()], 1);
        new.sort(&word(VERSION, 7, one.len()), vec![sock()], 1);
        new.sort(&word(VERSION, 0, one.len()), vec![], 1);
        new.sort(&[], vec![], 1);
        new.sort(&[99; 80], vec![], 1);
        new.sort(&word(VERSION, 0, one.len()), vec![sock()], 1);
        new.sort(&place_word(&[ALL], addr, 0), vec![], 1);
        rt::block_on(async {
            let desk = new.desk((addr, 0), |desk| desk.from.take()).unwrap();
            assert!(matches!(desk.recv().await, Some(Arrival::Session(m, _)) if m.server == "10.0.0.1:53"));
            assert!(matches!(desk.recv().await, Some(Arrival::All)));
        });
        for bad in ["", "x", "1", "99999", "-1", ","] {
            assert!(Kin::adopt(bad).is_none(), "{bad}");
        }
    }
}
