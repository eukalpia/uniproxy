//! The UDP socket of one thread: many datagrams with one system call, their marks and addresses.

use std::array;
use std::cell::{Cell, RefCell};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;

use quinn_proto::{EcnCodepoint, Transmit};
use quinn_udp::{BATCH_SIZE, RecvMeta, UdpSocketState};
use uniproxy_io::Sock;
use uniproxy_rt::{self as rt, OwnCalls};

use crate::notify::Notify;

/// Where a datagram came from, and how.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Arrival {
    pub from: SocketAddr,
    /// Our address that it was sent to: answers leave from there.
    pub to: Option<IpAddr>,
    pub ecn: Option<EcnCodepoint>,
}

pub(crate) struct Socket {
    io: OwnCalls,
    state: UdpSocketState,
    /// Answers may say which address they come from.
    says_whence: bool,
    /// The system has no room for more datagrams.
    full: Cell<bool>,
    /// Who wants to know when it has.
    waiting: RefCell<Vec<Rc<Notify>>>,
}

/// Room for what one call receives. The system gives the memory page by page as it is used.
pub(crate) struct Room {
    bytes: Vec<u8>,
    /// Bytes for one message, which may consist of many datagrams of one sender.
    each: usize,
    meta: [RecvMeta; BATCH_SIZE],
}

impl Socket {
    pub fn new(sock: Sock) -> io::Result<Socket> {
        let state = UdpSocketState::new((&sock).into())?;
        let says_whence = uniproxy_io::datagrams::may_say_whence(&uniproxy_io::sock::local_addr(&sock)?);
        Ok(Socket { io: OwnCalls::from_sock(sock), state, says_whence, full: Cell::default(), waiting: RefCell::default() })
    }

    /// Whether the system sends a datagram whole or not at all, as the search for the longest
    /// one that fits the path needs it.
    pub fn never_fragments(&self) -> bool {
        !self.state.may_fragment()
    }

    /// Datagrams that one call can send.
    pub fn segments(&self) -> usize {
        self.state.max_gso_segments()
    }

    pub fn room(&self) -> Room {
        let (each, count) = match self.state.gro_segments() {
            1 => (2048, BATCH_SIZE),
            _ => (64 * 1024, BATCH_SIZE.min(16)),
        };
        Room { bytes: vec![0; each * count], each, meta: [RecvMeta::default(); BATCH_SIZE] }
    }

    /// Receives what is there, or waits for something. Tells how many messages `room` holds.
    pub async fn recv(&self, room: &mut Room) -> io::Result<usize> {
        let Room { bytes, each, meta } = room;
        self.io
            .read(|fd| {
                let count = bytes.len() / *each;
                let mut rooms = bytes.chunks_exact_mut(*each);
                let mut parts: [_; BATCH_SIZE] = array::from_fn(|_| IoSliceMut::new(rooms.next().unwrap_or_default()));
                self.state.recv((&fd).into(), &mut parts[..count], &mut meta[..count])
            })
            .await
    }

    /// Hands a datagram, or several for one receiver, to the system. `false`: it takes none now,
    /// and `then` hears when it does. What the system refuses for another reason is lost, as it
    /// could be on its way.
    pub fn send(self: &Rc<Self>, t: &Transmit, contents: &[u8], then: Option<&Rc<Notify>>) -> bool {
        if !self.full.get() {
            let datagrams = quinn_udp::Transmit {
                destination: t.destination,
                ecn: t.ecn.and_then(|e| quinn_udp::EcnCodepoint::from_bits(e as u8)),
                contents,
                segment_size: t.segment_size,
                src_ip: t.src_ip.filter(|_| self.says_whence),
            };
            if self.io.write_now(|fd| self.state.try_send((&fd).into(), &datagrams)).is_some() {
                return true;
            }
            self.full.set(true);
            rt::spawn(self.clone().has_room());
        }
        // Once, however often it tries meanwhile.
        self.waiting.borrow_mut().extend(then.filter(|w| !w.in_line.replace(true)).cloned());
        false
    }

    async fn has_room(self: Rc<Self>) {
        self.io.writable().await;
        self.full.set(false);
        for w in self.waiting.take() {
            w.in_line.set(false);
            w.notify();
        }
    }
}

impl Room {
    /// The datagrams of the first `messages`, one by one.
    pub fn each(&self, messages: usize, mut then: impl FnMut(Arrival, &[u8])) {
        for (bytes, m) in self.bytes.chunks_exact(self.each).zip(&self.meta[..messages]) {
            let ecn = m.ecn.and_then(|e| EcnCodepoint::from_bits(e as u8));
            let arrival = Arrival { from: m.addr, to: m.dst_ip, ecn };
            for datagram in bytes[..m.len].chunks(m.stride.max(1)) {
                then(arrival, datagram);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A connection that tries again and again while the system takes nothing is told once.
    #[test]
    fn who_waits_for_room_waits_once() {
        rt::block_on(async {
            let own = uniproxy_io::sock::udp_open(([127, 0, 0, 1], 0).into(), 1, &uniproxy_io::sock::ListenOpts::default()).unwrap();
            let to = uniproxy_io::sock::local_addr(&own[0]).unwrap();
            let socket = Rc::new(Socket::new(own.into_iter().next().unwrap()).unwrap());
            let (one, other) = (Rc::<Notify>::default(), Rc::<Notify>::default());
            let t = Transmit { destination: to, ecn: None, size: 1, segment_size: None, src_ip: None };
            for _ in 0..2 {
                socket.full.set(true);
                for _ in 0..1000 {
                    assert!(!socket.send(&t, b"x", Some(&one)));
                }
                assert!(!socket.send(&t, b"x", Some(&other)));
                assert_eq!(socket.waiting.borrow().len(), 2);
                socket.clone().has_room().await;
                assert!(socket.waiting.borrow().is_empty());
                for w in [&one, &other] {
                    assert!(w.is_set());
                    w.wait().await;
                }
                assert!(socket.send(&t, b"x", Some(&one)));
            }
        });
    }
}
