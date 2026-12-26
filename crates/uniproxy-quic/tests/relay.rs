//! A network between the client and the server that loses datagrams, or gives the client another
//! address.

#![allow(dead_code)] // the tests of other crates use this file, too

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

#[derive(Default)]
pub struct Network {
    /// One datagram of so many is lost; 0: none.
    pub loses_one_of: AtomicUsize,
    /// So long is a datagram of the client on its way, in milliseconds.
    pub delays: AtomicU64,
    /// Set it to give the client another address.
    pub moves: AtomicBool,
    pub over: AtomicBool,
    /// The last datagram of the client, and all of them.
    pub last: std::sync::Mutex<Vec<u8>>,
    pub sent: std::sync::Mutex<Vec<Vec<u8>>>,
    /// While it is set, what the server says does not come through; it does afterwards.
    pub holds: AtomicBool,
}

/// The network ends with this.
pub struct Relay {
    pub network: Arc<Network>,
    pub addr: SocketAddr,
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.network.over.store(true, Ordering::Relaxed);
    }
}

fn socket() -> UdpSocket {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(1))).unwrap();
    s
}

/// Passes datagrams between a client, who talks to the address of the relay, and `server`.
pub fn relay(server: SocketAddr) -> Relay {
    let network = Arc::new(Network::default());
    let (state, inside) = (network.clone(), socket());
    let addr = inside.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut outside, mut client, mut count) = (socket(), None, 0usize);
        let mut room = vec![0; 65536];
        let mut held: Vec<Vec<u8>> = Vec::new();
        let mut lost = || {
            count += 1;
            let one_of = state.loses_one_of.load(Ordering::Relaxed);
            one_of > 0 && count % one_of == 0
        };
        while !state.over.load(Ordering::Relaxed) {
            if state.moves.swap(false, Ordering::Relaxed) {
                outside = socket();
            }
            while let Ok((n, from)) = inside.recv_from(&mut room) {
                client = Some(from);
                *state.last.lock().unwrap() = room[..n].to_vec();
                state.sent.lock().unwrap().push(room[..n].to_vec());
                std::thread::sleep(Duration::from_millis(state.delays.load(Ordering::Relaxed)));
                if !lost() {
                    let _ = outside.send_to(&room[..n], server);
                }
            }
            if !state.holds.load(Ordering::Relaxed) {
                held.drain(..).for_each(|datagram| drop(inside.send_to(&datagram, client.unwrap())));
            }
            while let Ok((n, _)) = outside.recv_from(&mut room) {
                if state.holds.load(Ordering::Relaxed) {
                    held.push(room[..n].to_vec());
                } else if !lost() {
                    let _ = inside.send_to(&room[..n], client.unwrap());
                }
            }
        }
    });
    Relay { network, addr }
}
