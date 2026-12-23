//! Connection identifiers that say which thread keeps the connection.
//!
//! The kernel gives all datagrams of one address to one thread. When the address of a client
//! changes (another network, a NAT that forgot it), its datagrams reach another thread, which
//! knows nothing of the connection. But the identifier in them was made here, so it can tell.
//!
//! Others must not read the thread from it, nor see that two identifiers belong together
//! (RFC 9000, section 5.1): the number is masked with a block cipher over the random part.

use quinn_proto::{ConnectionId, ConnectionIdGenerator, InvalidCid};
use ring::aead::quic::{AES_128, HeaderProtectionKey};
use ring::rand::{SecureRandom, SystemRandom};
use std::sync::Arc;
use std::time::Duration;

const RANDOM: usize = 6;
pub(crate) const LEN: usize = RANDOM + 2;

/// Makes and reads the identifiers of one listener. Cheap to clone.
#[derive(Clone)]
pub(crate) struct Cids {
    key: Arc<HeaderProtectionKey>,
    threads: u16,
}

impl Cids {
    pub fn new(key: &[u8; 16], threads: u16) -> Cids {
        Cids { key: Arc::new(HeaderProtectionKey::new(&AES_128, key).expect("16 bytes")), threads }
    }

    fn mask(&self, random: &[u8]) -> u16 {
        let mut block = [0; 16];
        block[..RANDOM].copy_from_slice(random);
        let mask = self.key.new_mask(&block).expect("16 bytes");
        u16::from_be_bytes([mask[0], mask[1]])
    }

    fn make(&self, thread: u16) -> [u8; LEN] {
        let mut id = [0; LEN];
        SystemRandom::new().fill(&mut id[..RANDOM]).expect("the system has random numbers");
        let masked = thread ^ self.mask(&id[..RANDOM]);
        id[RANDOM..].copy_from_slice(&masked.to_be_bytes());
        id
    }

    /// The thread whose connection has this identifier. `None`: it is not one of ours. A foreign
    /// one is taken for ours once in 65536 / `threads` times.
    pub fn thread(&self, id: &[u8]) -> Option<usize> {
        let (random, masked) = id.try_into().ok().map(|id: &[u8; LEN]| id.split_at(RANDOM))?;
        let thread = u16::from_be_bytes([masked[0], masked[1]]) ^ self.mask(random);
        (thread < self.threads).then_some(usize::from(thread))
    }

    /// Makes identifiers for the connections of one thread.
    pub fn of_thread(&self, thread: usize) -> impl Fn() -> Box<dyn ConnectionIdGenerator> + Send + Sync + 'static {
        let own = OfThread { cids: self.clone(), thread: thread as u16 };
        move || Box::new(own.clone())
    }
}

#[derive(Clone)]
struct OfThread {
    cids: Cids,
    thread: u16,
}

impl ConnectionIdGenerator for OfThread {
    fn generate_cid(&mut self) -> ConnectionId {
        ConnectionId::new(&self.cids.make(self.thread))
    }

    fn validate(&self, id: &ConnectionId) -> Result<(), InvalidCid> {
        self.cids.thread(id).map(|_| ()).ok_or(InvalidCid)
    }

    fn cid_len(&self) -> usize {
        LEN
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

/// The identifier that a datagram is sent to (RFC 8999, section 5): the same place in all versions
/// for long headers, and known to us for short ones.
pub(crate) fn of(datagram: &[u8]) -> Option<&[u8]> {
    const LONG: u8 = 0x80;
    if datagram.first()? & LONG == 0 {
        return datagram.get(1..1 + LEN);
    }
    let len = usize::from(*datagram.get(5)?);
    datagram.get(6..6 + len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_identifier_tells_its_thread_to_us_only() {
        let (ours, others) = (Cids::new(&[1; 16], 8), Cids::new(&[2; 16], 8));
        let mut taken = 0;
        for i in 0..4000 {
            let id = ours.make(i % 8);
            assert_eq!(ours.thread(&id), Some(usize::from(i % 8)));
            taken += usize::from(others.thread(&id).is_some());
        }
        assert!(taken < 20, "{taken} of 4000 foreign identifiers were taken for ours");
        assert_eq!(ours.thread(b"short"), None);
        assert_eq!(ours.thread(&[7; 20]), None);
    }

    #[test]
    fn the_identifier_of_a_datagram() {
        let mut long = vec![0xc0, 0, 0, 0, 1, 3, b'a', b'b', b'c', 0];
        assert_eq!(of(&long), Some(&b"abc"[..]));
        long[5] = 200;
        assert_eq!(of(&long), None);
        assert_eq!(of(b"\x40 87654321 and more"), Some(&b" 8765432"[..]));
        assert_eq!(of(b"\x40 876"), None);
        assert_eq!(of(b""), None);
    }
}
