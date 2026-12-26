//! Connection identifiers that say who keeps the connection: which process, and which thread.
//!
//! The kernel gives all datagrams of one address to one thread. When the address of a client
//! changes (another network, a NAT that forgot it), its datagrams reach another thread, which
//! knows nothing of the connection. After a reload, they all reach another process
//! (`generation`). But the identifier in them was made here, so it can tell.
//!
//! Others must not read that from it, nor see that two identifiers belong together (RFC 9000,
//! section 5.1): it is masked with a block cipher over the random part. Two bytes that are zero
//! before they are masked show which identifiers are ours.

use quinn_proto::{ConnectionId, ConnectionIdGenerator, InvalidCid};
use ring::aead::quic::{AES_128, HeaderProtectionKey};
use ring::rand::{SecureRandom, SystemRandom};
use std::sync::Arc;
use std::time::Duration;

use crate::generation;

const RANDOM: usize = 6;
pub(crate) const LEN: usize = RANDOM + 4;

/// Threads of a process that identifiers can tell apart.
pub(crate) const THREADS: usize = 1 << THREAD_BITS;
const THREAD_BITS: u32 = 10;
const _: () = assert!(generation::COUNT as u32 == 1 << (u16::BITS - THREAD_BITS));

/// Who keeps a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Keeper {
    pub generation: u8,
    pub thread: usize,
}

/// Makes and reads the identifiers of one listener. Cheap to clone.
#[derive(Clone)]
pub(crate) struct Cids {
    key: Arc<HeaderProtectionKey>,
}

impl Cids {
    pub fn new(key: &[u8; 16]) -> Cids {
        Cids { key: Arc::new(HeaderProtectionKey::new(&AES_128, key).expect("16 bytes")) }
    }

    fn mask(&self, random: &[u8]) -> u32 {
        let mut block = [0; 16];
        block[..RANDOM].copy_from_slice(random);
        let [a, b, c, d, _] = self.key.new_mask(&block).expect("16 bytes");
        u32::from_be_bytes([a, b, c, d])
    }

    pub(crate) fn make(&self, keeper: Keeper) -> [u8; LEN] {
        let mut id = [0; LEN];
        SystemRandom::new().fill(&mut id[..RANDOM]).expect("the system has random numbers");
        let who = u32::from(keeper.generation) << THREAD_BITS | keeper.thread as u32;
        let masked = who ^ self.mask(&id[..RANDOM]);
        id[RANDOM..].copy_from_slice(&masked.to_be_bytes());
        id
    }

    /// Who keeps the connection with this identifier. `None`: it is not one of ours. A foreign one
    /// of the same length is taken for ours once in 65536 times.
    pub fn read(&self, id: &[u8]) -> Option<Keeper> {
        let (random, masked) = id.split_first_chunk::<RANDOM>()?;
        let who = u16::try_from(u32::from_be_bytes(masked.try_into().ok()?) ^ self.mask(random)).ok()?;
        Some(Keeper { generation: (who >> THREAD_BITS) as u8, thread: usize::from(who) % THREADS })
    }

    /// Makes identifiers for the connections of `keeper`.
    pub fn of(&self, keeper: Keeper) -> impl Fn() -> Box<dyn ConnectionIdGenerator> + Send + Sync + 'static {
        let own = Own { cids: self.clone(), keeper };
        move || Box::new(own.clone())
    }
}

#[derive(Clone)]
struct Own {
    cids: Cids,
    keeper: Keeper,
}

impl ConnectionIdGenerator for Own {
    fn generate_cid(&mut self) -> ConnectionId {
        ConnectionId::new(&self.cids.make(self.keeper))
    }

    fn validate(&self, id: &ConnectionId) -> Result<(), InvalidCid> {
        self.cids.read(id).map(|_| ()).ok_or(InvalidCid)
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
    fn an_identifier_tells_its_keeper_to_us_only() {
        let (ours, others) = (Cids::new(&[1; 16]), Cids::new(&[2; 16]));
        let mut taken = 0;
        for i in 0..4000 {
            let keeper = Keeper { generation: (i % 64) as u8, thread: i % THREADS };
            let id = ours.make(keeper);
            assert_eq!(ours.read(&id), Some(keeper));
            taken += usize::from(others.read(&id).is_some());
        }
        assert!(taken < 5, "{taken} of 4000 foreign identifiers were taken for ours");
        assert_eq!(ours.read(b"short"), None);
        assert_eq!(ours.read(&[7; 20]), None);
    }

    #[test]
    fn the_identifier_of_a_datagram() {
        let mut long = vec![0xc0, 0, 0, 0, 1, 3, b'a', b'b', b'c', 0];
        assert_eq!(of(&long), Some(&b"abc"[..]));
        long[5] = 200;
        assert_eq!(of(&long), None);
        assert_eq!(of(b"\x400123456789 and more"), Some(&b"0123456789"[..]));
        assert_eq!(of(b"\x40 876"), None);
        assert_eq!(of(b""), None);
    }
}
