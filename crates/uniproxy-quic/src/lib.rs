//! QUIC (RFC 9000, 9001, 9002) on the threads of [`uniproxy_rt`], as HTTP/3 needs it.
//!
//! The protocol itself is `quinn-proto`, a state machine without sockets and clocks. This crate
//! gives it both: a [`Listener`] has a UDP socket for every thread, an [`Endpoint`] is the part of
//! one thread, and a [`Connection`] stays on the thread that accepted it. A [`Dialer`] opens
//! connections to servers.
//!
//! - Datagrams of a connection that arrive on another thread, because the address of the client
//!   has changed, are passed to the right one (`cid`).
//! - So are those that arrive after a reload, for a connection of the process before (`generation`).
//! - A client that has not shown yet that its address is its own gets no more than three times
//!   the bytes it has sent (RFC 9000, section 8.1), and none of our memory beyond the number of
//!   handshakes that may be under way; above a limit it has to show the address first
//!   ([`Settings::retry_from`]).
//! - What arrives and is not read is bounded by the windows in [`Settings`], and so is what is
//!   sent and not acknowledged.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod cid;
mod connection;
mod dialer;
mod endpoint;
mod figures;
pub mod generation;
mod link;
mod listener;
mod memory;
mod notify;
mod session;
mod settings;
mod socket;
mod tokens;

pub use bytes::Bytes;
pub use connection::{Connection, Event, Lost, NotWanted, Read};
pub use dialer::{Dialer, Tls};
pub use figures::Figures;
pub use listener::{Attempt, Endpoint, Failed, Listener, Verdict};
pub use session::{IsOver, TakeLate};
pub use settings::{ClusterSecret, Congestion, Settings};

/// Internal parsers exposed for fuzz targets.
#[doc(hidden)]
pub mod fuzz {
    use crate::{cid, generation};

    pub const CID_LEN: usize = cid::LEN;
    pub const THREADS: usize = cid::THREADS;
    pub const GENERATION_COUNT: u8 = generation::COUNT;
    pub const MAX_WORD: usize = uniproxy_io::inbox::LONGEST;

    pub fn cid_of(datagram: &[u8]) -> Option<&[u8]> {
        cid::of(datagram)
    }

    pub fn cid_read(key: &[u8; 16], id: &[u8]) -> Option<(u8, usize)> {
        let k = cid::Cids::new(key).read(id)?;
        Some((k.generation, k.thread))
    }

    pub fn cid_roundtrip(key: &[u8; 16], gen_num: u8, thread: usize) -> Option<(u8, usize)> {
        let cids = cid::Cids::new(key);
        let id = cids.make(cid::Keeper { generation: gen_num, thread });
        let k = cids.read(&id)?;
        Some((k.generation, k.thread))
    }

    #[allow(clippy::type_complexity)] // the parts of what is private outside of the fuzz targets
    pub fn parse_env(text: &str) -> Option<((u8, i32), Vec<(u8, i32)>)> {
        generation::parse_env(text)
    }

    pub fn word_roundtrip(data: &[u8]) -> Option<(String, Option<(String, usize)>)> {
        let word = generation::Word::read(data)?;
        let first = format!("{word:?}");
        let fits = match word {
            generation::Word::Reads(_) => true,
            generation::Word::Datagram(_, bytes) => bytes.len() <= MAX_WORD - generation::BEFORE_DATAGRAM,
        };
        if !fits {
            return Some((first, None));
        }
        let mut out = Vec::new();
        word.write(&mut out);
        let second = generation::Word::read(&out).map(|w| (format!("{w:?}"), out.len()));
        Some((first, second))
    }
}
