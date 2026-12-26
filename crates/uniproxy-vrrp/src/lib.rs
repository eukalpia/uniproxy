//! VRRP version 3 (RFC 9568): several machines share an IP address. One of them, the master, has it on
//! its interface and says so once a second; the others wait. When nothing is heard of the master for a
//! little more than three of these intervals, or it says that it leaves, the next one takes the address.
//!
//! Nothing here opens a socket or reads a clock:
//! - [`packet`] reads and writes the one message of the protocol;
//! - [`machine`] is the state machine of one shared set of addresses, with the time passed in;
//! - [`node`] is a machine of the network with all of its sets: it reaches the network and the interfaces
//!   through [`node::World`], so that whole networks are played through in the tests;
//! - [`neighbour`] tells the machines around that an address has moved;
//! - [`limit`] bounds the work and the lines of the log that packets cause.
//!
//! The protocol has no secrets: whoever can send into the network can also become the master. What it
//! does guarantee is that a packet comes from the same network (its TTL is still 255).

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod limit;
pub mod machine;
pub mod neighbour;
pub mod node;
pub mod packet;

pub use machine::{Phase, Settings};
pub use node::{Heard, Look, Node, Report, Section, Shared, World};
pub use packet::{Envelope, Every};
