//! Sans-IO DNS client for UniProxy's `resolvers` section.
//!
//! The crate never opens a socket. [`Resolvers::poll`] returns query datagrams
//! with the nameserver index to send them to. The caller feeds response
//! datagrams back through [`Resolvers::on_datagram`]. The transport (UDP
//! socket, source port handling, timers) belongs to the caller.
//!
//! Layers:
//! - [`wire`]: RFC 1035 / 3596 / 2782 / 6891 message codec.
//! - [`update`]: the message that changes a zone (RFC 2136).
//! - [`validate`]: response checks (crate-internal).
//! - [`resolver`]: the resolution state machine, hold rules and SRV slots.
//! - [`resolv_conf`]: `parse-resolv-conf` reader.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]
#![deny(missing_docs)]

mod config;
mod name;
mod resolv_conf;
mod resolver;
mod rng;
mod validate;
pub mod txt;
pub mod update;
pub mod wire;

pub use config::{
    Accept, Config, ConfigError, Family, Hold, Nameserver, Network, SrvOptions, parse_nameserver_addr,
};
pub use name::{Name, NameError};
pub use resolv_conf::parse_resolv_conf;
pub use resolver::{AddError, DropReason, Resolution, Resolvers, Slot, Status, Verdict};
pub use rng::{Rng, SplitMix64};
pub use txt::{TxtError, TxtQuery};
pub use validate::Failure;
