//! Sans-IO SPOP (Stream Processing Offload Protocol) for UniProxy.
//!
//! SPOP is the protocol HAProxy's SPOE filter uses to talk to external agents (WAFs, bot
//! detection, IP reputation). This crate implements the HAProxy side as a state machine
//! ([`ClientSession`]) and the agent side as codec functions ([`agent`]) for test agents.
//!
//! It does no I/O and owns no sockets. The caller writes the bytes returned by
//! [`ClientSession::take_outbound`] and [`ClientSession::notify`], and feeds what it reads to
//! [`ClientSession::feed`]. Timeouts are returned as values for the caller to enforce.
//!
//! The protocol is described in `reference/haproxy/doc/SPOE.txt`. The codec follows HAProxy 3.x
//! (`src/mux_spop.c`, `src/flt_spoe.c`). Where the two differ, the difference is documented on
//! the item concerned and in `docs/learn/26-spoe.md`.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]
#![deny(missing_docs)]

mod ack;
mod data;
mod disconnect;
mod error;
mod frame;
mod hello;
mod kv;
mod notify;
mod session;
mod varint;
mod wire;

pub mod agent;

pub use ack::{Action, ActionBatch, Scope, ack_frame, ack_payload, decode_ack, is_valid_var_name};
pub use data::{Data, decode_data};
pub use disconnect::{Disconnect, decode_disconnect, disconnect_frame};
pub use error::{Error, StatusCode};
pub use frame::{FLAG_ABORT, FLAG_FIN, Frame, FrameDecoder, FrameType, encode_frame};
pub use hello::{
    AgentHello, DEFAULT_MAX_FRAME_SIZE, HaproxyHello, MIN_FRAME_SIZE, SUPPORTED_VERSIONS, Version,
    agent_hello_frame, decode_agent_hello, decode_haproxy_hello, haproxy_hello_frame,
};
pub use notify::{Arg, Message, decode_notify, notify_frame, notify_payload};
pub use session::{
    AgentInfo, ClientConfig, ClientSession, Event, MAX_FRAME_SIZE_LIMIT, SessionError, State,
    Stats, Timeouts,
};
pub use varint::{decode_varint, encode_varint};
