//! Agent-side codec, enough to write test agents: decode HAPROXY-HELLO and NOTIFY, and encode
//! AGENT-HELLO, ACK and AGENT-DISCONNECT. A production agent would also need its own error
//! handling and timeouts; this module does not provide them.

pub use crate::ack::{Action, ActionBatch, Scope, ack_frame, decode_ack};
pub use crate::data::Data;
pub use crate::disconnect::{Disconnect, decode_disconnect};
pub use crate::error::{Error, StatusCode};
pub use crate::frame::{Frame, FrameDecoder, FrameType};
pub use crate::hello::{
    AgentHello, HaproxyHello, Version, agent_hello_frame, decode_haproxy_hello,
};
pub use crate::notify::{Arg, Message, decode_notify};

use crate::disconnect::disconnect_frame;

/// AGENT-DISCONNECT on stream 0, frame 0.
pub fn agent_disconnect_frame(status: StatusCode, message: &str) -> Result<Vec<u8>, Error> {
    disconnect_frame(FrameType::AgentDisconnect, status, message)
}
