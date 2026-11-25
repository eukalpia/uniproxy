//! NOTIFY (SPOE.txt 3.2.6): a list of messages, each with its arguments.
//!
//! `<MESSAGE-NAME:STRING><NB-ARGS:1 byte>` then NB-ARGS pairs of `<ARG-NAME:STRING><VALUE>`.
//! An empty argument name means the argument is positional.

use crate::data::{Data, decode_from};
use crate::error::Error;
use crate::frame::{FLAG_FIN, FrameType, encode_frame};
use crate::kv::MAX_ITEMS;
use crate::wire::{Reader, put_string};

/// NB-ARGS is one byte, so a message carries at most 255 arguments.
pub const MAX_ARGS: usize = 255;

/// One argument of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arg {
    /// Argument name, or empty for a positional argument.
    pub name: String,
    /// Argument value.
    pub value: Data,
}

/// One message of a NOTIFY frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Message name, as declared by a `spoe-message` section.
    pub name: String,
    /// Arguments, in declaration order.
    pub args: Vec<Arg>,
}

/// Encodes a NOTIFY payload.
pub fn notify_payload(messages: &[Message]) -> Result<Vec<u8>, Error> {
    if messages.len() > MAX_ITEMS {
        return Err(Error::Malformed("NOTIFY has more than 256 messages"));
    }
    let mut out = Vec::new();
    for message in messages {
        if message.args.len() > MAX_ARGS {
            return Err(Error::Malformed("message has more than 255 arguments"));
        }
        put_string(&mut out, message.name.as_bytes());
        out.push(message.args.len() as u8);
        for arg in &message.args {
            put_string(&mut out, arg.name.as_bytes());
            arg.value.encode(&mut out);
        }
    }
    Ok(out)
}

/// A complete NOTIFY frame for `stream_id` / `frame_id` (FIN set).
pub fn notify_frame(stream_id: u64, frame_id: u64, messages: &[Message]) -> Result<Vec<u8>, Error> {
    encode_frame(
        FrameType::Notify,
        FLAG_FIN,
        stream_id,
        frame_id,
        &notify_payload(messages)?,
    )
}

/// Decodes a NOTIFY payload. At most 256 messages are accepted.
pub fn decode_notify(payload: &[u8]) -> Result<Vec<Message>, Error> {
    let mut r = Reader::new(payload);
    let mut messages = Vec::new();
    while !r.is_empty() {
        if messages.len() == MAX_ITEMS {
            return Err(Error::Malformed("NOTIFY has more than 256 messages"));
        }
        let name = lossy(r.string()?);
        let nargs = r.u8()?;
        let mut args = Vec::with_capacity(usize::from(nargs));
        for _ in 0..nargs {
            let arg_name = lossy(r.string()?);
            let value = decode_from(&mut r)?;
            args.push(Arg {
                name: arg_name,
                value,
            });
        }
        messages.push(Message { name, args });
    }
    Ok(messages)
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
