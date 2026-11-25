//! HAPROXY-DISCONNECT and AGENT-DISCONNECT (SPOE.txt 3.2.8 and 3.2.9).

use crate::data::Data;
use crate::error::{Error, StatusCode};
use crate::frame::{FLAG_FIN, FrameType, encode_frame};
use crate::kv::{decode_kv, put_item, put_str};

/// The content of a DISCONNECT frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disconnect {
    /// What went wrong.
    pub status: StatusCode,
    /// Free text, possibly empty.
    pub message: String,
}

/// A DISCONNECT frame (stream 0, frame 0, FIN). `kind` selects HAPROXY or AGENT.
pub fn disconnect_frame(
    kind: FrameType,
    status: StatusCode,
    message: &str,
) -> Result<Vec<u8>, Error> {
    let mut payload = Vec::new();
    put_item(&mut payload, "status-code", &Data::Uint32(status.0));
    put_str(&mut payload, "message", message);
    encode_frame(kind, FLAG_FIN, 0, 0, &payload)
}

/// Decodes a DISCONNECT payload. `status-code` is required. Unknown items are skipped.
/// A missing `message` is read as empty.
pub fn decode_disconnect(payload: &[u8]) -> Result<Disconnect, Error> {
    let mut status = None;
    let mut message = String::new();
    for (key, value) in decode_kv(payload)? {
        match (key.as_slice(), value) {
            (b"status-code", v) => {
                let raw = v
                    .as_integer()
                    .ok_or(Error::Malformed("status-code must be an integer"))?;
                let code =
                    u32::try_from(raw).map_err(|_| Error::Malformed("status-code out of range"))?;
                status = Some(StatusCode(code));
            }
            (b"message", Data::String(text)) => {
                message = String::from_utf8_lossy(&text).into_owned()
            }
            (b"message", _) => return Err(Error::Malformed("message must be a string")),
            _ => {}
        }
    }
    Ok(Disconnect {
        status: status.ok_or(Error::Malformed("DISCONNECT lacks status-code"))?,
        message,
    })
}
