//! ACK and its actions (SPOE.txt 3.2.7 and 3.4).
//!
//! * SET-VAR (1): `<1><NB-ARGS=3><SCOPE:1 byte><NAME:STRING><VALUE:TYPED-DATA>`
//! * UNSET-VAR (2): `<2><NB-ARGS=2><SCOPE:1 byte><NAME:STRING>`
//!
//! Unknown action types are skipped using their argument count, so a newer agent does not break
//! this decoder. Variable names must match `[A-Za-z0-9_.]+`. An action whose name does not
//! match is dropped and counted, as the spec's note on unknown variables allows.

use crate::data::{Data, decode_from};
use crate::error::Error;
use crate::frame::{FLAG_FIN, FrameType, encode_frame};
use crate::kv::MAX_ITEMS;
use crate::wire::{Reader, put_string};

const ACTION_SET_VAR: u8 = 1;
const ACTION_UNSET_VAR: u8 = 2;

/// Variable scope of an action (SPOE.txt 3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// Process-wide (`proc`).
    Proc = 0,
    /// Session (`sess`).
    Sess = 1,
    /// Transaction (`txn`).
    Txn = 2,
    /// Request (`req`).
    Req = 3,
    /// Response (`res`).
    Res = 4,
}

impl Scope {
    /// The scope from its wire byte.
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            0 => Scope::Proc,
            1 => Scope::Sess,
            2 => Scope::Txn,
            3 => Scope::Req,
            4 => Scope::Res,
            _ => return None,
        })
    }

    /// The HAProxy name of the scope.
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Proc => "proc",
            Scope::Sess => "sess",
            Scope::Txn => "txn",
            Scope::Req => "req",
            Scope::Res => "res",
        }
    }
}

/// An action carried by an ACK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Set an existing variable. A NULL value means unset in HAProxy.
    SetVar {
        /// Variable scope.
        scope: Scope,
        /// Variable name, without scope or the agent's prefix.
        name: String,
        /// New value.
        value: Data,
    },
    /// Unset an existing variable.
    UnsetVar {
        /// Variable scope.
        scope: Scope,
        /// Variable name.
        name: String,
    },
}

/// Result of decoding an ACK payload.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ActionBatch {
    /// Accepted actions, in order.
    pub actions: Vec<Action>,
    /// Actions dropped because the variable name is not a valid HAProxy name.
    pub invalid_names: u32,
    /// Actions skipped because the type or the scope is unknown.
    pub unknown: u32,
}

/// Whether `name` is a valid variable name: non-empty, only `a-z`, `A-Z`, `0-9`, `_` and `.`.
pub fn is_valid_var_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'.')
}

/// Encodes the payload of an ACK.
pub fn ack_payload(actions: &[Action]) -> Result<Vec<u8>, Error> {
    if actions.len() > MAX_ITEMS {
        return Err(Error::Malformed("ACK has more than 256 actions"));
    }
    let mut out = Vec::new();
    for action in actions {
        match action {
            Action::SetVar { scope, name, value } => {
                out.extend_from_slice(&[ACTION_SET_VAR, 3, *scope as u8]);
                put_string(&mut out, name.as_bytes());
                value.encode(&mut out);
            }
            Action::UnsetVar { scope, name } => {
                out.extend_from_slice(&[ACTION_UNSET_VAR, 2, *scope as u8]);
                put_string(&mut out, name.as_bytes());
            }
        }
    }
    Ok(out)
}

/// A complete ACK frame for `stream_id` / `frame_id` (FIN set).
pub fn ack_frame(stream_id: u64, frame_id: u64, actions: &[Action]) -> Result<Vec<u8>, Error> {
    encode_frame(
        FrameType::Ack,
        FLAG_FIN,
        stream_id,
        frame_id,
        &ack_payload(actions)?,
    )
}

/// Decodes an ACK payload. Malformed encoding is an error; a well-formed action that the
/// caller cannot use is counted in the batch and skipped.
pub fn decode_ack(payload: &[u8]) -> Result<ActionBatch, Error> {
    let mut r = Reader::new(payload);
    let mut batch = ActionBatch::default();
    let mut count = 0usize;
    while !r.is_empty() {
        if count == MAX_ITEMS {
            return Err(Error::Malformed("ACK has more than 256 actions"));
        }
        count += 1;
        let kind = r.u8()?;
        let nargs = r.u8()?;
        match kind {
            ACTION_SET_VAR => {
                if nargs != 3 {
                    return Err(Error::Malformed("SET-VAR needs exactly 3 arguments"));
                }
                let scope = r.u8()?;
                let name = r.string()?;
                let value = decode_from(&mut r)?;
                match (Scope::from_u8(scope), is_valid_var_name(name)) {
                    (None, _) => batch.unknown += 1,
                    (Some(_), false) => batch.invalid_names += 1,
                    (Some(scope), true) => batch.actions.push(Action::SetVar {
                        scope,
                        name: String::from_utf8_lossy(name).into_owned(),
                        value,
                    }),
                }
            }
            ACTION_UNSET_VAR => {
                if nargs != 2 {
                    return Err(Error::Malformed("UNSET-VAR needs exactly 2 arguments"));
                }
                let scope = r.u8()?;
                let name = r.string()?;
                match (Scope::from_u8(scope), is_valid_var_name(name)) {
                    (None, _) => batch.unknown += 1,
                    (Some(_), false) => batch.invalid_names += 1,
                    (Some(scope), true) => batch.actions.push(Action::UnsetVar {
                        scope,
                        name: String::from_utf8_lossy(name).into_owned(),
                    }),
                }
            }
            _ => {
                for _ in 0..nargs {
                    decode_from(&mut r)?;
                }
                batch.unknown += 1;
            }
        }
    }
    Ok(batch)
}
