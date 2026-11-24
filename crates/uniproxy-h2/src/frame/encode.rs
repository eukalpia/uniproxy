//! Frame encoders. Each appends one complete frame to `out`. Arguments are
//! validated before anything is written, so an error leaves `out` unchanged.

use super::{EncodeError, MAX_WINDOW_SIZE, Priority, flags, frame_type, write_header};
use crate::error::{ErrorCode, StreamId};

const MAX_STREAM_ID: u32 = (1 << 31) - 1;

fn check_stream(id: StreamId) -> Result<(), EncodeError> {
    if id > MAX_STREAM_ID {
        Err(EncodeError::InvalidStreamId)
    } else {
        Ok(())
    }
}

pub fn encode_data(
    out: &mut Vec<u8>,
    stream_id: StreamId,
    end_stream: bool,
    data: &[u8],
) -> Result<(), EncodeError> {
    let fl = if end_stream { flags::END_STREAM } else { 0 };
    write_header(out, data.len(), frame_type::DATA, fl, stream_id)?;
    out.extend_from_slice(data);
    Ok(())
}

pub fn encode_headers(
    out: &mut Vec<u8>,
    stream_id: StreamId,
    end_stream: bool,
    end_headers: bool,
    priority: Option<Priority>,
    block: &[u8],
) -> Result<(), EncodeError> {
    let mut fl = 0;
    if end_stream {
        fl |= flags::END_STREAM;
    }
    if end_headers {
        fl |= flags::END_HEADERS;
    }
    let prio_len = if let Some(p) = priority {
        check_stream(p.dependency)?;
        fl |= flags::PRIORITY;
        5
    } else {
        0
    };
    write_header(
        out,
        prio_len + block.len(),
        frame_type::HEADERS,
        fl,
        stream_id,
    )?;
    if let Some(p) = priority {
        out.extend_from_slice(&priority_bytes(p));
    }
    out.extend_from_slice(block);
    Ok(())
}

fn priority_bytes(p: Priority) -> [u8; 5] {
    let mut dep = p.dependency;
    if p.exclusive {
        dep |= 1 << 31;
    }
    let d = dep.to_be_bytes();
    [d[0], d[1], d[2], d[3], p.weight]
}

pub fn encode_priority(
    out: &mut Vec<u8>,
    stream_id: StreamId,
    priority: Priority,
) -> Result<(), EncodeError> {
    check_stream(priority.dependency)?;
    write_header(out, 5, frame_type::PRIORITY, 0, stream_id)?;
    out.extend_from_slice(&priority_bytes(priority));
    Ok(())
}

pub fn encode_rst_stream(
    out: &mut Vec<u8>,
    stream_id: StreamId,
    code: ErrorCode,
) -> Result<(), EncodeError> {
    write_header(out, 4, frame_type::RST_STREAM, 0, stream_id)?;
    out.extend_from_slice(&code.0.to_be_bytes());
    Ok(())
}

/// `settings` are `(identifier, value)` pairs, written in order.
pub fn encode_settings(out: &mut Vec<u8>, settings: &[(u16, u32)]) -> Result<(), EncodeError> {
    write_header(out, settings.len() * 6, frame_type::SETTINGS, 0, 0)?;
    for (id, value) in settings {
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&value.to_be_bytes());
    }
    Ok(())
}

pub fn encode_settings_ack(out: &mut Vec<u8>) -> Result<(), EncodeError> {
    write_header(out, 0, frame_type::SETTINGS, flags::ACK, 0)
}

pub fn encode_push_promise(
    out: &mut Vec<u8>,
    stream_id: StreamId,
    end_headers: bool,
    promised_id: StreamId,
    block: &[u8],
) -> Result<(), EncodeError> {
    check_stream(promised_id)?;
    let fl = if end_headers { flags::END_HEADERS } else { 0 };
    write_header(
        out,
        4 + block.len(),
        frame_type::PUSH_PROMISE,
        fl,
        stream_id,
    )?;
    out.extend_from_slice(&promised_id.to_be_bytes());
    out.extend_from_slice(block);
    Ok(())
}

pub fn encode_ping(out: &mut Vec<u8>, ack: bool, opaque: [u8; 8]) -> Result<(), EncodeError> {
    let fl = if ack { flags::ACK } else { 0 };
    write_header(out, 8, frame_type::PING, fl, 0)?;
    out.extend_from_slice(&opaque);
    Ok(())
}

pub fn encode_goaway(
    out: &mut Vec<u8>,
    last_stream_id: StreamId,
    code: ErrorCode,
    debug_data: &[u8],
) -> Result<(), EncodeError> {
    check_stream(last_stream_id)?;
    write_header(out, 8 + debug_data.len(), frame_type::GOAWAY, 0, 0)?;
    out.extend_from_slice(&last_stream_id.to_be_bytes());
    out.extend_from_slice(&code.0.to_be_bytes());
    out.extend_from_slice(debug_data);
    Ok(())
}

/// `increment` must be in `1..=2^31-1`.
pub fn encode_window_update(
    out: &mut Vec<u8>,
    stream_id: StreamId,
    increment: u32,
) -> Result<(), EncodeError> {
    if increment == 0 || increment > MAX_WINDOW_SIZE {
        return Err(EncodeError::InvalidWindowIncrement);
    }
    write_header(out, 4, frame_type::WINDOW_UPDATE, 0, stream_id)?;
    out.extend_from_slice(&increment.to_be_bytes());
    Ok(())
}

pub fn encode_continuation(
    out: &mut Vec<u8>,
    stream_id: StreamId,
    end_headers: bool,
    block: &[u8],
) -> Result<(), EncodeError> {
    let fl = if end_headers { flags::END_HEADERS } else { 0 };
    write_header(out, block.len(), frame_type::CONTINUATION, fl, stream_id)?;
    out.extend_from_slice(block);
    Ok(())
}
