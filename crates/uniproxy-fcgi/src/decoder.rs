//! Incremental reader of the records an application sends back.
//!
//! The caller feeds the bytes it has. Each call returns how many bytes it used and at most one
//! event. Body bytes come back as a range into the input of that call, so nothing is copied. A
//! record may be split at any byte, and a record larger than the input is read in pieces.

use core::ops::Range;

use crate::error::FcgiError;
use crate::record::{END_REQUEST, HEADER_LEN, MANAGEMENT_ID, RecordHeader, RequestId, STDERR, STDOUT, VERSION};

/// The content of END_REQUEST.
const END_LEN: usize = 8;

/// Protocol status of a request, from END_REQUEST.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// The request was answered.
    RequestComplete,
    /// The application cannot multiplex this connection.
    CantMultiplexConn,
    /// The application has no room for the request.
    Overloaded,
    /// The application does not know the responder role.
    UnknownRole,
    /// Any other value, as sent.
    Other(u8),
}

/// The end of a request: the application's exit status and the protocol status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndRequest {
    /// The exit status the application reports.
    pub app_status: u32,
    /// The protocol status.
    pub protocol: Protocol,
}

/// Something the application said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// STDOUT bytes: a range of the input of this call.
    Stdout(Range<usize>),
    /// STDERR bytes: a range of the input of this call.
    Stderr(Range<usize>),
    /// An empty STDOUT record: no more response bytes.
    StdoutClosed,
    /// An empty STDERR record: no more error bytes.
    StderrClosed,
    /// END_REQUEST. Nothing follows it, so the decoder is done.
    End(EndRequest),
    /// A management record, of this type. We ask for none, so its content is skipped.
    Management(u8),
}

/// What one call did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Bytes of the input that were used. Call again with the rest while this is not zero.
    pub consumed: usize,
    /// What the bytes said, if anything.
    pub event: Option<Event>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    Header,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Reading a record header; `have` bytes of it are in the header buffer.
    Header { have: usize },
    /// Content of a STDOUT or STDERR record, `left` bytes of it still to come.
    Stream { kind: u8, left: usize, pad: u8 },
    /// The content of END_REQUEST, of which `have` bytes are in the end buffer.
    End { have: usize, pad: u8 },
    /// Bytes to skip: padding, or content nobody wants.
    Skip { left: usize, next: Next },
    Done,
}

/// The decoder. One per request; the request id is fixed when it is made.
#[derive(Debug, Clone)]
pub struct Decoder {
    request_id: u16,
    header: [u8; HEADER_LEN],
    end: [u8; END_LEN],
    state: State,
}

impl Decoder {
    /// A decoder for the response to `id`.
    pub fn new(id: RequestId) -> Self {
        Decoder { request_id: id.get(), header: [0; HEADER_LEN], end: [0; END_LEN], state: State::Header { have: 0 } }
    }

    /// True when END_REQUEST has been read, with its padding: the next byte is of another request.
    pub fn is_done(&self) -> bool {
        matches!(self.state, State::Done | State::Skip { left: 0, next: Next::Done })
    }

    /// Reads from `input`. Returns the bytes used and at most one event.
    ///
    /// # Errors
    ///
    /// The first record that breaks the protocol. After an error the decoder must not be used.
    pub fn decode(&mut self, input: &[u8]) -> Result<Step, FcgiError> {
        let mut pos = 0;
        loop {
            match self.state {
                State::Done => return Ok(Step { consumed: pos, event: None }),
                State::Header { have } => {
                    if pos == input.len() {
                        return Ok(Step { consumed: pos, event: None });
                    }
                    let take = (HEADER_LEN - have).min(input.len() - pos);
                    self.header[have..have + take].copy_from_slice(&input[pos..pos + take]);
                    pos += take;
                    if have + take < HEADER_LEN {
                        self.state = State::Header { have: have + take };
                        continue;
                    }
                    let event = self.start_record()?;
                    if event.is_some() {
                        return Ok(Step { consumed: pos, event });
                    }
                }
                State::Stream { kind, left, pad } => {
                    if left == 0 {
                        self.state = State::Skip { left: usize::from(pad), next: Next::Header };
                        continue;
                    }
                    if pos == input.len() {
                        return Ok(Step { consumed: pos, event: None });
                    }
                    let take = left.min(input.len() - pos);
                    let range = pos..pos + take;
                    pos += take;
                    self.state = State::Stream { kind, left: left - take, pad };
                    let event = if kind == STDOUT { Event::Stdout(range) } else { Event::Stderr(range) };
                    return Ok(Step { consumed: pos, event: Some(event) });
                }
                State::End { have, pad } => {
                    if have == END_LEN {
                        self.state = State::Skip { left: usize::from(pad), next: Next::Done };
                        return Ok(Step { consumed: pos, event: Some(Event::End(self.end_request())) });
                    }
                    if pos == input.len() {
                        return Ok(Step { consumed: pos, event: None });
                    }
                    let take = (END_LEN - have).min(input.len() - pos);
                    self.end[have..have + take].copy_from_slice(&input[pos..pos + take]);
                    pos += take;
                    self.state = State::End { have: have + take, pad };
                }
                State::Skip { left, next } => {
                    if left == 0 {
                        self.state = match next {
                            Next::Header => State::Header { have: 0 },
                            Next::Done => State::Done,
                        };
                        continue;
                    }
                    if pos == input.len() {
                        return Ok(Step { consumed: pos, event: None });
                    }
                    let take = left.min(input.len() - pos);
                    pos += take;
                    self.state = State::Skip { left: left - take, next };
                }
            }
        }
    }

    /// Interprets the complete header in `self.header`. Returns an event if the record has one
    /// that needs no content, and sets the next state.
    fn start_record(&mut self) -> Result<Option<Event>, FcgiError> {
        let h = RecordHeader::from_bytes(&self.header);
        if h.version != VERSION {
            return Err(FcgiError::BadVersion(h.version));
        }
        let pad = h.padding_len;
        let len = usize::from(h.content_len);
        if h.request_id == MANAGEMENT_ID {
            if matches!(h.kind, STDOUT | STDERR | END_REQUEST) {
                return Err(FcgiError::UnexpectedRecord(h.kind));
            }
            self.state = State::Skip { left: len + usize::from(pad), next: Next::Header };
            return Ok(Some(Event::Management(h.kind)));
        }
        if h.request_id != self.request_id {
            return Err(FcgiError::BadRequestId(h.request_id));
        }
        match h.kind {
            STDOUT | STDERR => {
                if len == 0 {
                    self.state = State::Skip { left: usize::from(pad), next: Next::Header };
                    let event = if h.kind == STDOUT { Event::StdoutClosed } else { Event::StderrClosed };
                    return Ok(Some(event));
                }
                self.state = State::Stream { kind: h.kind, left: len, pad };
                Ok(None)
            }
            END_REQUEST => {
                if len != END_LEN {
                    return Err(FcgiError::BadLength { kind: h.kind, len: h.content_len });
                }
                self.state = State::End { have: 0, pad };
                Ok(None)
            }
            other => Err(FcgiError::UnexpectedRecord(other)),
        }
    }

    fn end_request(&self) -> EndRequest {
        let [a, b, c, d, protocol, ..] = self.end;
        EndRequest {
            app_status: u32::from_be_bytes([a, b, c, d]),
            protocol: match protocol {
                0 => Protocol::RequestComplete,
                1 => Protocol::CantMultiplexConn,
                2 => Protocol::Overloaded,
                3 => Protocol::UnknownRole,
                other => Protocol::Other(other),
            },
        }
    }
}
