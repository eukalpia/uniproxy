//! The peer's control stream (RFC 9114 sections 6.2.1 and 7.2): SETTINGS first and once,
//! GOAWAY, CANCEL_PUSH and MAX_PUSH_ID, and the frames that do not belong there.

use bytes::Bytes;

use super::Connection;
use super::fail::{Counter, Fail};
use super::streams::Slot;
use crate::error::{ConnError, ErrorCode};
use crate::event::Event;
use crate::frame::{self, Framer, Step};
use crate::settings::{self, MAX_PAYLOAD};
use crate::varint;

/// The longest payload of a frame we collect that carries one varint.
const MAX_ONE_VARINT: u64 = 8;

/// What the current frame's payload is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Frame {
    Skip,
    /// Collected in `Control::collect`, up to the length checked at the header.
    Collect,
}

/// The state of the peer's control stream.
#[derive(Debug)]
pub(crate) struct Control {
    framer: Framer,
    frame: Frame,
    ftype: u64,
    got_settings: bool,
    /// Payload of the frame being collected. At most `MAX_PAYLOAD` bytes.
    collect: Vec<u8>,
}

impl Default for Control {
    fn default() -> Self {
        Self {
            framer: Framer::default(),
            frame: Frame::Skip,
            ftype: 0,
            got_settings: false,
            collect: Vec::new(),
        }
    }
}

impl Connection {
    /// Bytes of the peer's control stream.
    pub(super) fn recv_control(
        &mut self,
        stream: u64,
        mut control: Box<Control>,
        data: &mut Bytes,
        fin: bool,
        now: u64,
    ) -> Result<(), ConnError> {
        if fin {
            return Err(self.fail(
                ErrorCode::H3_CLOSED_CRITICAL_STREAM,
                "the control stream ended",
            ));
        }
        match self.drive_control(&mut control, data, now) {
            Ok(()) => {
                self.streams.insert(stream, Slot::Control(control));
                Ok(())
            }
            Err(f) => Err(self.fail_with(f)),
        }
    }

    fn drive_control(&mut self, c: &mut Control, input: &mut Bytes, now: u64) -> Result<(), Fail> {
        while !self.is_full() || input.is_empty() {
            let Some(step) = c.framer.step(input) else {
                break;
            };
            match step {
                Step::Header { ftype, len } => self.control_frame_start(c, ftype, len, now)?,
                Step::Payload(bytes) => {
                    if c.frame == Frame::Collect {
                        c.collect.extend_from_slice(&bytes);
                    }
                }
                Step::End => {
                    if std::mem::replace(&mut c.frame, Frame::Skip) == Frame::Collect {
                        let payload = std::mem::take(&mut c.collect);
                        self.control_frame_end(c, &payload)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn control_frame_start(&mut self, c: &mut Control, ftype: u64, len: u64, now: u64) -> Result<(), Fail> {
        if len == 0 && !self.within(Counter::Empty, now) {
            return Err(Fail::Conn(ErrorCode::H3_EXCESSIVE_LOAD, "too many empty frames"));
        }
        c.ftype = ftype;
        c.frame = Frame::Skip;
        // SETTINGS is the first frame, and only that one (RFC 9114 section 6.2.1).
        if !c.got_settings && ftype != frame::SETTINGS {
            return Err(Fail::Conn(
                ErrorCode::H3_MISSING_SETTINGS,
                "the first control frame is not SETTINGS",
            ));
        }
        match ftype {
            frame::SETTINGS => {
                if c.got_settings {
                    return Err(Fail::Conn(ErrorCode::H3_FRAME_UNEXPECTED, "second SETTINGS"));
                }
                if len > MAX_PAYLOAD as u64 {
                    return Err(Fail::Conn(ErrorCode::H3_EXCESSIVE_LOAD, "SETTINGS too long"));
                }
                c.collect.clear();
                c.frame = Frame::Collect;
            }
            frame::DATA | frame::HEADERS | frame::PUSH_PROMISE => {
                return Err(Fail::Conn(
                    ErrorCode::H3_FRAME_UNEXPECTED,
                    "frame not allowed on the control stream",
                ));
            }
            frame::CANCEL_PUSH | frame::GOAWAY => {
                self.collect_small(c, len, now)?;
            }
            frame::MAX_PUSH_ID => {
                // A server never sends MAX_PUSH_ID (RFC 9114 section 7.2.7).
                if self.role == super::Role::Client {
                    return Err(Fail::Conn(ErrorCode::H3_FRAME_UNEXPECTED, "MAX_PUSH_ID from a server"));
                }
                self.collect_small(c, len, now)?;
            }
            t if frame::is_reserved_from_h2(t) => {
                return Err(Fail::Conn(ErrorCode::H3_FRAME_UNEXPECTED, "reserved frame type"));
            }
            _ => {
                if !self.within(Counter::Unknown, now) {
                    return Err(Fail::Conn(ErrorCode::H3_EXCESSIVE_LOAD, "too many unknown frames"));
                }
            }
        }
        Ok(())
    }

    /// GOAWAY, CANCEL_PUSH and MAX_PUSH_ID carry one varint. Counted, and the length is checked
    /// before anything is stored.
    fn collect_small(&mut self, c: &mut Control, len: u64, now: u64) -> Result<(), Fail> {
        if !self.within(Counter::Control, now) {
            return Err(Fail::Conn(ErrorCode::H3_EXCESSIVE_LOAD, "too many control frames"));
        }
        if len > MAX_ONE_VARINT {
            return Err(Fail::Conn(ErrorCode::H3_FRAME_ERROR, "control frame longer than a varint"));
        }
        c.collect.clear();
        c.frame = Frame::Collect;
        Ok(())
    }

    /// A complete payload of a frame that was collected.
    fn control_frame_end(&mut self, c: &mut Control, payload: &[u8]) -> Result<(), Fail> {
        match c.ftype {
            frame::SETTINGS => {
                let peer = settings::parse(payload).map_err(Fail::from)?;
                self.peer = Some(peer);
                c.got_settings = true;
                Ok(())
            }
            frame::GOAWAY => {
                let id = exact_varint(payload, "GOAWAY id")?;
                // A server's GOAWAY names a client-initiated request stream (RFC 9114 section 7.2.6).
                if self.role == super::Role::Client && id & 3 != 0 {
                    return Err(Fail::Conn(ErrorCode::H3_ID_ERROR, "GOAWAY id is not a request stream"));
                }
                if self.peer_goaway.is_some_and(|prev| id > prev) {
                    return Err(Fail::Conn(ErrorCode::H3_ID_ERROR, "GOAWAY id grew"));
                }
                self.peer_goaway = Some(id);
                self.events.push_back(Event::GoAway { last_stream_id: id });
                Ok(())
            }
            frame::CANCEL_PUSH => {
                exact_varint(payload, "CANCEL_PUSH id")?;
                // No push id is allowed: MAX_PUSH_ID was never sent (RFC 9114 section 7.2.3).
                Err(Fail::Conn(ErrorCode::H3_ID_ERROR, "CANCEL_PUSH for a push that is not allowed"))
            }
            frame::MAX_PUSH_ID => {
                let id = exact_varint(payload, "MAX_PUSH_ID")?;
                if self.max_push_id.is_some_and(|prev| id < prev) {
                    return Err(Fail::Conn(ErrorCode::H3_ID_ERROR, "MAX_PUSH_ID went down"));
                }
                self.max_push_id = Some(id);
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

/// The whole payload is one varint.
fn exact_varint(payload: &[u8], what: &'static str) -> Result<u64, Fail> {
    match varint::decode(payload) {
        Some((v, used)) if used == payload.len() => Ok(v),
        _ => Err(Fail::Conn(ErrorCode::H3_FRAME_ERROR, what)),
    }
}
