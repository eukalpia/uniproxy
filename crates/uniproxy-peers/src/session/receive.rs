//! Receiving: the handshake steps, the frames of an established session, and the table definitions
//! and updates a peer sends.

use crate::error::Error;
use crate::handshake::{self, DOWNGRADE_MINOR_VERSION, MAJOR_VERSION, MAX_LINE_LEN, MINOR_VERSION, STATUS_HOST, STATUS_OK, STATUS_PEER, STATUS_PROTO, STATUS_TRY_AGAIN, STATUS_VERSION};
use crate::wire::{self, CLASS_CONTROL, CLASS_ERROR, CLASS_STICKTABLE, CTRL_HEARTBEAT, CTRL_RESYNC_CONFIRM, CTRL_RESYNC_FINISHED, CTRL_RESYNC_PARTIAL, CTRL_RESYNC_REQUEST, ERR_PROTOCOL, ERR_SIZE_LIMIT, Layout, STKT_ACK, STKT_DEFINE, STKT_INCUPDATE, STKT_INCUPDATE_TIMED, STKT_SWITCH, STKT_UPDATE, STKT_UPDATE_TIMED, control_frame, error_frame};
use super::event::{CloseReason, Event};
use super::{MAX_TABLES, Session, lock};
use super::state::{Phase, Step};

impl Session {
    pub(super) fn fail(&mut self, reason: CloseReason, frame: Option<Vec<u8>>) {
        if self.is_closed() {
            return;
        }
        if let Some(f) = frame {
            self.out.push_back(f);
        }
        self.phase = Phase::Closed(reason.clone());
        self.events.push(Event::Closed(reason));
    }

    fn refuse(&mut self, code: u16) {
        self.refuse_as(code, CloseReason::RefusedHandshake(code));
    }

    fn refuse_as(&mut self, code: u16, reason: CloseReason) {
        self.out.push_back(handshake::encode_status(code));
        self.fail(reason, None);
    }

    pub(super) fn process(&mut self) {
        loop {
            match self.phase.clone() {
                Phase::Closed(_) => {
                    self.rx_pos = self.rx.len();
                    return;
                }
                Phase::Handshake(step) => {
                    if !self.step_handshake(step) {
                        return;
                    }
                }
                Phase::Established => {
                    let parsed = match wire::parse_frame(&self.rx[self.rx_pos..]) {
                        Ok(None) => return,
                        Ok(Some((f, used))) => Ok((f.class, f.kind, f.body.to_vec(), used)),
                        Err(e) => Err(e),
                    };
                    match parsed {
                        Ok((class, kind, body, used)) => {
                            self.rx_pos += used;
                            self.last_rx = self.now;
                            self.on_frame(class, kind, &body);
                        }
                        Err(Error::TooLarge(_)) => {
                            self.fail(CloseReason::SizeLimit, Some(error_frame(ERR_SIZE_LIMIT)));
                        }
                        Err(_) => {
                            self.fail(CloseReason::ProtocolError, Some(error_frame(ERR_PROTOCOL)));
                        }
                    }
                }
            }
        }
    }

    /// Next handshake line and what it means. Returns `true` if the loop should continue.
    fn step_handshake(&mut self, step: Step) -> bool {
        let line = match self.next_line() {
            None => return false,
            Some(Err(())) => {
                self.refuse(STATUS_PROTO);
                return false;
            }
            Some(Ok(line)) => line,
        };
        match step {
            Step::AcceptVersion => {
                let prefix: &[u8] = b"HAProxyS ";
                if !line.starts_with(prefix) {
                    self.refuse(STATUS_PROTO);
                    return false;
                }
                match handshake::parse_version(&line[prefix.len()..]) {
                    Ok((maj, min)) if maj == MAJOR_VERSION && min <= MINOR_VERSION => {
                        if min == DOWNGRADE_MINOR_VERSION {
                            self.downgraded = true;
                        }
                        self.phase = Phase::Handshake(Step::AcceptHost);
                        true
                    }
                    _ => {
                        self.refuse(STATUS_VERSION);
                        false
                    }
                }
            }
            Step::AcceptHost => {
                if line.as_slice() != self.local_name.as_bytes() {
                    self.refuse(STATUS_HOST);
                    return false;
                }
                self.phase = Phase::Handshake(Step::AcceptPeer);
                true
            }
            Step::AcceptPeer => {
                let Some(sp) = line.iter().position(|&b| b == b' ') else {
                    self.refuse(STATUS_PROTO);
                    return false;
                };
                let name = &line[..sp];
                let Some(known) = self
                    .known_peers
                    .iter()
                    .find(|k| k.as_bytes() == name)
                    .cloned()
                else {
                    let claimed = String::from_utf8_lossy(name).into_owned();
                    self.refuse_as(STATUS_PEER, CloseReason::UnknownPeer { claimed });
                    return false;
                };
                if let Some(names) = &self.certificate
                    && !names.iter().any(|n| n.as_bytes() == known.to_ascii_lowercase().as_bytes())
                {
                    let reason = CloseReason::UncertifiedPeer { claimed: known, names: names.clone() };
                    self.refuse_as(STATUS_PEER, reason);
                    return false;
                }
                if self.busy {
                    self.refuse(STATUS_TRY_AGAIN);
                    return false;
                }
                if self.kept_peers.contains(&known) {
                    self.fail(CloseReason::KeptPeer { claimed: known }, None);
                    return false;
                }
                // Our own name is the old process of a reload: it teaches without being asked.
                self.learning = known == self.local_name;
                self.member_shard = self.shard_of_peers.iter().find(|(n, _)| *n == known).map_or(0, |(_, s)| *s);
                self.remote_name = known;
                self.out.push_back(handshake::encode_status(STATUS_OK));
                self.establish();
                true
            }
            Step::ConnectStatus => match handshake::parse_status(&line) {
                Ok(STATUS_OK) => {
                    self.establish();
                    true
                }
                Ok(code) => {
                    self.fail(CloseReason::RejectedHandshake(code), None);
                    false
                }
                Err(_) => {
                    self.fail(CloseReason::ProtocolError, None);
                    false
                }
            },
        }
    }

    fn next_line(&mut self) -> Option<Result<Vec<u8>, ()>> {
        let rest = &self.rx[self.rx_pos..];
        match rest.iter().position(|&b| b == b'\n') {
            None => {
                if rest.len() > MAX_LINE_LEN {
                    Some(Err(()))
                } else {
                    None
                }
            }
            Some(p) => {
                let mut line = &rest[..p];
                if line.last() == Some(&b'\r') {
                    line = &line[..line.len() - 1];
                }
                let result = if line.len() > MAX_LINE_LEN {
                    Err(())
                } else {
                    Ok(line.to_vec())
                };
                self.rx_pos += p + 1;
                Some(result)
            }
        }
    }

    fn establish(&mut self) {
        self.phase = Phase::Established;
        self.last_rx = self.now;
        self.last_tx = self.now;
        self.events.push(Event::Established);
        for t in &mut self.tables {
            let localupdate = lock(&t.store).localupdate();
            // Resume from what the peer acknowledged. If the peer acknowledged an id above
            // our counter (we restarted), resend everything.
            let acked = self.progress_in.get(&t.name).copied().unwrap_or(0);
            t.acked = acked;
            // Ids are compared modulo 2^32: an acknowledgement is ahead of us when it is ahead by
            // less than half the range (peers.c does the same with `(int)(localupdate - update)`).
            let ahead = (acked.wrapping_sub(localupdate) as i32) > 0;
            t.last_pushed = if ahead { 0 } else { acked };
            t.last_get = 0;
            t.last_acked = 0;
            t.remote_id = 0;
            t.layout = None;
            t.force_id = true;
        }
        self.rx_table = None;
        self.tx_table = None;
        if self.teach_on_connect {
            self.teaching = true;
            self.teach_finished = false;
            self.start_scans();
        }
    }

    fn on_frame(&mut self, class: u8, kind: u8, body: &[u8]) {
        let res = match class {
            CLASS_CONTROL => {
                self.on_control(kind);
                Ok(())
            }
            CLASS_ERROR => {
                match kind {
                    ERR_PROTOCOL => self.fail(CloseReason::PeerProtocolError, None),
                    ERR_SIZE_LIMIT => self.fail(CloseReason::PeerSizeLimit, None),
                    _ => {}
                }
                Ok(())
            }
            CLASS_STICKTABLE => self.on_sticktable(kind, body),
            // Class 255 is reserved and any other class is unknown: refuse it.
            _ => Err(Error::Malformed("unknown message class")),
        };
        match res {
            Ok(()) => {}
            Err(Error::TooLarge(_)) => {
                self.fail(CloseReason::SizeLimit, Some(error_frame(ERR_SIZE_LIMIT)))
            }
            Err(_) => self.fail(CloseReason::ProtocolError, Some(error_frame(ERR_PROTOCOL))),
        }
    }

    /// A full resync: every table is walked from its first key. The snapshot id is the last
    /// update in the log, so the log is sent after the walk, from there on.
    fn start_scans(&mut self) {
        for t in &mut self.tables {
            let id = lock(&t.store).localupdate();
            t.scan = Some(super::state::Scan { after: None, id });
        }
    }

    fn on_control(&mut self, kind: u8) {
        match kind {
            CTRL_RESYNC_REQUEST => {
                self.start_scans();
                self.teaching = true;
                self.teach_finished = false;
                self.events.push(Event::ResyncRequested);
            }
            CTRL_RESYNC_FINISHED | CTRL_RESYNC_PARTIAL => {
                // Only the end of a resync we are learning from counts. Anything else is
                // ignored, as peers.c does, so that a peer cannot make us queue replies.
                if self.learning {
                    self.learning = false;
                    self.events.push(Event::ResyncFinished {
                        partial: kind == CTRL_RESYNC_PARTIAL,
                    });
                    self.out.push_back(control_frame(CTRL_RESYNC_CONFIRM));
                }
            }
            CTRL_RESYNC_CONFIRM => {
                self.teaching = false;
                self.teach_finished = false;
            }
            CTRL_HEARTBEAT => {
                self.counts.heartbeats_in += 1;
                self.events.push(Event::Heartbeat);
            }
            // Unknown control types are ignored, as peers.c does.
            _ => {}
        }
    }

    fn on_sticktable(&mut self, kind: u8, body: &[u8]) -> Result<(), Error> {
        match kind {
            STKT_DEFINE => self.on_define(body),
            STKT_SWITCH => {
                let id = wire::parse_switch(body)?;
                self.rx_table = if id == 0 {
                    None
                } else {
                    self.tables.iter().position(|t| t.remote_id == id)
                };
                Ok(())
            }
            STKT_UPDATE | STKT_INCUPDATE | STKT_UPDATE_TIMED | STKT_INCUPDATE_TIMED => {
                self.on_update(kind, body)
            }
            STKT_ACK => self.on_ack(body),
            // Unknown stick-table types are skipped by their length.
            _ => Ok(()),
        }
    }

    fn on_define(&mut self, body: &[u8]) -> Result<(), Error> {
        let d = wire::parse_define(body)?;
        let remote_id = u32::try_from(d.local_id).map_err(|_| Error::Malformed("table id"))?;
        if !self.defined_ids.contains(&remote_id) {
            if self.defined_ids.len() >= MAX_TABLES {
                return Err(Error::TooManyTables);
            }
            self.defined_ids.insert(remote_id);
        }
        for t in &mut self.tables {
            if t.remote_id == remote_id {
                t.remote_id = 0;
                t.layout = None;
            }
        }
        let layout = if d.unknown_bits {
            None
        } else {
            Layout::from_define(&d)
        };
        let found = layout.as_ref().and_then(|l| {
            self.tables.iter().position(|t| {
                t.name.as_bytes() == d.name.as_slice()
                    && t.key_type == l.key_type
                    && t.key_len == l.key_len
            })
        });
        match found {
            Some(i) => {
                let t = &mut self.tables[i];
                t.remote_id = remote_id;
                t.layout = layout;
                self.rx_table = Some(i);
            }
            None => self.rx_table = None,
        }
        self.events.push(Event::TableDefined {
            table: remote_id,
            name: String::from_utf8_lossy(&d.name).into_owned(),
            matched: found.is_some(),
        });
        Ok(())
    }

    fn on_update(&mut self, kind: u8, body: &[u8]) -> Result<(), Error> {
        // No definition selected: the update is for a table we do not have. Skip it.
        let Some(i) = self.rx_table else {
            return Ok(());
        };
        let Some(layout) = self.tables[i].layout.clone() else {
            return Ok(());
        };
        let up = wire::parse_update(kind, body, self.now, &layout)?;
        let now = self.now;
        let t = &mut self.tables[i];
        // Unlike peers.c, updates received during a resync are acknowledged too. Otherwise a
        // reconnect after the resync would resend everything the peer already applied.
        let update_id = up.update_id.unwrap_or_else(|| t.last_get.wrapping_add(1));
        t.last_get = update_id;
        let (incoming, expire) = {
            let s = lock(&t.store);
            let def = s.def();
            let mut incoming = Vec::new();
            for (ty, vals) in &up.values {
                // Local-only types are not taken from peers.
                if ty.is_local() {
                    continue;
                }
                if let Some(j) = def.data_index(*ty) {
                    incoming.push((j, vals.clone()));
                }
            }
            let expire = up.expire_ms.map_or(def.expire_ms, |e| e.min(def.expire_ms));
            (incoming, expire)
        };
        let applied = lock(&t.store).apply_remote(self.number, now, &up.key, &incoming, expire);
        if applied {
            self.counts.updates_in += 1;
            self.events.push(Event::EntryUpdated {
                table: t.id,
                key: up.key,
                update_id,
            });
        }
        Ok(())
    }

    fn on_ack(&mut self, body: &[u8]) -> Result<(), Error> {
        let (table, update) = wire::parse_ack(body)?;
        if let Some(t) = self.tables.iter_mut().find(|t| t.id == table) {
            t.acked = update;
            self.events.push(Event::Acked {
                table: t.id,
                update_id: update,
            });
        }
        Ok(())
    }
}
