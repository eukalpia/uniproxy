//! Sending: the next output frames (table definitions, updates, acknowledgements and the teaching
//! of a new session), and the checks of what is pending for a table.

use crate::handshake::{self, DOWNGRADE_MINOR_VERSION, MINOR_VERSION};
use crate::wire::{self, CTRL_HEARTBEAT, CTRL_RESYNC_FINISHED, CTRL_RESYNC_PARTIAL, OutUpdate, control_frame, encode_define_frame, encode_update_frame};
use super::{Session, lock};
use super::state::{LocalTable, Phase};

impl Session {
    pub(super) fn next_output(&mut self) -> Option<Vec<u8>> {
        if self.hello_pending {
            self.hello_pending = false;
            let mut hello = Vec::new();
            let minor = if self.downgraded {
                DOWNGRADE_MINOR_VERSION
            } else {
                MINOR_VERSION
            };
            handshake::encode_hello(
                &mut hello,
                minor,
                &self.remote_name,
                &self.local_name,
                self.pid,
                self.rel_pid,
            );
            return Some(hello);
        }
        if let Some(f) = self.out.pop_front() {
            return Some(f);
        }
        if !matches!(self.phase, Phase::Established) {
            return None;
        }
        if self.heartbeat_pending {
            self.heartbeat_pending = false;
            return Some(control_frame(CTRL_HEARTBEAT));
        }
        if let Some(f) = self.next_ack() {
            return Some(f);
        }
        if let Some(f) = self.next_table_frame() {
            return Some(f);
        }
        if self.teaching && !self.teach_finished {
            return Some(self.finish_teach());
        }
        None
    }

    fn next_ack(&mut self) -> Option<Vec<u8>> {
        for t in &mut self.tables {
            if t.remote_id != 0 && t.last_get != t.last_acked {
                t.last_acked = t.last_get;
                return Some(wire::encode_ack_frame(t.remote_id, t.last_get));
            }
        }
        None
    }

    /// Next define or update for the tables that have changes after their cursor. Teaching
    /// uses the same path (its cursors start at zero), so a teach is a full push.
    fn next_table_frame(&mut self) -> Option<Vec<u8>> {
        if self.teach_finished {
            return None;
        }
        let (now, timed, n) = (self.now, !self.downgraded, self.tables.len());
        loop {
            let i = (0..n)
                .map(|k| (self.rr + k) % n)
                .find(|&i| has_pending(&self.tables[i]))?;
            if self.tx_table != Some(i) {
                self.tx_table = Some(i);
                return Some(define_frame(&self.tables[i]));
            }
            self.rr = (i + 1) % n;
            if let Some(f) = update_frame(&mut self.tables[i], now, timed) {
                return Some(f);
            }
        }
    }

    fn finish_teach(&mut self) -> Vec<u8> {
        self.teach_finished = true;
        for t in &mut self.tables {
            t.last_pushed = lock(&t.store).localupdate();
        }
        let kind = if self.up_to_date {
            CTRL_RESYNC_FINISHED
        } else {
            CTRL_RESYNC_PARTIAL
        };
        control_frame(kind)
    }
}

fn has_pending(t: &LocalTable) -> bool {
    lock(&t.store).next_change_after(t.last_pushed).is_some()
}

fn define_frame(t: &LocalTable) -> Vec<u8> {
    let s = lock(&t.store);
    encode_define_frame(t.id, s.def())
}

/// The next update of `t`, or `None` if the entry it refers to vanished (the cursor moves on).
fn update_frame(t: &mut LocalTable, now: u64, timed: bool) -> Option<Vec<u8>> {
    let (id, key) = {
        let s = lock(&t.store);
        let (id, key) = s.next_change_after(t.last_pushed)?;
        (id, key.to_vec())
    };
    let entry = {
        let s = lock(&t.store);
        s.get(&key)
            .map(|v| (v.to_vec(), s.expire_at(&key).unwrap_or(0)))
    };
    let Some((values, expire_at)) = entry else {
        t.last_pushed = id;
        return None;
    };
    // After a connect the peer's counter is unknown, so the first id is always explicit. A
    // gap in the log also needs an explicit id; a consecutive one does not.
    let use_id = t.force_id || t.last_pushed == 0 || id.wrapping_sub(t.last_pushed) != 1;
    t.force_id = false;
    let expire_ms = timed.then(|| u32::try_from(expire_at.saturating_sub(now)).unwrap_or(u32::MAX));
    let frame = {
        let s = lock(&t.store);
        encode_update_frame(
            now,
            s.def(),
            &OutUpdate {
                update_id: use_id.then_some(id),
                expire_ms,
                key: &key,
                values: &values,
            },
        )
    };
    t.last_pushed = id;
    Some(frame)
}
