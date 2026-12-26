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
        // (With more to come the sender has only given the thread to others for a while.)
        if self.teaching && !self.teach_finished && !self.more {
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
        self.more = false;
        if self.teach_finished {
            return None;
        }
        let (now, timed, n) = (self.now, !self.downgraded, self.tables.len());
        // Entries passed over (of other shards, or gone) in this call. When the budget is spent
        // the call returns, and the host gives the thread to others before it calls again.
        let mut budget = SKIP_PER_CALL;
        loop {
            let i = (0..n)
                .map(|k| (self.rr + k) % n)
                .find(|&i| has_pending(&self.tables[i]))?;
            if self.tx_table != Some(i) {
                self.tx_table = Some(i);
                return Some(define_frame(&self.tables[i]));
            }
            self.rr = (i + 1) % n;
            match update_frame(&mut self.tables[i], now, timed, (self.member_shard, self.number)) {
                Step::Frame(f) => {
                    self.counts.updates_out += 1;
                    return Some(f);
                }
                Step::Passed => {
                    budget -= 1;
                    if budget == 0 {
                        self.more = true;
                        return None;
                    }
                }
            }
        }
    }

    fn finish_teach(&mut self) -> Vec<u8> {
        self.teach_finished = true;
        // The cursors stay where the log was last read. Moving them to the current counter here
        // would skip a write that another thread made after the check that found nothing pending.
        let kind = if self.up_to_date {
            CTRL_RESYNC_FINISHED
        } else {
            CTRL_RESYNC_PARTIAL
        };
        control_frame(kind)
    }
}

fn has_pending(t: &LocalTable) -> bool {
    t.scan.is_some() || lock(&t.store).next_change_after(t.last_pushed).is_some()
}

fn define_frame(t: &LocalTable) -> Vec<u8> {
    let s = lock(&t.store);
    encode_define_frame(t.id, s.def())
}

/// Entries passed over (of other shards, or vanished) in one call of the sender.
const SKIP_PER_CALL: usize = 256;

/// What one step of the cursor gave.
enum Step {
    /// An update to send.
    Frame(Vec<u8>),
    /// The cursor moved past one entry that is not sent: the next one may be sent.
    Passed,
}

/// The next update of `t` for a member of `shard` (0: all). The cursor moves past one entry
/// that is not sent, and reports it as `Passed`.
fn update_frame(t: &mut LocalTable, now: u64, timed: bool, (shard, session): (u32, u64)) -> Step {
    if let Some(scan) = t.scan.clone() {
        return scan_frame(t, scan, now, timed, (shard, session));
    }
    let (id, key) = {
        let s = lock(&t.store);
        let Some((id, key)) = s.next_change_after(t.last_pushed) else {
            return Step::Passed;
        };
        // What this peer has told here it knows, as in a full resync.
        if shard != 0 && s.shard_of(key) != shard || s.is_told_by(session, key) {
            drop(s);
            t.pass_over(id);
            return Step::Passed;
        }
        (id, key.to_vec())
    };
    let entry = {
        let s = lock(&t.store);
        s.get(&key).map(|v| (v, s.expire_at(&key).unwrap_or(0)))
    };
    let Some((values, expire_at)) = entry else {
        t.pass_over(id);
        return Step::Passed;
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
    Step::Frame(frame)
}

/// One step of a full resync: the next entry of the table in key order, sent with an explicit id
/// (the log id of the entry, or the walk's id for one learned from a peer). The walk ends at the
/// last key; the log is then sent from the walk's id on.
fn scan_frame(t: &mut LocalTable, scan: super::state::Scan, now: u64, timed: bool, (shard, session): (u32, u64)) -> Step {
    let next = {
        let s = lock(&t.store);
        // (And it may have counted on meanwhile.)
        let is_for_it = |k: &[u8]| (shard == 0 || s.shard_of(k) == shard) && !s.is_told_by(session, k);
        s.scan_after(scan.after.as_deref()).map(|(k, change)| (k.to_vec(), change.unwrap_or(scan.id), is_for_it(k)))
    };
    let Some((key, id, is_for_it)) = next else {
        t.scan = None;
        t.last_pushed = scan.id;
        // The peer counts from the last entry of the walk, not from ours: the next log update
        // must say its id.
        t.force_id = true;
        return Step::Passed;
    };
    t.scan = Some(super::state::Scan { after: Some(key.clone()), id: scan.id });
    if !is_for_it {
        return Step::Passed;
    }
    let entry = {
        let s = lock(&t.store);
        s.get(&key).map(|v| (v, s.expire_at(&key).unwrap_or(0)))
    };
    let Some((values, expire_at)) = entry else {
        return Step::Passed;
    };
    let expire_ms = timed.then(|| u32::try_from(expire_at.saturating_sub(now)).unwrap_or(u32::MAX));
    let frame = {
        let s = lock(&t.store);
        encode_update_frame(now, s.def(), &OutUpdate { update_id: Some(id), expire_ms, key: &key, values: &values })
    };
    Step::Frame(frame)
}
