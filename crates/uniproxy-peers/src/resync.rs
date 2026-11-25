//! Startup resync planner. Decides where a starting process gets its state from: first a
//! teaching old process on the same host (5 s), then a connected remote peer (5 s), and
//! otherwise it considers itself up to date. Follows section III of
//! `reference/haproxy/doc/peers-v2.0.txt`.
//!
//! The planner is pure. The host feeds it session results and the set of connected remote
//! peers, and acts on the [`ResyncAction`] it returns (sending `request_resync` on the named
//! session).

use crate::timing::RESYNC_TIMEOUT_MS;

/// What the host should do now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResyncAction {
    /// Nothing to do yet.
    Wait,
    /// Ask the remote peer with this id (one of the values in `connected`, see
    /// [`ResyncPlanner::on_tick`]) for a full resync.
    RequestFrom(usize),
    /// Resync is over, either finished or abandoned. The process is up to date.
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Waiting for an old local process to teach us, until `deadline`.
    WaitLocal {
        deadline: u64,
    },
    /// Asking remote peers. `requested` is the peer we asked and wait for. `deadline` ends
    /// the attempt when no peer is available.
    Remote {
        deadline: u64,
        requested: Option<usize>,
    },
    Done,
}

/// Startup resync state machine.
#[derive(Debug, Clone)]
pub struct ResyncPlanner {
    phase: Phase,
    tried: Vec<usize>,
}

impl ResyncPlanner {
    /// Starts the plan at `now`. `old_process_present` is true when an older process of this
    /// node is still running and may teach us. Without one, the plan goes straight to remote
    /// peers.
    pub fn new(now: u64, old_process_present: bool) -> Self {
        let phase = if old_process_present {
            Phase::WaitLocal {
                deadline: now.saturating_add(RESYNC_TIMEOUT_MS),
            }
        } else {
            Phase::Remote {
                deadline: now.saturating_add(RESYNC_TIMEOUT_MS),
                requested: None,
            }
        };
        Self {
            phase,
            tried: Vec::new(),
        }
    }

    /// Whether the plan has finished (finished, partial with nothing left, or timed out).
    pub fn is_done(&self) -> bool {
        self.phase == Phase::Done
    }

    /// The old local process finished a resync with us. `partial` means it is not up to date
    /// either, so we keep waiting for another local teacher.
    pub fn on_local_result(&mut self, now: u64, partial: bool) {
        self.phase = if partial {
            Phase::WaitLocal {
                deadline: now.saturating_add(RESYNC_TIMEOUT_MS),
            }
        } else {
            Phase::Done
        };
    }

    /// The remote peer at `peer` finished (`partial == false`) or is not up to date.
    pub fn on_remote_result(&mut self, peer: usize, partial: bool) {
        if partial {
            self.tried.push(peer);
            if let Phase::Remote { requested, .. } = &mut self.phase {
                *requested = None;
            }
        } else {
            self.phase = Phase::Done;
        }
    }

    /// The session to the peer we asked for a resync dropped. Pick another peer next time.
    pub fn on_remote_lost(&mut self, peer: usize) {
        self.tried.push(peer);
        if let Phase::Remote { requested, .. } = &mut self.phase
            && *requested == Some(peer)
        {
            *requested = None;
        }
    }

    /// Advances the plan. `connected` lists the ids of the connected remote peers.
    pub fn on_tick(&mut self, now: u64, connected: &[usize]) -> ResyncAction {
        if let Phase::WaitLocal { deadline } = self.phase {
            if now < deadline {
                return ResyncAction::Wait;
            }
            self.phase = Phase::Remote {
                deadline: now.saturating_add(RESYNC_TIMEOUT_MS),
                requested: None,
            };
        }
        match self.phase {
            Phase::Remote {
                requested: Some(_), ..
            } => ResyncAction::Wait,
            Phase::Remote {
                deadline,
                requested: None,
            } => {
                if let Some(&peer) = connected.iter().find(|p| !self.tried.contains(p)) {
                    self.phase = Phase::Remote {
                        deadline,
                        requested: Some(peer),
                    };
                    return ResyncAction::RequestFrom(peer);
                }
                if now >= deadline {
                    self.phase = Phase::Done;
                    return ResyncAction::Done;
                }
                ResyncAction::Wait
            }
            Phase::WaitLocal { .. } => ResyncAction::Wait,
            Phase::Done => ResyncAction::Done,
        }
    }
}
