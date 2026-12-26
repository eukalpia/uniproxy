//! Addresses that this machine shares with others (`vrrp`), on a thread of the master process: a worker
//! that crashes or is replaced does not move them. The thread hears of the master only when something
//! changes, and looks itself whether the worker lives, so it goes on whatever the master waits for.
//!
//! When the process is to stop, first another machine takes the addresses, and only then the worker
//! stops accepting. A connection to a shared address ends when the address moves: its packets go to
//! another machine from then on. Those to this machine's own addresses are served to their end.

use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::fd::{AsFd, BorrowedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{Receiver, Sender, SyncSender, channel, sync_channel};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use uniproxy_api::vrrp::{VrrpSection, VrrpState};
use uniproxy_config::Config;
use uniproxy_config::model::VrrpDef;
use uniproxy_io::board::{self, Board};
use uniproxy_io::inherit;
use uniproxy_rt::note;
use uniproxy_vrrp::{Envelope, Every, Node, Report, Section, Settings, Shared, World};

use system::System;
mod system;

/// Tells a worker the number of the [`Board`] with the state.
const BOARD_ENV: &str = "UNIPROXY_VRRP_BOARD";

/// How often it is looked whether the worker lives.
const WORKER: Duration = Duration::from_millis(200);
/// How often the state is written for the workers when only its counters have changed.
const PUBLISH: Duration = Duration::from_secs(1);
/// How long a machine that is stopped waits for another one to take the addresses.
const HANDOVER: Duration = Duration::from_secs(5);
/// How long the end of the process waits for this thread when it is in a hurry.
const HURRY: Duration = Duration::from_millis(500);

/// What the thread is told.
enum Order {
    Sections(Vec<Section>),
    /// This process serves.
    Worker(u32),
    /// Give the addresses to another machine, and say when it is done.
    Leave(SyncSender<()>),
    /// The same without waiting for another one. It is the last order: the thread ends.
    Stop(SyncSender<()>),
}

#[derive(Clone)]
struct Control {
    orders: Sender<Order>,
    /// Wakes the thread.
    bell: Arc<UnixStream>,
}

impl Control {
    fn order(&self, order: Order) {
        // (A thread that has ended needs none.)
        let _ = self.orders.send(order);
        let _ = (&*self.bell).write(&[1]);
    }

    /// Gives an order that has an end, and waits for it. False: it has not been done in time.
    fn wait(&self, order: impl FnOnce(SyncSender<()>) -> Order, most: Duration) -> bool {
        let (done, is_done) = sync_channel(1);
        self.order(order(done));
        is_done.recv_timeout(most).is_ok()
    }
}

/// The thread that runs, for an end in a hurry.
static CONTROL: Mutex<Option<Control>> = Mutex::new(None);
/// The process ends: no thread is to begin any more.
static ENDS: AtomicBool = AtomicBool::new(false);

/// Before the process ends at once: no address of others stays here.
pub(crate) fn let_go() {
    ENDS.store(true, Ordering::SeqCst);
    let control = CONTROL.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if let Some(control) = control {
        control.wait(Order::Stop, HURRY);
    }
}

/// The side of the master process.
#[derive(Default)]
pub(crate) struct Vrrp {
    running: Option<(Control, JoinHandle<()>)>,
    board: Option<Arc<Board>>,
    sections: Vec<Section>,
    worker: Option<u32>,
    leaving: bool,
}

/// Sections that this machine can take part in.
pub(crate) struct Plan(Vec<Section>);

impl Vrrp {
    /// Refuses what cannot work: a system or an interface without it, a process without the rights.
    pub(crate) fn prepare(&mut self, config: &Config) -> Result<Plan, String> {
        let sections = config.vrrp.iter().map(section).collect::<Result<Vec<_>, _>>()?;
        if !sections.is_empty() {
            system::check(&sections)?;
            if self.board.is_none() {
                self.board = Some(Arc::new(Board::new().map_err(|e| format!("vrrp: {e}"))?));
            }
        }
        Ok(Plan(sections))
    }

    /// These sections from now on.
    pub(crate) fn apply(&mut self, plan: Plan) {
        self.sections = plan.0;
        match &self.running {
            Some((control, _)) => control.order(Order::Sections(self.sections.clone())),
            None if self.sections.is_empty() => {}
            None => self.start(),
        }
    }

    fn start(&mut self) {
        let Some(board) = self.board.clone().filter(|_| !ENDS.load(Ordering::SeqCst)) else { return };
        match System::new().map_err(|e| e.to_string()).and_then(|system| start(system, board)) {
            Ok(running) => {
                running.0.order(Order::Sections(self.sections.clone()));
                self.worker.into_iter().for_each(|pid| running.0.order(Order::Worker(pid)));
                *CONTROL.lock().unwrap_or_else(PoisonError::into_inner) = Some(running.0.clone());
                self.running = Some(running);
            }
            Err(e) => note!("vrrp: this machine takes no part: {e}"),
        }
    }

    /// The worker that serves from now on.
    pub(crate) fn serves(&mut self, pid: u32) {
        self.worker = Some(pid);
        if let Some((control, _)) = &self.running {
            control.order(Order::Worker(pid));
        }
    }

    /// What a worker that runs with `plan` gets to show the state: a descriptor, and the name of the variable
    /// that tells it the number.
    pub(crate) fn env(&self, plan: &Plan) -> Option<(&'static str, RawFd)> {
        self.board.as_ref().filter(|_| !plan.0.is_empty()).map(|b| (BOARD_ENV, b.number()))
    }

    /// Called again and again: a thread that has ended, which only a bug can do, is started again.
    pub(crate) fn tend(&mut self) {
        if !self.leaving && !ENDS.load(Ordering::SeqCst) && self.running.as_ref().is_some_and(|(_, thread)| thread.is_finished()) {
            note!("vrrp: the thread has ended; it begins again");
            self.running = None;
            self.start();
        }
    }

    /// Before this machine stops serving: another one takes the addresses.
    pub(crate) fn leave(&mut self) {
        self.leaving = true;
        if let Some((control, _)) = &self.running {
            control.wait(Order::Leave, HANDOVER + HURRY);
        }
    }
}

impl Drop for Vrrp {
    fn drop(&mut self) {
        // (One that does not do it in time may wait for the system: nobody waits for that.)
        if let Some((control, thread)) = self.running.take()
            && control.wait(Order::Stop, HURRY)
        {
            let _ = thread.join();
        }
    }
}

/// `--check`: what can be known without the rights of the process that will run.
pub(crate) fn check(config: &Config) -> Result<(), String> {
    config.vrrp.iter().try_for_each(|v| system::interface(&v.name, &v.interface).map(drop))
}

/// Whether `ip` is one that this machine may not have at the time.
pub(crate) fn is_shared(config: &Config, ip: IpAddr) -> bool {
    config.vrrp.iter().flat_map(|v| &v.addresses).any(|a| a.addr == ip)
}

/// For a worker: reads the state that the master has written last. `None`: nothing is shared.
pub(crate) fn reader() -> Option<impl Fn() -> VrrpState + Send> {
    let board = board::Reader::inherited(&std::env::var(BOARD_ENV).ok()?)?;
    Some(move || VrrpState::from_text(&board.read().unwrap_or_default()))
}

fn section(v: &VrrpDef) -> Result<Section, String> {
    let every = Every::new(v.every).ok_or_else(|| format!("vrrp {}: every: the protocol cannot say {:?}", v.name, v.every))?;
    Ok(Section {
        name: v.name.clone(),
        interface: v.interface.clone(),
        id: v.id,
        addresses: v.addresses.iter().map(|a| Shared { ip: a.addr, prefix: a.prefix }).collect(),
        settings: Settings { priority: v.priority, every, preempt: v.preempt, preempt_delay: v.preempt_delay },
        peers: v.peers.clone(),
        down_after: v.down_after,
    })
}

/// What the thread wants of the system beside the [`World`] of its node.
trait Ground: World {
    /// The next packet that is to be read now, and the interface that it has come on.
    fn take(&mut self, now: Instant) -> Option<(Arc<str>, Envelope, Vec<u8>)>;
    /// What to wait for, and until when there is no use in waiting for the others.
    fn sockets(&self, now: Instant) -> (Vec<BorrowedFd<'_>>, Option<Instant>);
    /// Closes what is not for one of these.
    fn keep(&mut self, sections: &[Section]);
}

fn start(ground: impl Ground + Send + 'static, board: Arc<Board>) -> Result<(Control, JoinHandle<()>), String> {
    let (bell, rings) = UnixStream::pair().and_then(|(a, b)| a.set_nonblocking(true).and(b.set_nonblocking(true)).map(|()| (a, b))).map_err(|e| e.to_string())?;
    let (orders, from) = channel();
    let thread = std::thread::Builder::new().name("uniproxy-vrrp".into()).spawn(move || run(ground, &from, &rings, &board)).map_err(|e| e.to_string())?;
    Ok((Control { orders, bell: Arc::new(bell) }, thread))
}

fn run(mut ground: impl Ground, orders: &Receiver<Order>, bell: &UnixStream, board: &Board) {
    let mut node = Node::default();
    let mut worker = None;
    let mut published: Option<Instant> = None;
    // Whoever waits for the addresses to be gone.
    let mut waits: Vec<SyncSender<()>> = Vec::new();
    let mut is_last = false;
    loop {
        let now = Instant::now();
        // First what the others have said: after a long pause it counts more than the clock.
        while let Some((interface, envelope, message)) = ground.take(now) {
            node.receive(now, &mut ground, &interface, &envelope, &message);
        }
        while matches!((&*bell).read(&mut [0; 64]), Ok(1..)) {}
        for order in orders.try_iter() {
            match order {
                Order::Sections(sections) => {
                    let kept = sections.clone();
                    node.configure(now, &mut ground, sections);
                    ground.keep(&kept);
                }
                Order::Worker(pid) => worker = Some(pid),
                Order::Leave(done) => {
                    node.leave(now, &mut ground, HANDOVER);
                    waits.push(done);
                }
                Order::Stop(done) => {
                    node.stop(now, &mut ground);
                    waits.push(done);
                    is_last = true;
                }
            }
        }
        if let Some(pid) = worker {
            node.serves(now, !inherit::has_ended(pid));
        }
        let next = node.run(now, &mut ground);
        if node.has_left() {
            waits.drain(..).for_each(|done| _ = done.try_send(()));
        }
        if node.has_news() || published.is_none_or(|at| now.saturating_duration_since(at) >= PUBLISH) {
            published = Some(now);
            // (It fails when the memory is full, and is written again soon.)
            let _ = board.write(&state(&node.reports(), now).to_text());
        }
        if is_last {
            break;
        }
        let (mut sockets, opens) = ground.sockets(now);
        sockets.push(bell.as_fd());
        let until = [next, opens, Some(now + WORKER)].into_iter().flatten().min().unwrap_or(now);
        if uniproxy_io::vrrp::wait(&sockets, until.saturating_duration_since(Instant::now())).is_err() {
            // Never in a circle, whatever the reason.
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// What the workers show.
fn state(reports: &[Report], now: Instant) -> VrrpState {
    let unix = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let sections = reports.iter().map(|r| VrrpSection {
        name: r.section.name.clone(),
        interface: r.section.interface.clone(),
        id: r.section.id,
        priority: r.section.settings.priority,
        addresses: r.section.addresses.iter().map(|a| format!("{}/{}", a.ip, a.prefix)).collect(),
        phase: r.phase.name().into(),
        why: r.why.clone(),
        since: unix.saturating_sub(now.saturating_duration_since(r.since)).as_secs(),
        master: r.master.map(|m| (m.from.to_string(), m.priority)),
        taken: r.taken,
        sent: r.sent,
        received: r.received,
        refused: r.refused,
    });
    VrrpState { sections: sections.collect() }
}

#[cfg(test)]
mod tests;
