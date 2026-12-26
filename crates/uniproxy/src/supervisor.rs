//! Master process: owns the listening sockets, runs the worker, restarts it if it dies, and
//! reloads the configuration without dropping a connection (HAProxy master-worker).
//!
//! - The worker is this binary again with `UNIPROXY_WORKER=1`; it inherits the listening
//!   sockets (`uniproxy_io::inherit`), and the master keeps them: while a worker restarts, clients
//!   wait in the kernel's accept queue. What the operator closes (`shutdown frontend`) the worker
//!   tells, and the master closes it as well, until the next worker.
//! - A worker that exits abnormally (crash, watchdog abort, OOM kill) is restarted at once. If it does
//!   not live long, there is a pause before the next one, and a longer one each time (100 ms up to
//!   10 s, see [`Pauses`]). It gets the configuration of the one before it from the master, not from the
//!   file: what somebody is writing there at the time takes effect with SIGHUP and not before.
//! - SIGHUP, or SIGUSR2 as with HAProxy: the configuration is checked in a new worker; when it
//!   reports ready, the old worker is told to finish gracefully. A new worker that fails to start
//!   leaves the old one serving.
//! - SIGTERM / SIGINT: forwarded to the worker (graceful shutdown); the master exits with it.
//! - With `-S` it takes commands, on threads that it never waits for, see [`master_cli`].
//! - Addresses that are shared with other machines (`vrrp`) are the master's as well, see [`Vrrp`].

use std::ffi::OsStr;
use std::io::{Read, Write as _};
use std::os::fd::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::fs::File;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use uniproxy_addr::Addr;
use uniproxy_config::model::ListenOptions;
use uniproxy_core::udp::handover;
use uniproxy_io::ferry::{self, Ferry};
use uniproxy_io::inherit::{self, Place};
use uniproxy_io::sock::{ListenOpts, Sock};
use uniproxy_io::unix::SocketFile;
use uniproxy_tls::Issuers;
use uniproxy_quic::generation::{self, Generation, Generations};

use crate::certs::{Files, wants_https};
use crate::cli::{self, Args};
use crate::master_cli::{self, Desk, Proc};
use crate::notify::{self, Systemd};
use crate::vrrp::{self, Vrrp};
use crate::{http3, log_forward, sockopts, udp_listeners};
use uniproxy_rt::note;

use state::{Keeper, Link};
mod state;

/// This program, as it is on the disk at the time: after an upgrade in place a reload starts the new one.
/// The system says of the running one only that it is gone, so its path is kept from the start.
static PROGRAM: OnceLock<PathBuf> = OnceLock::new();

/// The path by which it was called counts: it may be a link to the version in use.
fn program(called: Option<&OsStr>) -> std::io::Result<PathBuf> {
    let called = called.map(Path::new).filter(|p| p.is_absolute() && p.is_file());
    called.map_or_else(std::env::current_exe, |p| Ok(p.to_owned()))
}

/// The worker marker.
pub(crate) const WORKER_ENV: &str = "UNIPROXY_WORKER";

/// The identifier of the master, given to every worker as `master_id` (HAProxy HAPROXY_MASTER_ID).
/// It is made once, so it stays the same across reloads.
pub(crate) const MASTER_ENV: &str = "UNIPROXY_MASTER_ID";

/// Set for a worker that gets the text of its configuration on its standard input: how many bytes it has.
/// (The master may be of an older version than the worker: then it is not there, and the worker reads the
/// file, or it is 1.)
const CONFIG_ENV: &str = "UNIPROXY_CONFIG_ON_STDIN";

/// The configuration that the master has given to this worker, if it has.
pub(crate) fn handed_over() -> Result<Option<String>, String> {
    let Ok(len) = std::env::var(CONFIG_ENV) else { return Ok(None) };
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).map_err(|e| format!("the configuration from the master: {e}"))?;
    // A master that dies while it writes leaves a beginning, which may well be a configuration.
    if len != "1" && len != text.len().to_string() {
        return Err(format!("the configuration from the master is not whole: {} bytes of {len}", text.len()));
    }
    Ok(Some(text))
}

/// Set for a worker that replaces a running one: the old worker may teach its tables to it.
pub(crate) const RELOAD_ENV: &str = "UNIPROXY_RELOAD";

/// The pids of the workers that run, for a second signal to the master: every one is killed.
static LIVE: Mutex<Vec<u32>> = Mutex::new(Vec::new());

fn live_add(pid: u32) {
    if let Ok(mut live) = LIVE.lock() {
        live.push(pid);
    }
}

fn live_remove(pid: u32) {
    if let Ok(mut live) = LIVE.lock() {
        live.retain(|p| *p != pid);
    }
}

/// A second signal to the master: every worker is killed, and the master ends at once.
fn kill_all_and_exit() -> ! {
    vrrp::let_go();
    for pid in LIVE.lock().map(|l| l.clone()).unwrap_or_default() {
        let _ = inherit::kill(pid, libc::SIGKILL);
    }
    crate::lifecycle::end(1)
}

static SIGNAL: AtomicI32 = AtomicI32::new(0);

/// The next reload does not wait for the clients of the worker that it replaces.
static HARD: AtomicBool = AtomicBool::new(false);

/// Passes an order on to the master. `false`: it is stopping, which a reload that comes right after does not undo.
fn order(sig: i32) -> bool {
    SIGNAL.try_update(Ordering::SeqCst, Ordering::SeqCst, |s| (s == 0 || s == libc::SIGHUP).then_some(sig)).is_ok()
}

/// What SIGHUP does; with `is_hard` the connections of the old worker are closed as soon as the new one serves.
pub(crate) fn order_reload(is_hard: bool) -> bool {
    if is_hard {
        HARD.store(true, Ordering::SeqCst);
    }
    order(libc::SIGHUP)
}

/// Waits before the next start. `false`: an order has come meanwhile, which is not to wait for the end of
/// the pause.
fn rests(pause: Duration, systemd: &mut Systemd) -> bool {
    let since = Instant::now();
    while SIGNAL.load(Ordering::SeqCst) == 0 {
        let Some(left) = pause.checked_sub(since.elapsed()).filter(|left| !left.is_zero()) else { return true };
        systemd.alive();
        std::thread::sleep(left.min(Duration::from_millis(50)));
    }
    false
}

/// Sends `sig` to a process that has not ended: the number of one that has may be somebody else's by now.
fn signal(process: &mut Child, sig: i32) -> bool {
    matches!(process.try_wait(), Ok(None)) && inherit::kill(process.id(), sig).is_ok()
}

/// One address the worker listens on: its socket count and the listener options the master
/// sets when it opens the socket.
type Want = (Place, usize, ListenOpts);

/// Every address the worker will listen on for `config`.
fn addresses(config: &uniproxy_config::Config, args: &Args) -> Result<Vec<Want>, String> {
    let threads = args.threads;
    let l = &config.listen;
    let mut wanted = Vec::new();
    let https = !config.sites.is_empty() && wants_https(config, Files::of_config(args.source.dir(), &config.tls, &Issuers::default()));
    // (Without sites none of them is opened, and `listen.more` has none.)
    let main = [(l.http.as_ref(), &l.http_opts, !config.sites.is_empty()), (l.https.as_ref(), &l.https_opts, https)];
    let main = main.into_iter().filter_map(|(first, opts, open)| Some((first.filter(|_| open)?, opts)));
    let more = l.more.iter().map(|m| (&m.address, &m.opts));
    wanted.extend(main.chain(more).flat_map(|(first, opts)| opts.all(first).map(move |a| (a, threads, opts))));
    let admin: Vec<_> = crate::admin::addresses(config).collect();
    wanted.extend(admin.iter().map(|(a, opts)| (*a, 1, opts)));
    wanted.extend(config.tcp.iter().map(|t| (&t.listen, threads, &t.listen_opts)));
    let plain = ListenOptions::default();
    wanted.extend(config.log_forwards.iter().flat_map(|f| &f.bind).map(|a| (a, threads, &plain)));
    wanted.extend(crate::peers::local_addresses(config).into_iter().map(|a| (a, 1, &plain)));
    let streams = wanted.into_iter().map(|(a, n, o)| sockopts::listener(a, o).map(|(addr, opts)| (Place::Stream(addr), n, opts)));
    let datagrams = config.log_forwards.iter().flat_map(|f| &f.dgram_bind).map(|a| log_forward::datagram_place(a).map(|(addr, opts)| (Place::Udp(addr), 1, opts)));
    let udp = config.udp.iter().map(|u| udp_listeners::place(u).map(|(addr, opts)| (Place::Udp(addr), threads, opts)));
    let http3 = l.http3.iter().filter(|_| https).map(|h| http3::place(h).map(|(addr, opts)| (Place::Udp(addr), threads, opts)));
    let shared = |want: Result<Want, String>| {
        want.map(|(place, n, mut opts)| {
            let addr = match place {
                Place::Stream(addr) => addr.inet(),
                Place::Udp(addr) => Some(addr),
            };
            opts.freebind = addr.is_some_and(|a| vrrp::is_shared(config, a.ip()));
            (place, n, opts)
        })
    };
    streams.chain(datagrams).chain(udp).chain(http3).map(shared).collect()
}

/// The sockets of one address. The file of a unix socket goes before them: nobody finds a file that
/// no one listens to.
struct Open {
    place: Place,
    opts: ListenOpts,
    _file: Option<SocketFile>,
    socks: Vec<Sock>,
}

impl Open {
    fn new((place, count, opts): Want) -> Result<Open, String> {
        let (addr, file) = match place {
            Place::Stream(addr) => (addr, true),
            Place::Udp(addr) => (addr.into(), false),
        };
        let socks = inherit::open(place, count, &opts).map_err(|e| sockopts::listen_error(addr, &e))?;
        Ok(Open { place, opts, _file: SocketFile::of(addr).filter(|_| file), socks })
    }
}

/// The sockets the master holds open across workers.
#[derive(Default)]
struct Listeners {
    open: Vec<Rc<Open>>,
    /// Some of them are for HTTP/3.
    http3: bool,
    /// ... and some for `udp`.
    udp: bool,
}

impl Listeners {
    /// The sockets for `config`: those already open are shared, the rest are opened. `self` is
    /// left as it is, for the case that the worker they are meant for does not start.
    fn with(&self, config: &uniproxy_config::Config, args: &Args) -> Result<Listeners, String> {
        let open = |want: Want| match self.open.iter().find(|o| o.place == want.0) {
            // The system would go on dealing clients to those that nobody reads. (Fewer than that can be shared.)
            Some(o) if o.socks.len() > want.1 => {
                Err(format!("{} was a listener of {} threads and would be one of {}: restart uniproxy to apply it, or use another port", o.place, o.socks.len(), want.1))
            }
            // (Once it is open, it does not matter whether the address was here at that time.)
            Some(o) if o.opts == ListenOpts { freebind: o.opts.freebind, ..want.2.clone() } => Ok(o.clone()),
            Some(o) => Err(format!("the listener options of {} changed: restart uniproxy to apply them", o.place)),
            None => Open::new(want).map(Rc::new),
        };
        let open = addresses(config, args)?.into_iter().map(open).collect::<Result<_, _>>()?;
        Ok(Listeners { open, http3: config.listen.http3.is_some(), udp: !config.udp.is_empty() })
    }

    /// These are closed for good in the worker.
    fn close(&mut self, closed: &[Addr]) {
        self.open.retain(|o| !matches!(&o.place, Place::Stream(addr) if closed.contains(addr)));
    }

    /// The sockets by their addresses, for the worker.
    fn fds(&self) -> Vec<(Place, Vec<RawFd>)> {
        self.open.iter().map(|o| (o.place, o.socks.iter().map(AsRawFd::as_raw_fd).collect())).collect()
    }
}

/// What the next worker is to run with. Nothing of it is in use before that one serves, and what is only for
/// it goes again if it does not.
struct Next {
    text: Arc<str>,
    config: uniproxy_config::Config,
    open: Listeners,
    plan: vrrp::Plan,
}

impl Next {
    fn of(text: String, args: &Args, listeners: &Listeners, vrrp: &mut Vrrp) -> Result<Next, String> {
        let config = args.source.parse(&text)?;
        let plan = vrrp.prepare(&config)?;
        let open = listeners.with(&config, args)?;
        Ok(Next { text: text.into(), config, open, plan })
    }
}

/// A running worker.
struct Worker {
    process: Child,
    /// Its number among those that read the sockets of HTTP/3.
    generation: Option<u8>,
    link: Link,
    /// Reloads that this worker has outlived, once it is replaced (`mworker-max-reloads`).
    reloads: u32,
    since: Instant,
    /// For the commands that are for it.
    line: Option<Arc<Ferry>>,
    /// Since when it is to end without waiting for its clients.
    hurries: Option<Instant>,
}

impl Worker {
    fn id(&self) -> u32 {
        self.process.id()
    }

    fn signal(&mut self, sig: i32) {
        signal(&mut self.process, sig);
    }

    /// In every round. One that was told to stop has time to say its last words, and not more.
    fn hurry(&mut self) {
        let Some(late) = self.hurries.map(|since| since.elapsed()) else { return };
        if late > Duration::from_secs(5) {
            self.signal(libc::SIGKILL);
        } else if late > Duration::from_millis(100)
            // Once: from then on it needs no line.
            && let Some(line) = self.line.take()
        {
            master_cli::line::hurry(&line);
        }
    }

    fn entry(&self) -> Proc {
        Proc { pid: self.id(), reloads: self.reloads, since: self.since, line: self.line.clone() }
    }

    /// The same for one that has been replaced: it takes no more commands.
    fn old_entry(&self) -> Proc {
        Proc { line: None, ..self.entry() }
    }
}

/// Why a worker is started.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Why {
    Start,
    /// It replaces one that runs.
    Reload,
    /// The one before it has ended by itself.
    Crash,
}

/// Starts the workers.
struct Workers {
    args: Vec<String>,
    generations: Generations,
    /// The line to the worker that runs, for the sessions of `udp`.
    sessions: handover::Line,
    master_id: String,
    /// Where a worker reads the state of the shared addresses.
    vrrp: Option<(&'static str, RawFd)>,
    /// The master takes commands for them.
    has_lines: bool,
    /// What the last one said before it served, or gave up. Only with a line.
    said: String,
}

impl Workers {
    /// Starts one with the configuration `text`; waits (up to 30 s) until it reports ready. `Err` if it
    /// exits first.
    fn start(&mut self, listeners: &Listeners, text: &Arc<str>, why: Why) -> Result<Worker, String> {
        let mut command = Command::new(PROGRAM.get().ok_or("the path of the program is not known")?);
        command.args(&self.args).env(MASTER_ENV, &self.master_id).envs(self.vrrp.map(|(name, fd)| (name, fd.to_string())));
        let place = listeners.http3.then(|| self.generations.of_next_worker()).transpose().map_err(|e| format!("http3: {e}"))?;
        let generation = place.as_ref().map(Generation::number);
        let next = self.sessions.next(listeners.udp, why == Why::Reload).map_err(|e| format!("udp: {e}"))?;
        let (of_sessions, mut more) = next.as_ref().map(handover::Next::pass_on).unzip();
        command.env_remove(handover::ENV).envs(of_sessions.map(|text| (handover::ENV, text)));
        more.get_or_insert_default().extend(self.vrrp.map(|(_, fd)| fd));
        // (A worker without a line serves all the same.)
        let line = self.has_lines.then(|| ferry::pair().ok()).flatten();
        let its = line.as_ref().map(|(_, its)| master_cli::line::number(its));
        command.env_remove(master_cli::line::ENV).envs(its.map(|fd| (master_cli::line::ENV, fd.to_string())));
        more.get_or_insert_default().extend(its);
        let started = start_worker(command, &listeners.fds(), more.unwrap_or_default(), text, place, why);
        if started.is_err() {
            self.forget(generation);
        }
        let line = line.map(|(ours, _)| Arc::new(ours));
        self.said = line.as_deref().map(master_cli::line::heard).unwrap_or_default();
        let (process, link) = started?;
        self.sessions.is_of(next);
        Ok(Worker { process, generation, link: Link::new(link), reloads: 0, since: Instant::now(), line, hurries: None })
    }

    /// The worker with this number has ended.
    fn forget(&mut self, generation: Option<u8>) {
        if let Some(number) = generation {
            self.generations.ended(number);
        }
    }
}

/// Starts a worker and waits for it to serve. Returns it with the master's end of its link.
/// `more`: descriptors that it gets beside its sockets.
fn start_worker(mut command: Command, listeners: &[(Place, Vec<RawFd>)], more: Vec<RawFd>, text: &Arc<str>, place: Option<Generation>, why: Why) -> Result<(Child, File), String> {
    let (mut ready, wfd) = inherit::ready_pipe().map_err(|e| format!("pipe: {e}"))?;
    let mut fds: Vec<RawFd> = listeners.iter().flat_map(|(_, fds)| fds).copied().chain([wfd.as_raw_fd()]).chain(more).collect();
    command.env(WORKER_ENV, "1").env(crate::lifecycle::MASTER_PID_ENV, std::process::id().to_string());
    notify::ENV.iter().for_each(|name| _ = command.env_remove(name));
    match why {
        Why::Start => {}
        Why::Reload => _ = command.env(RELOAD_ENV, "1"),
        Why::Crash => _ = command.env(crate::lifecycle::CRASH_ENV, "1"),
    }
    if let Some(place) = &place {
        let (env, ends) = place.pass_on().map_err(|e| format!("http3: {e}"))?;
        command.env(generation::ENV, env);
        fds.extend(ends);
    }
    command
        .env(inherit::ENV, inherit::encode(listeners))
        .env(inherit::READY_ENV, wfd.as_raw_fd().to_string())
        .env(CONFIG_ENV, text.len().to_string())
        .stdin(Stdio::piped());
    // What it is not told of it does not get: nobody would serve a port that a reload has removed.
    let mut child = inherit::spawn_with(&mut command, fds).map_err(|e| format!("cannot start the worker: {e}"))?;
    live_add(child.id());
    drop(place);
    drop(wfd);
    if let Some(mut to) = child.stdin.take() {
        let text = Arc::clone(text);
        // On a thread: a pipe takes only so much at a time. (One that ends early says so itself.)
        std::thread::spawn(move || _ = to.write_all(text.as_bytes()));
    }
    // The pipe reads 1 when the worker is serving, EOF if it dies before. It stays open after
    // that: it is the link on which the worker answers for its state.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut b = [0u8; 1];
        let served = matches!(ready.read(&mut b), Ok(1));
        let _ = tx.send((served, ready));
    });
    match rx.recv_timeout(Duration::from_secs(30)) {
        Ok((true, link)) => Ok((child, link)),
        _ => {
            let _ = child.kill();
            let st = child.wait().ok();
            live_remove(child.id());
            Err(format!("the worker did not start ({})", st.map_or("timeout".into(), |s| s.to_string())))
        }
    }
}

/// How long to wait before the next worker. One that has worked for a while is replaced at once, however
/// often that happens: nobody is served in a pause. Those that end soon, or do not even start, must not
/// keep the machine busy with starting.
struct Pauses {
    last: Duration,
    /// When the last worker has started. `None`: it has not.
    started: Option<Instant>,
}

impl Pauses {
    fn begin(now: Instant) -> Pauses {
        Pauses { last: Duration::ZERO, started: Some(now) }
    }

    fn started(&mut self, now: Instant) {
        self.started = Some(now);
    }

    /// The pause now that there is no worker. Whatever happened to the one before counts once.
    fn next(&mut self, now: Instant) -> Duration {
        let lived = self.started.take().map_or(Duration::ZERO, |then| now.saturating_duration_since(then));
        self.last = if lived >= (self.last * 10).max(Duration::from_secs(1)) {
            Duration::ZERO
        } else {
            (self.last * 2).clamp(Duration::from_millis(100), Duration::from_secs(10))
        };
        self.last
    }
}

/// Runs the master: opens the ports, keeps a worker running, reloads on SIGHUP, and passes on
/// the signal that ends it all. The master writes the state file, see [`state`].
pub(crate) fn run(args: &Args) -> Result<(), String> {
    uniproxy_io::signal::block_termination().map_err(|e| format!("cannot block signals: {e}"))?;
    let path = program(std::env::args_os().next().as_deref()).map_err(|e| format!("the path of the program: {e}"))?;
    let _ = PROGRAM.set(path);
    note::start_writer();
    std::thread::Builder::new()
        .name("uniproxy-master-signals".into())
        .spawn(|| {
            let mut ends = 0;
            while let Ok(sig) = uniproxy_io::signal::wait_termination() {
                match sig {
                    // Only a worker answers for the state.
                    libc::SIGUSR1 => note!("SIGUSR1 is for the workers: SIGTERM stops, SIGHUP or SIGUSR2 reloads"),
                    sig => {
                        let sig = if sig == libc::SIGUSR2 { libc::SIGHUP } else { sig };
                        // The second end signal ends everything, the workers included.
                        if sig != libc::SIGHUP {
                            ends += 1;
                            if ends > 1 {
                                kill_all_and_exit();
                            }
                        }
                        order(sig);
                    }
                }
            }
        })
        .expect("signal thread");

    // The worker gets our arguments and the text of the configuration: the master needs only the
    // addresses from it, and the file of the state.
    let args_of_worker = cli::of_worker(std::env::args().skip(1), args.threads);
    let master_id = uniproxy_acl::fetch::uuid_v7().ok_or("master_id: the clock is before 1970")?;
    let mut workers = Workers { args: args_of_worker, generations: Generations::default(), sessions: handover::Line::default(), master_id, vrrp: None, has_lines: args.master.is_some(), said: String::new() };
    // The text that the worker runs with.
    let mut text: Arc<str> = args.source.read()?.into();
    let config = args.source.parse(&text)?;
    let pidfile = config.run.pidfile.clone();
    pidfile.as_deref().map_or(Ok(()), crate::lifecycle::check_pidfile)?;
    sockopts::note_backlog(&config);
    let mut keeper = Keeper::of(&config, args);
    keeper.check()?;
    let mut vrrp = Vrrp::default();
    let plan = vrrp.prepare(&config)?;
    let mut listeners = Listeners::default().with(&config, args)?;
    drop(config);
    let (mut desk, counter) = Desk::open(args.master.as_deref())?;
    workers.vrrp = vrrp.env(&plan);
    // What a process before this one has left on the interfaces goes at once.
    vrrp.apply(plan);
    let mut worker = workers.start(&listeners, &text, Why::Start)?;
    // Not before: a second start by mistake does not come so far, and leaves the file of the first alone.
    if let Some(Err(e)) = pidfile.as_deref().map(crate::lifecycle::write_pidfile) {
        worker.signal(libc::SIGTERM);
        let _ = worker.process.wait();
        return Err(e);
    }
    vrrp.serves(worker.id());
    note!("master {} running worker {}", std::process::id(), worker.id());
    desk.ends(true, &workers.said);
    desk.shows([worker.entry()].into_iter());
    if let Some(counter) = counter {
        counter.serve();
    }
    let mut systemd = Systemd::from_env();
    systemd.ready();
    let mut pauses = Pauses::begin(Instant::now());
    // The last start after a crash has failed.
    let mut failed = false;
    let mut retiring: Vec<Worker> = Vec::new();
    loop {
        std::thread::sleep(Duration::from_millis(50));
        systemd.alive();
        vrrp.tend();
        desk.shows(std::iter::once(worker.entry()).chain(retiring.iter().map(Worker::old_entry)));
        retiring.iter_mut().for_each(Worker::hurry);
        for i in (0..retiring.len()).rev() {
            if !matches!(retiring[i].process.try_wait(), Ok(None)) {
                let old = retiring.swap_remove(i);
                live_remove(old.id());
                workers.forget(old.generation);
            }
        }
        listeners.close(&worker.link.closed());
        match SIGNAL.swap(0, Ordering::SeqCst) {
            0 => {}
            libc::SIGHUP => {
                desk.begins();
                let is_hard = HARD.swap(false, Ordering::SeqCst);
                workers.said.clear();
                let mut is_good = false;
                note!("reloading {}", args.source.name());
                match args.source.read().and_then(|text| Next::of(text, args, &listeners, &mut vrrp)) {
                    Err(e) => note!("reload failed, the running worker keeps serving: {e}"),
                    Ok(Next { text: new_text, config, open, plan }) => {
                        // The old worker's state is written before the new one starts: it reads it.
                        keeper.save(&mut worker);
                        let before = std::mem::replace(&mut workers.vrrp, vrrp.env(&plan));
                        match workers.start(&open, &new_text, Why::Reload) {
                            Ok(new) => {
                                vrrp.apply(plan);
                                vrrp.serves(new.id());
                                (text, failed, is_good) = (new_text, false, true);
                                listeners = open; // addresses no longer wanted close with the old worker
                                keeper = Keeper::of(&config, args);
                                note!("reloaded: worker {} replaces {}", new.id(), worker.id());
                                // Nobody reads its last answer: it must not overwrite the newer state.
                                let mut old = std::mem::replace(&mut worker, new);
                                old.signal(libc::SIGTERM);
                                old.hurries = is_hard.then(Instant::now);
                                retiring.push(old);
                                pauses.started(Instant::now());
                                // Those that outlive too many reloads are killed: `mworker-max-reloads`.
                                let limit = config.run.mworker_max_reloads;
                                for w in &mut retiring {
                                    // The reload that replaced the worker counts, as in HAProxy.
                                    w.reloads += 1;
                                    if limit > 0 && w.reloads > limit {
                                        note!("worker {} outlived {limit} reloads: killed", w.id());
                                        w.signal(libc::SIGKILL);
                                    }
                                }
                            }
                            Err(e) => {
                                workers.vrrp = before;
                                note!("reload failed, the running worker keeps serving: {e}");
                            }
                        }
                    }
                }
                desk.ends(is_good, &workers.said);
            }
            sig => {
                note!("signal {sig}: stopping the worker");
                systemd.tell("STOPPING=1");
                // While this one still takes connections, for nobody else does yet.
                vrrp.leave();
                worker.signal(libc::SIGTERM);
                keeper.save_last(&mut worker.link);
                let status = worker.process.wait().map_err(|e| format!("waiting for the worker: {e}"))?;
                for mut w in retiring {
                    let _ = w.process.wait();
                }
                return if status.success() { Ok(()) } else { Err(format!("the worker ended with {status}")) };
            }
        }
        if let Ok(Some(status)) = worker.process.try_wait() {
            live_remove(worker.id());
            workers.forget(worker.generation.take());
            let pause = pauses.next(Instant::now());
            note!("worker {} exited ({status}); restarting in {pause:?}", worker.id());
            if !rests(pause, &mut systemd) {
                continue;
            }
            // Every second time that it does not work, with the file as it is now: what is wrong may have
            // been put right there.
            let on_disk = args.source.read().ok().filter(|now| failed && **now != *text);
            let changed = on_disk.and_then(|now| Next::of(now, args, &listeners, &mut vrrp).ok());
            // Otherwise as the one before, and it listens on what that one had closed, too.
            let same = if changed.is_none() { args.source.parse(&text).and_then(|config| listeners.with(&config, args)).ok() } else { None };
            let before = workers.vrrp;
            let started = match &changed {
                Some(next) => {
                    workers.vrrp = vrrp.env(&next.plan);
                    workers.start(&next.open, &next.text, Why::Crash)
                }
                None => workers.start(same.as_ref().unwrap_or(&listeners), &text, Why::Crash),
            };
            match started {
                Ok(w) => {
                    note!("worker {} started", w.id());
                    if let Some(next) = changed {
                        note!("it runs with {} as it is now", args.source.name());
                        vrrp.apply(next.plan);
                        keeper = Keeper::of(&next.config, args);
                        (text, listeners) = (next.text, next.open);
                    } else if let Some(open) = same {
                        listeners = open;
                    }
                    vrrp.serves(w.id());
                    failed = false;
                    worker = w;
                    pauses.started(Instant::now());
                }
                // The ports stay as they are, with whoever waits there.
                Err(e) => {
                    workers.vrrp = before;
                    failed = !failed;
                    note!("{e}; retrying");
                }
            }
            // A failed start leaves `worker` exited: the next round tries again after backoff.
        } else {
            keeper.tick(&mut worker);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The address of `vrrp` may be at another machine at the moment.
    #[test]
    fn a_shared_address_is_listened_on_whether_it_is_here_or_not() {
        let text = "listen: {http: [\"10.0.0.100:80\", \"10.0.0.1:80\"], admin: \"127.0.0.1:9000\", more: {x: {address: [\"10.0.0.2:81\", \"10.0.0.101:81\"]}}}\n\
                    vrrp:\n  web: {interface: eth0, id: 51, addresses: [\"10.0.0.100/24\", \"10.0.0.101/24\"]}\n\
                    sites:\n  a.test:\n    tls: off\n    to: a:1\n  \"*@x\":\n    to: a:1\n\
                    tcp:\n  - {listen: \"10.0.0.101:25\", to: \"b:1\"}\n  - {listen: \"10.0.0.1:25\", to: \"b:1\"}\n  - {listen: \":26\", to: \"b:1\"}\nudp:\n  - {listen: \"10.0.0.100:53\", to: \"b:1\"}\n";
        let config = uniproxy_config::from_yaml(text, "t.yaml").unwrap();
        let args = Args { source: crate::cli::Source::Inline(text.into()), check: false, ca_cert: false, threads: 1, no_supervisor: false, master: None };
        let port_and_free = |(place, _, opts): &Want| (place.to_string(), opts.freebind);
        let all: Vec<_> = addresses(&config, &args).unwrap().iter().map(port_and_free).collect();
        let free: Vec<&str> = all.iter().filter(|(_, free)| *free).map(|(place, _)| place.as_str()).collect();
        assert_eq!((all.len(), free), (9, vec!["10.0.0.100:80", "10.0.0.101:81", "10.0.0.101:25", "udp:10.0.0.100:53"]), "{all:?}");
    }

    /// The system deals the clients out among all sockets of an address, also to those that nobody reads.
    #[test]
    fn an_address_with_many_sockets_is_not_given_to_a_listener_with_one() {
        let text = "listen: { admin: \"127.0.0.1:2\" }\ntcp:\n  - {listen: \"127.0.0.1:1\", to: \"b:1\"}\n";
        let config = uniproxy_config::from_yaml(text, "t.yaml").unwrap();
        let args = Args { source: crate::cli::Source::Inline(text.into()), check: false, ca_cert: false, threads: 2, no_supervisor: false, master: None };
        let opened = |count: usize| {
            let open = addresses(&config, &args).unwrap().into_iter().map(|(place, n, opts)| {
                let any = Place::Stream("127.0.0.1:0".parse().unwrap());
                let sock = inherit::open(any, 1, &opts).unwrap().remove(0);
                let socks = (0..if n == 1 { count } else { n }).map(|_| sock.try_clone().unwrap()).collect();
                Rc::new(Open { place, opts, _file: None, socks })
            });
            Listeners { open: open.collect(), http3: false, udp: false }
        };
        assert_eq!(opened(1).with(&config, &args).unwrap().open.len(), 2);
        let e = opened(2).with(&config, &args).err().unwrap();
        assert!(e.contains("127.0.0.1:2") && e.contains("restart uniproxy"), "{e}");
    }

    #[test]
    fn a_process_that_has_ended_gets_no_signal() {
        let mut runs = Command::new("sleep").arg("60").spawn().unwrap();
        assert!(signal(&mut runs, libc::SIGKILL));
        while matches!(runs.try_wait(), Ok(None)) {
            std::thread::sleep(Duration::from_millis(5));
        }
        // (0 is no signal, only the question whether there is somebody. Its number is free now.)
        assert!(!signal(&mut runs, 0) && !signal(&mut runs, libc::SIGTERM));
    }

    #[test]
    fn only_workers_that_do_not_live_are_waited_for() {
        let (ms, s) = (Duration::from_millis, Duration::from_secs);
        let mut now = Instant::now();
        let mut pauses = Pauses::begin(now);
        let mut after = |lived: Option<Duration>| {
            if let Some(lived) = lived {
                pauses.started(now);
                now += lived;
            }
            pauses.next(now)
        };
        // A crash after a while costs no pause, every time.
        assert_eq!([after(Some(s(1))), after(Some(s(3))), after(Some(s(2)))], [Duration::ZERO; 3]);
        // One that has lived for an hour, and those after it do not start at all: less and less often.
        assert_eq!(after(Some(s(3600))), Duration::ZERO);
        let failed: Vec<Duration> = (0..9).map(|_| after(None)).collect();
        assert_eq!(failed, [ms(100), ms(200), ms(400), ms(800), ms(1600), ms(3200), ms(6400), s(10), s(10)]);
        // After long pauses a second is no proof; ending at once is as bad as not starting.
        assert_eq!([after(Some(s(5))), after(Some(ms(50)))], [s(10); 2]);
        assert_eq!(after(Some(s(100))), Duration::ZERO);
        assert_eq!([after(Some(ms(50))), after(Some(ms(50)))], [ms(100), ms(200)]);
    }
}
