//! Master process: owns the listening sockets, runs the worker, restarts it if it dies, and
//! reloads the configuration without dropping a connection (HAProxy master-worker).
//!
//! - The worker is this binary again with `UNIPROXY_WORKER=1`; it inherits the listening
//!   sockets (`uniproxy_io::inherit`) and never closes them: while a worker restarts, clients
//!   wait in the kernel's accept queue.
//! - A worker that exits abnormally (crash, watchdog abort, OOM kill) is restarted at once,
//!   then with a growing pause (100 ms up to 10 s) while it keeps failing; a minute of uptime
//!   resets the pause.
//! - SIGHUP: the configuration is checked in a new worker; when it reports ready, the old
//!   worker is told to finish gracefully. A new worker that fails to start leaves the old
//!   one serving.
//! - SIGTERM / SIGINT: forwarded to the worker (graceful shutdown); the master exits with it.

use std::io::Read;
use std::os::fd::AsRawFd;
use std::process::{Child, Command};
use std::rc::Rc;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

use uniproxy_config::model::ListenOptions;
use uniproxy_io::inherit::{self, Place};
use uniproxy_io::sock::{ListenOpts, Sock};
use uniproxy_io::unix::SocketFile;

use crate::certs::{Files, wants_https};
use crate::cli::Args;
use crate::{log_forward, sockopts};
use uniproxy_rt::note;

/// The worker marker.
pub(crate) const WORKER_ENV: &str = "UNIPROXY_WORKER";

static SIGNAL: AtomicI32 = AtomicI32::new(0);

/// One address the worker listens on: its socket count and the listener options the master
/// sets when it opens the socket.
type Want = (Place, usize, ListenOpts);

/// Every address the worker will listen on for `config`.
fn addresses(config: &uniproxy_config::Config, args: &Args) -> Result<Vec<Want>, String> {
    let threads = args.threads;
    let l = &config.listen;
    let mut wanted = Vec::new();
    if !config.sites.is_empty() {
        wanted.extend(l.http.iter().map(|a| (a, threads, &l.http_opts)));
        if wants_https(config, Files::of(args.source.dir())) {
            wanted.extend(l.https.iter().map(|a| (a, threads, &l.https_opts)));
        }
    }
    if let Some(a) = &l.admin {
        wanted.push((a, 1, &l.admin_opts));
    }
    wanted.extend(config.tcp.iter().map(|t| (&t.listen, threads, &t.listen_opts)));
    let plain = ListenOptions::default();
    wanted.extend(config.log_forwards.iter().flat_map(|f| &f.bind).map(|a| (a, threads, &plain)));
    let streams = wanted.into_iter().map(|(a, n, o)| sockopts::listener(a, o).map(|(addr, opts)| (Place::Stream(addr), n, opts)));
    let datagrams = config.log_forwards.iter().flat_map(|f| &f.dgram_bind).map(|a| log_forward::datagram_place(a).map(|(addr, opts)| (Place::Udp(addr), 1, opts)));
    streams.chain(datagrams).collect()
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
        let socks = inherit::open_inheritable(place, count, &opts).map_err(|e| sockopts::listen_error(addr, &e))?;
        Ok(Open { place, opts, _file: SocketFile::of(addr).filter(|_| file), socks })
    }
}

/// The sockets the master holds open across workers.
#[derive(Default)]
struct Listeners(Vec<Rc<Open>>);

impl Listeners {
    /// The sockets for `want`: those already open are shared, the rest are opened. `self` is
    /// left as it is, for the case that the worker they are meant for does not start.
    fn with(&self, want: Vec<Want>) -> Result<Listeners, String> {
        let open = |want: Want| match self.0.iter().find(|o| o.place == want.0) {
            Some(o) if o.opts == want.2 => Ok(o.clone()),
            Some(o) => Err(format!("the listener options of {} changed: restart uniproxy to apply them", o.place)),
            None => Open::new(want).map(Rc::new),
        };
        want.into_iter().map(open).collect::<Result<_, _>>().map(Listeners)
    }

    fn env(&self) -> String {
        let list: Vec<(Place, Vec<i32>)> = self.0.iter().map(|o| (o.place, o.socks.iter().map(AsRawFd::as_raw_fd).collect())).collect();
        inherit::encode(&list)
    }
}

/// Starts a worker; waits (up to 30 s) until it reports ready. `Err` if it exits first.
fn start_worker(args: &[String], env: &str) -> Result<Child, String> {
    let (mut ready, wfd) = inherit::ready_pipe().map_err(|e| format!("pipe: {e}"))?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut child = Command::new(exe)
        .args(args)
        .env(WORKER_ENV, "1")
        .env(inherit::ENV, env)
        .env(inherit::READY_ENV, wfd.to_string())
        .spawn()
        .map_err(|e| format!("cannot start the worker: {e}"))?;
    inherit::close(wfd);
    // The pipe reads 1 when the worker is serving, EOF if it dies before.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut b = [0u8; 1];
        let _ = tx.send(matches!(ready.read(&mut b), Ok(1)));
    });
    match rx.recv_timeout(Duration::from_secs(30)) {
        Ok(true) => Ok(child),
        _ => {
            let _ = child.kill();
            let st = child.wait().ok();
            Err(format!("the worker did not start ({})", st.map_or("timeout".into(), |s| s.to_string())))
        }
    }
}

/// Runs the master: opens the ports, keeps a worker running, reloads on SIGHUP, and passes on
/// the signal that ends it all.
pub(crate) fn run(args: &Args) -> Result<(), String> {
    uniproxy_io::signal::block_termination().map_err(|e| format!("cannot block signals: {e}"))?;
    note::start_writer();
    std::thread::Builder::new()
        .name("uniproxy-master-signals".into())
        .spawn(|| {
            while let Ok(sig) = uniproxy_io::signal::wait_termination() {
                // A reload that comes right after the order to stop does not undo it.
                let _ = SIGNAL.try_update(Ordering::SeqCst, Ordering::SeqCst, |s| (s == 0 || s == libc::SIGHUP).then_some(sig));
            }
        })
        .expect("signal thread");

    // The worker gets our arguments and reads the configuration itself: the master needs only
    // the addresses from it, and does not keep the rest.
    let worker_args: Vec<String> = std::env::args().skip(1).chain(["--no-supervisor".into()]).collect();
    let config = args.source.load()?;
    if let Some(p) = &config.run.pidfile {
        crate::lifecycle::write_pidfile(p)?;
    }
    sockopts::note_backlog(&config);
    let mut listeners = Listeners::default().with(addresses(&config, args)?)?;
    drop(config);
    let mut worker = start_worker(&worker_args, &listeners.env())?;
    note!("master {} running worker {}", std::process::id(), worker.id());
    let mut started = Instant::now();
    let mut backoff = Duration::from_millis(100);
    let mut retiring: Vec<Child> = Vec::new();
    loop {
        std::thread::sleep(Duration::from_millis(50));
        retiring.retain_mut(|c| matches!(c.try_wait(), Ok(None)));
        match SIGNAL.swap(0, Ordering::SeqCst) {
            0 => {}
            libc::SIGHUP => {
                note!("SIGHUP: reloading {}", args.source.name());
                let next = args
                    .source
                    .load()
                    .and_then(|c| listeners.with(addresses(&c, args)?))
                    .and_then(|l| start_worker(&worker_args, &l.env()).map(|w| (l, w)));
                match next {
                    Ok((open, new)) => {
                        listeners = open; // addresses no longer wanted close with the old worker
                        note!("reloaded: worker {} replaces {}", new.id(), worker.id());
                        let _ = uniproxy_io::inherit::kill(worker.id(), libc::SIGTERM);
                        retiring.push(std::mem::replace(&mut worker, new));
                        started = Instant::now();
                    }
                    Err(e) => note!("reload failed, the running worker keeps serving: {e}"),
                }
            }
            sig => {
                note!("signal {sig}: stopping the worker");
                let _ = uniproxy_io::inherit::kill(worker.id(), libc::SIGTERM);
                for c in &retiring {
                    let _ = uniproxy_io::inherit::kill(c.id(), libc::SIGTERM);
                }
                let status = worker.wait().map_err(|e| format!("waiting for the worker: {e}"))?;
                for mut c in retiring {
                    let _ = c.wait();
                }
                return if status.success() { Ok(()) } else { Err(format!("the worker ended with {status}")) };
            }
        }
        if let Ok(Some(status)) = worker.try_wait() {
            if started.elapsed() > Duration::from_secs(60) {
                backoff = Duration::from_millis(100);
            }
            note!("worker {} exited ({status}); restarting in {backoff:?}", worker.id());
            std::thread::sleep(backoff);
            backoff = (backoff * 2).min(Duration::from_secs(10));
            match start_worker(&worker_args, &listeners.env()) {
                Ok(w) => {
                    note!("worker {} started", w.id());
                    worker = w;
                    started = Instant::now();
                }
                Err(e) => note!("{e}; retrying"),
            }
            // A failed start leaves `worker` exited: the next round tries again after backoff.
        }
    }
}
