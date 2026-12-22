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
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::process::{Child, Command, ExitCode};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

use uniproxy_io::inherit;
use uniproxy_io::sock::{ListenOpts, Sock};

use crate::sockopts;

/// The worker marker.
pub(crate) const WORKER_ENV: &str = "UNIPROXY_WORKER";

static SIGNAL: AtomicI32 = AtomicI32::new(0);

/// One address the worker listens on: its socket count and the listener options the master
/// sets when it opens the socket.
type Want = (SocketAddr, usize, ListenOpts);

/// Every address the worker will listen on for `config`.
fn addresses(config: &uniproxy_config::Config, threads: usize) -> Result<Vec<Want>, String> {
    let mut out = Vec::new();
    if !config.sites.is_empty() {
        let opts = sockopts::listen_opts(&config.listen.http_opts);
        out.push((crate::listen_addr(&config.listen.http)?, threads, opts));
        if crate::certs::wants_https(config) {
            let opts = sockopts::listen_opts(&config.listen.https_opts);
            out.push((crate::listen_addr(&config.listen.https)?, threads, opts));
        }
    }
    if let Some(a) = &config.listen.admin {
        out.push((crate::listen_addr(a)?, 1, sockopts::listen_opts(&config.listen.admin_opts)));
    }
    for t in &config.tcp {
        out.push((crate::listen_addr(&t.listen)?, threads, sockopts::listen_opts(&t.listen_opts)));
    }
    Ok(out)
}

struct Listeners {
    socks: Vec<(SocketAddr, Vec<Sock>, ListenOpts)>,
}

impl Listeners {
    /// Opens what `want` lists, keeping already open sockets for unchanged addresses. A
    /// socket's listener options cannot change while it is open: that is an error (restart
    /// the master), and nothing is changed when it happens.
    fn update(&mut self, want: &[Want]) -> Result<(), String> {
        for (addr, _, opts) in want {
            if let Some((_, _, have)) = self.socks.iter().find(|(a, _, _)| a == addr)
                && have != opts
            {
                return Err(format!(
                    "the listener options of {addr} changed: restart uniproxy to apply them"
                ));
            }
        }
        // Open the new sockets first: a failure here leaves the running ones untouched.
        let mut opened = Vec::new();
        for (addr, n, opts) in want {
            if self.socks.iter().all(|(a, _, _)| a != addr) {
                let s = inherit::open_inheritable(*addr, *n, opts)
                    .map_err(|e| format!("cannot listen on {addr}: {e}"))?;
                opened.push((*addr, s, opts.clone()));
            }
        }
        let mut next = Vec::new();
        for (addr, _, _) in want {
            match self.socks.iter().position(|(a, _, _)| a == addr) {
                Some(i) => next.push(self.socks.swap_remove(i)),
                None => {
                    let i = opened.iter().position(|(a, _, _)| a == addr).expect("opened above");
                    next.push(opened.swap_remove(i));
                }
            }
        }
        self.socks = next; // addresses no longer wanted close here
        Ok(())
    }

    fn env(&self) -> String {
        let list: Vec<(SocketAddr, Vec<i32>)> =
            self.socks.iter().map(|(a, s, _)| (*a, s.iter().map(AsRawFd::as_raw_fd).collect())).collect();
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

fn load(path: &str) -> Result<uniproxy_config::Config, String> {
    let src = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let config = uniproxy_config::from_yaml(&src, path)
        .map_err(|errs| errs.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n"))?;
    crate::sockopts::check(&config)?;
    Ok(config)
}

/// Runs the master. `args` are the worker's arguments (the same as ours).
pub(crate) fn run(config_path: &str, threads: usize, args: Vec<String>) -> ExitCode {
    if let Err(e) = uniproxy_io::signal::block_termination() {
        eprintln!("uniproxy: cannot block signals: {e}");
        return ExitCode::FAILURE;
    }
    std::thread::Builder::new()
        .name("uniproxy-master-signals".into())
        .spawn(|| {
            while let Ok(sig) = uniproxy_io::signal::wait_termination() {
                SIGNAL.store(sig, Ordering::SeqCst);
            }
        })
        .expect("signal thread");

    let config = match load(config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    // The master writes the pid file (`run.pidfile`); main removes it when this returns.
    if let Some(p) = &config.run.pidfile
        && let Err(e) = crate::write_pidfile(p)
    {
        eprintln!("uniproxy: {e}");
        return ExitCode::FAILURE;
    }
    let mut listeners = Listeners { socks: Vec::new() };
    if let Err(e) = addresses(&config, threads).and_then(|a| listeners.update(&a)) {
        eprintln!("uniproxy: {e}");
        return ExitCode::FAILURE;
    }
    let mut worker = match start_worker(&args, &listeners.env()) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("uniproxy: {e}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!("uniproxy: master {} running worker {}", std::process::id(), worker.id());
    let mut started = Instant::now();
    let mut backoff = Duration::from_millis(100);
    let mut retiring: Vec<Child> = Vec::new();
    loop {
        std::thread::sleep(Duration::from_millis(50));
        retiring.retain_mut(|c| matches!(c.try_wait(), Ok(None)));
        match SIGNAL.swap(0, Ordering::SeqCst) {
            0 => {}
            libc::SIGHUP => {
                eprintln!("uniproxy: SIGHUP: reloading {config_path}");
                let next = load(config_path).and_then(|c| addresses(&c, threads)).and_then(|a| listeners.update(&a));
                match next.and_then(|()| start_worker(&args, &listeners.env())) {
                    Ok(new) => {
                        eprintln!("uniproxy: reloaded: worker {} replaces {}", new.id(), worker.id());
                        let _ = uniproxy_io::inherit::kill(worker.id(), libc::SIGTERM);
                        retiring.push(std::mem::replace(&mut worker, new));
                        started = Instant::now();
                    }
                    Err(e) => eprintln!("uniproxy: reload failed, the running worker keeps serving: {e}"),
                }
            }
            sig => {
                eprintln!("uniproxy: signal {sig}: stopping the worker");
                let _ = uniproxy_io::inherit::kill(worker.id(), libc::SIGTERM);
                for c in &retiring {
                    let _ = uniproxy_io::inherit::kill(c.id(), libc::SIGTERM);
                }
                let code = worker.wait().ok().and_then(|s| s.code()).unwrap_or(1);
                for mut c in retiring {
                    let _ = c.wait();
                }
                return ExitCode::from(code as u8);
            }
        }
        if let Ok(Some(status)) = worker.try_wait() {
            if started.elapsed() > Duration::from_secs(60) {
                backoff = Duration::from_millis(100);
            }
            eprintln!("uniproxy: worker {} exited ({status}); restarting in {backoff:?}", worker.id());
            std::thread::sleep(backoff);
            backoff = (backoff * 2).min(Duration::from_secs(10));
            match start_worker(&args, &listeners.env()) {
                Ok(w) => {
                    eprintln!("uniproxy: worker {} started", w.id());
                    worker = w;
                    started = Instant::now();
                }
                Err(e) => eprintln!("uniproxy: {e}; retrying"),
            }
            // A failed start leaves `worker` exited: the next round tries again after backoff.
        }
    }
}
