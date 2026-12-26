//! What a master and its workers owe each other: orders that come at a bad time, a master that is gone, and
//! what a second one leaves alone.

use std::io::Write;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::support::master::{Master, PATIENCE, echo, echoes, is_there, kill, wait_for};
use crate::support::{BIN, Proc, connect, free_port, start, write_config};

/// A site that nobody asks, and a TCP listener that sends everything back.
fn text(port: u16, more: &str) -> String {
    format!("log: {{ access: off }}\n{more}tcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: [\"{}\"]\n    health: off\n", echo())
}

fn serves(port: u16) -> bool {
    TcpStream::connect(("127.0.0.1", port)).is_ok_and(|mut s| {
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        echoes(&mut s, b"hello")
    })
}

/// A worker as a master starts it, but by hand.
fn worker(config: &Path) -> Command {
    let mut c = Command::new(BIN);
    c.arg("-c").arg(config).args(["--threads", "1", "--no-supervisor"]).env("UNIPROXY_WORKER", "1").stderr(Stdio::piped());
    c
}

/// The master may die while its worker starts: the worker then never sees its parent change.
#[test]
fn a_worker_whose_master_is_gone_already_does_not_stay() {
    let port = free_port();
    let config = write_config("master-gone", &text(port, ""));
    let mut orphan = Proc(worker(&config).env("UNIPROXY_MASTER_PID", "1").spawn().unwrap());
    wait_for("it ends", PATIENCE, || matches!(orphan.0.try_wait(), Ok(Some(_))));
    // With its true parent it serves.
    let _child = Proc(worker(&config).env("UNIPROXY_MASTER_PID", std::process::id().to_string()).spawn().unwrap());
    drop(connect(port));
}

/// The end of the pipe is not the end of the text: the master may have died while it wrote.
#[test]
fn a_configuration_that_was_cut_short_is_not_served() {
    let (port, other) = (free_port(), free_port());
    let whole = text(port, "") + &format!("  - listen: \"127.0.0.1:{other}\"\n    to: [\"127.0.0.1:9\"]\n    health: off\n");
    let config = write_config("master-cut", &whole);
    let run = |given: &str| {
        let mut child = worker(&config).env("UNIPROXY_CONFIG_ON_STDIN", whole.len().to_string()).stdin(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(given.as_bytes()).unwrap();
        Proc(child)
    };
    // It would be a configuration without the last listener.
    let mut cut = run(&text(port, ""));
    wait_for("it ends", PATIENCE, || matches!(cut.0.try_wait(), Ok(Some(_))));
    let _whole = run(&whole);
    drop((connect(port), connect(other)));
}

fn processes_of(config: &Path) -> String {
    let found = Command::new("pgrep").args(["-f", config.to_str().unwrap()]).output().unwrap().stdout;
    String::from_utf8(found).unwrap()
}

#[test]
fn a_second_signal_reaches_a_worker_that_is_only_starting() {
    let port = free_port();
    let config = write_config("master-second", &text(port, ""));
    let mut m = Master::start(&config);
    // The next worker waits some seconds for a DNS server that does not answer.
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let slow = format!("dns: {{ servers: [\"{}\"] }}\n", silent.local_addr().unwrap());
    let named = format!("  - listen: \"127.0.0.1:{}\"\n    to: [\"slow.test:80\"]\n    health: off\n", free_port());
    std::fs::write(&config, text(port, &slow) + &named).unwrap();
    kill("-HUP", m.pid());
    wait_for("the next worker is there", PATIENCE, || processes_of(&config).lines().count() == 3);
    kill("-TERM", m.pid());
    std::thread::sleep(Duration::from_millis(100));
    kill("-TERM", m.pid());
    m.process.0.wait().unwrap();
    // (It would find out by itself, but not at once.)
    wait_for("nobody is left", Duration::from_millis(500), || processes_of(&config).is_empty());
}

/// Scripts that were written for HAProxy reload with this signal.
#[test]
fn sigusr2_reloads_and_sigusr1_does_no_harm() {
    let port = free_port();
    let m = Master::start(&write_config("master-usr2", &text(port, "")));
    let first = m.worker();
    kill("-USR1", m.pid());
    m.hears("SIGUSR1");
    assert!(serves(port));
    kill("-USR2", m.pid());
    m.hears("reloaded: worker ");
    assert_ne!(m.worker(), first);
    assert!(is_there(m.pid()) && serves(port));
    // A worker may get it as well, if a script asks for all processes of that name.
    kill("-USR2", m.worker());
    std::thread::sleep(Duration::from_millis(200));
    assert!(serves(port) && m.times("exited") == 0, "{:?}", m.said());
}

#[test]
fn a_start_that_fails_leaves_the_pid_file_of_the_other_one() {
    let port = free_port();
    let pidfile = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("master-{}.pid", std::process::id()));
    let more = format!("run: {{ pidfile: {pidfile:?} }}\n");
    let mut m = Master::start(&write_config("master-pid", &text(port, &more)));
    let pid = || std::fs::read_to_string(&pidfile).unwrap_or_default().trim().to_owned();
    wait_for("the pid is written", PATIENCE, || pid() == m.pid().to_string());
    // The same by mistake once more, with and without a master. (On Linux it may share a port of its own user, so
    // this one is taken by somebody else.)
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let again = write_config("master-pid-again", &text(taken.local_addr().unwrap().port(), &more));
    for alone in [None, Some("--no-supervisor")] {
        let second = Command::new(BIN).arg("-c").arg(&again).args(alone).output().unwrap();
        assert!(!second.status.success(), "{second:?}");
        assert_eq!(pid(), m.pid().to_string(), "{alone:?}");
    }
    // Somebody else's number is not removed either.
    std::fs::write(&pidfile, "1\n").unwrap();
    assert!(m.stop().success());
    assert_eq!(pid(), "1");
    std::fs::remove_file(&pidfile).unwrap();
}

#[test]
fn a_directory_that_takes_no_pid_file_is_told_at_the_start() {
    let config = write_config("master-no-pid", &text(free_port(), "run: { pidfile: /no/such/directory/x.pid }\n"));
    let refused = Command::new(BIN).arg("-c").arg(&config).output().unwrap();
    let said = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success() && said.contains("run.pidfile /no/such/directory/x.pid"), "{said}");
}

/// The pauses between starts that fail become long. Whoever has put it right does not wait for the end of one.
#[test]
fn a_reload_in_the_pause_after_a_crash_is_done_at_once() {
    let port = free_port();
    let page = write_config("master-pause-page", "HTTP/1.1 503 Nobody\r\nContent-Length: 6\r\n\r\nnobody");
    let site = format!("sites:\n  a.test:\n    tls: off\n    http: serve\n    errors: {{ 503: {page:?} }}\n    to: [\"127.0.0.1:9\"]\n    health: off\n");
    let more = format!("listen: {{ http: \"127.0.0.1:{}\" }}\n", free_port());
    let config = write_config("master-pause", &(text(port, &more) + &site));
    let m = Master::start(&config);
    std::fs::remove_file(&page).unwrap();
    kill("-KILL", m.worker());
    m.hears("restarting in 3.2s");
    std::fs::write(&config, text(port, &more)).unwrap();
    let since = Instant::now();
    kill("-HUP", m.pid());
    m.hears("reloaded: worker ");
    assert!(since.elapsed() < Duration::from_secs(2), "{:?}", since.elapsed());
    assert!(serves(port));
}

/// The same for the order to stop.
#[test]
fn an_order_to_stop_in_that_pause_is_done_at_once() {
    let port = free_port();
    let page = write_config("master-stop-page", "HTTP/1.1 503 Nobody\r\nContent-Length: 6\r\n\r\nnobody");
    let more = format!("listen: {{ http: \"127.0.0.1:{}\" }}\n", free_port());
    let site = format!("sites:\n  a.test:\n    tls: off\n    http: serve\n    errors: {{ 503: {page:?} }}\n    to: [\"127.0.0.1:9\"]\n    health: off\n");
    let mut m = Master::start(&write_config("master-stop", &(text(port, &more) + &site)));
    std::fs::remove_file(&page).unwrap();
    kill("-KILL", m.worker());
    m.hears("restarting in 3.2s");
    let since = Instant::now();
    let _ = m.stop();
    assert!(since.elapsed() < Duration::from_secs(2), "{:?}", since.elapsed());
}

/// Killed at any moment of its start, a master leaves nobody behind.
#[test]
fn a_master_that_dies_while_it_starts_leaves_no_worker() {
    let port = free_port();
    let config = write_config("master-dies", &text(port, ""));
    for ms in 0..40 {
        let mut m = Command::new(BIN).arg("-c").arg(&config).args(["--threads", "1"]).stderr(Stdio::null()).spawn().unwrap();
        std::thread::sleep(Duration::from_micros(500 + ms * 700));
        m.kill().unwrap();
        m.wait().unwrap();
    }
    wait_for("nobody is left", Duration::from_secs(5), || processes_of(&config).is_empty());
    drop(start(&config));
}

/// `docker pause`, a snapshot of the machine: the process did not run, and that is not the fault of a thread.
#[test]
fn a_worker_that_was_frozen_goes_on() {
    let port = free_port();
    let m = Master::start(&write_config("master-frozen", &text(port, "")));
    let mut held = connect(port);
    assert!(echoes(&mut held, b"before"));
    let worker = m.worker();
    kill("-STOP", worker);
    std::thread::sleep(Duration::from_secs(12));
    kill("-CONT", worker);
    assert!(echoes(&mut held, b"after"));
    std::thread::sleep(Duration::from_secs(2));
    assert!(echoes(&mut held, b"later") && m.times("watchdog") == 0, "{:?}", m.said());
    assert_eq!(m.worker(), worker);
}
