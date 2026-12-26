//! A worker that takes the place of one that has crashed serves, whatever has become meanwhile of what it only
//! writes to. At a start and at a reload the same is an error: somebody is there to read it.

use std::io::Read;
use std::net::{TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::support::master::{Master, PATIENCE, echo, echoes, kill, wait_for};
use crate::support::{BIN, Proc, free_port, write_config};

fn dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("after-crash-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn text(port: u16, more: &str) -> String {
    format!("{more}tcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: [\"{}\"]\n    health: off\n", echo())
}

/// Has a new client served, and says how long that took.
fn served(port: u16) -> Duration {
    let since = Instant::now();
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(PATIENCE)).unwrap();
    assert!(echoes(&mut s, b"hello"));
    since.elapsed()
}

/// Kills the worker while something is missing: a client that comes then must not wait for it.
fn crashes_and_serves(m: &Master, port: u16) {
    kill("-KILL", m.worker());
    let waited = served(port);
    assert!(waited < Duration::from_secs(3), "{waited:?}: {:?}", m.said());
}

/// The program with this configuration ends at once, and says these words.
fn is_refused(config: &Path, words: &[&str]) {
    for args in [&["--check"][..], &["--threads", "1"]] {
        let out = Command::new(BIN).arg("-c").arg(config).args(args).output().unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && words.iter().all(|word| said.contains(word)), "{args:?}: {said}");
    }
}

#[test]
fn the_directory_of_the_log_is_gone_and_comes_back() {
    let (dir, port) = (dir("log"), free_port());
    let logs = dir.join("logs");
    std::fs::create_dir(&logs).unwrap();
    let file = logs.join("access.log");
    let config = write_config("after-crash-log", &text(port, &format!("log: {{ access: {file:?} }}\n")));
    let m = Master::start(&config);
    served(port);
    std::fs::rename(&logs, dir.join("away")).unwrap();
    // With somebody there to read it, it is an error, and the worker that runs stays.
    let before = m.worker();
    kill("-HUP", m.pid());
    m.hears("reload failed, the running worker keeps serving");
    assert_eq!(m.worker(), before);

    crashes_and_serves(&m, port);
    m.hears("the log cannot be written: ");
    assert!(m.said().iter().any(|line| line.contains("access.log")), "it is told which one: {:?}", m.said());
    std::fs::create_dir(&logs).unwrap();
    wait_for("the log goes on", PATIENCE, || {
        served(port);
        std::fs::read_to_string(&file).is_ok_and(|log| log.contains(&format!("tcp:127.0.0.1:{port}")))
    });
}

#[test]
fn nobody_reads_the_pipe_of_the_log_any_more() {
    let (dir, port) = (dir("pipe"), free_port());
    let pipe = dir.join("log");
    assert!(Command::new("mkfifo").arg(&pipe).status().unwrap().success());
    let mut reader = Command::new("cat").arg(&pipe).stdout(Stdio::null()).spawn().unwrap();
    let config = write_config("after-crash-pipe", &text(port, &format!("log: {{ access: {pipe:?} }}\n")));
    // (`cat` may need a moment until it reads.)
    std::thread::sleep(Duration::from_millis(300));
    let m = Master::start(&config);
    served(port);
    reader.kill().unwrap();
    reader.wait().unwrap();
    crashes_and_serves(&m, port);
    // A new reader gets the lines from then on.
    let (tell, told) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut pipe = std::fs::File::open(&pipe).unwrap();
        let mut some = [0; 4096];
        while let Ok(n @ 1..) = pipe.read(&mut some) {
            let _ = tell.send(String::from_utf8_lossy(&some[..n]).into_owned());
        }
    });
    let since = Instant::now();
    while !told.try_iter().any(|text| text.contains(&format!("tcp:127.0.0.1:{port}"))) {
        assert!(since.elapsed() < PATIENCE, "the log does not go on");
        served(port);
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn the_statistics_file_has_lost_its_directory() {
    let (dir, port) = (dir("stats"), free_port());
    let of_stats = dir.join("stats");
    std::fs::create_dir(&of_stats).unwrap();
    let text = text(port, &format!("log: {{ access: off }}\nstats_file: {:?}\n", of_stats.join("counters")));
    let config = write_config("after-crash-stats", &text);
    let m = Master::start(&config);
    std::fs::remove_dir(&of_stats).unwrap();
    crashes_and_serves(&m, port);
    m.hears("warning: stats_file ");
    drop(m);
    let refused = Command::new(BIN).arg("-c").arg(&config).output().unwrap();
    let said = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success() && said.contains("stats_file "), "{said}");
}

/// (The name is one that no system knows. The worker is started by hand, for a master would not have started
/// the first one.)
#[test]
fn the_names_of_the_log_servers_are_not_found() {
    let port = free_port();
    let logs = "log:\n  access: off\n  targets:\n    - \"udp@logs.invalid:514 local0\"\n    - \"tcp@logs.invalid local0\"\n    - \"ring@events local0\"\n\
                rings:\n  events:\n    servers:\n      far: { address: \"ring.invalid:6514\" }\n";
    let config = write_config("after-crash-names", &text(port, logs));
    is_refused(&config, &[":4:7: неверная директива log: ", ":5:7: ", ":10: неверный адрес сервера журнала: ", "logs.invalid", "ring.invalid"]);
    let mut worker = Command::new(BIN);
    worker.arg("-c").arg(&config).args(["--threads", "1", "--no-supervisor"]).env("UNIPROXY_WORKER", "1").env("UNIPROXY_AFTER_CRASH", "1");
    let since = Instant::now();
    let _worker = Proc(worker.spawn().unwrap());
    wait_for("it listens", PATIENCE, || TcpStream::connect(("127.0.0.1", port)).is_ok());
    served(port);
    assert!(since.elapsed() < Duration::from_secs(5), "{:?}", since.elapsed());
}

/// The DNS server does not answer any more: alerts have to wait, and clients do not.
#[test]
fn nobody_knows_the_mail_server() {
    let port = free_port();
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let more = format!(
        "log: {{ access: off }}\ndns: {{ servers: [\"{}\"] }}\nmailers:\n  ops: {{ servers: [\"mail.test:25\"] }}\n",
        silent.local_addr().unwrap()
    );
    let m = Master::start(&write_config("after-crash-mail", &text(port, &more)));
    crashes_and_serves(&m, port);
}

/// Neither the configuration that has served nor the one that is in the file now can be started. Who comes
/// meanwhile waits at the port, and is served as soon as there is a worker again.
#[test]
fn the_ports_stay_open_while_no_worker_can_be_started() {
    let (dir, old, new) = (dir("ports"), free_port(), free_port());
    let (list, never) = (dir.join("list"), dir.join("never"));
    std::fs::write(&list, "192.0.2.1\n").unwrap();
    let of = |port: u16, list: &Path| {
        let rule = format!("connection reject if {{ src -f {} }}", list.display());
        write_config("after-crash-ports", &format!("log: {{ access: off }}\n{}    tcp_request: [{rule:?}]\n", text(port, "")))
    };
    let m = Master::start(&of(old, &list));
    served(old);
    of(new, &never);
    std::fs::remove_file(&list).unwrap();
    kill("-KILL", m.worker());
    // The one, the other, and both again.
    wait_for("both have been tried", PATIENCE, || m.times("; retrying") >= 4);
    let mut waits = TcpStream::connect(("127.0.0.1", old)).expect("the port is open");
    std::fs::write(&list, "192.0.2.1\n").unwrap();
    waits.set_read_timeout(Some(PATIENCE)).unwrap();
    assert!(echoes(&mut waits, b"hello"));
    assert!(TcpStream::connect(("127.0.0.1", new)).is_err());
}

/// Neither the cache on the disk nor the traces are needed to serve.
#[test]
fn the_cache_and_the_collector_are_gone() {
    let (dir, port, web) = (dir("extras"), free_port(), free_port());
    let (cache, ca) = (dir.join("cache"), dir.join("ca.pem"));
    let signed = rcgen::generate_simple_self_signed(vec!["collector.test".to_string()]).unwrap();
    std::fs::write(&ca, signed.cert.pem()).unwrap();
    let more = format!(
        "listen: {{ http: \"127.0.0.1:{web}\", https: off }}\ntracing: {{ endpoint: \"https://127.0.0.1:9\", ca: {ca:?} }}\n\
         sites:\n  \"*\":\n    tls: off\n    to: [\"127.0.0.1:9\"]\n    health: off\n    cache: {{ size: 1m, disk: {{ path: {cache:?}, size: 10m }} }}\n"
    );
    let config = write_config("after-crash-extras", &text(port, &more));
    let m = Master::start(&config);
    served(port);
    std::fs::remove_file(&ca).unwrap();
    // Somebody has put a file in its place.
    std::fs::remove_dir_all(&cache).unwrap();
    std::fs::write(&cache, b"").unwrap();
    let before = m.worker();
    kill("-HUP", m.pid());
    m.hears("reload failed, the running worker keeps serving");
    assert_eq!(m.worker(), before);

    crashes_and_serves(&m, port);
    assert!(TcpStream::connect(("127.0.0.1", web)).is_ok());
    m.hears("cache.disk");
    m.hears("going on without traces");
}
