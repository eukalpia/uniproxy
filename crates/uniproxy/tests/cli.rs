use crate::support;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use support::{BIN, Proc, free_port, write_config};

fn echo_backend() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 || s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

#[test]
fn check_valid_config_exits_0() {
    let c = write_config("valid", "tcp:\n  - listen: \":15432\"\n    to: [127.0.0.1:5432]\n");
    let out = Command::new(BIN).arg("-c").arg(&c).arg("--check").output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("Configuration is valid"));
}

#[test]
fn check_invalid_config_prints_positions_and_exits_1() {
    let c = write_config("invalid", "tcp:\n  - listen: \":15432\"\n    too: [127.0.0.1:5432]\n");
    let out = Command::new(BIN).arg("-c").arg(&c).arg("--check").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains(":3:5:"), "no position in: {err}");
}

#[test]
fn missing_config_file_is_a_clear_error() {
    let out = Command::new(BIN).args(["-c", "/nonexistent/uniproxy.yaml", "--check"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("/nonexistent/uniproxy.yaml"));
}

/// The other servers work, and this one will when its name is there.
#[test]
fn a_server_whose_name_is_not_found_does_not_prevent_the_start() {
    let backend = echo_backend();
    let port = free_port();
    let c = write_config(
        "unres",
        &format!("tcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: [\"no-such-host.invalid:80\", \"{backend}\"]\n"),
    );
    let out = Command::new(BIN).arg("-c").arg(&c).arg("--check").output().unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{said}");
    assert!(said.contains("the name no-such-host.invalid is not found"), "{said}");

    let _p = Proc(Command::new(BIN).arg("-c").arg(&c).spawn().unwrap());
    let t = Instant::now();
    let mut s = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => break s,
            Err(_) if t.elapsed() < Duration::from_secs(15) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("proxy never listened: {e}"),
        }
    };
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"hello").unwrap();
    let mut got = [0u8; 5];
    s.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"hello");
}

#[test]
fn proxies_tcp_end_to_end() {
    let backend = echo_backend();
    let port = free_port();
    let c = write_config(
        "e2e",
        &format!("tcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: [\"{backend}\"]\n"),
    );
    let _p = Proc(Command::new(BIN).arg("-c").arg(&c).args(["--threads", "2"]).stderr(Stdio::inherit()).spawn().unwrap());
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let t = Instant::now();
    let mut s = loop {
        match TcpStream::connect(addr) {
            Ok(s) => break s,
            Err(_) if t.elapsed() < Duration::from_secs(5) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("proxy never listened: {e}"),
        }
    };
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    for i in 0..20u8 {
        let msg = [i; 1000];
        s.write_all(&msg).unwrap();
        let mut got = [0u8; 1000];
        s.read_exact(&mut got).unwrap();
        assert_eq!(got, msg);
    }
}

#[test]
fn proxies_http_sites_end_to_end() {
    let backend = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf) {
                        if n == 0 || s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhi").is_err() {
                            break;
                        }
                    }
                });
            }
        });
        a
    };
    let port = free_port();
    let c = write_config(
        "http",
        &format!("listen: {{ http: \"127.0.0.1:{port}\" }}\nsites:\n  a.test:\n    to: [\"{backend}\"]\n"),
    );
    let _p = Proc(Command::new(BIN).arg("-c").arg(&c).args(["--threads", "2"]).stderr(Stdio::inherit()).spawn().unwrap());
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let t = Instant::now();
    let mut s = loop {
        match TcpStream::connect(addr) {
            Ok(s) => break s,
            Err(_) if t.elapsed() < Duration::from_secs(5) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("proxy never listened: {e}"),
        }
    };
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 1024];
    while !got.ends_with(b"hi") {
        let n = s.read(&mut buf).unwrap();
        assert!(n > 0, "closed early: {:?}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&buf[..n]);
    }
    assert!(got.starts_with(b"HTTP/1.1 200 OK\r\n"), "{:?}", String::from_utf8_lossy(&got));
}

#[test]
fn sigterm_finishes_in_flight_requests_then_exits_0() {
    let (got_tx, got_rx) = std::sync::mpsc::channel::<()>();
    // Backend that answers after 500 ms.
    let backend = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                let got = got_tx.clone();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    if s.read(&mut buf).unwrap_or(0) > 0 {
                        let _ = got.send(());
                        std::thread::sleep(Duration::from_millis(500));
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\ndone");
                    }
                });
            }
        });
        a
    };
    let port = free_port();
    let c = write_config(
        "graceful",
        &format!("listen: {{ http: \"127.0.0.1:{port}\" }}\nlog: {{ access: off }}\nsites:\n  a.test:\n    to: [\"{backend}\"]\n    tls: off\n"),
    );
    let mut child = Command::new(BIN).arg("-c").arg(&c).args(["--threads", "2"]).stderr(Stdio::inherit()).spawn().unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let t = Instant::now();
    let mut s = loop {
        match TcpStream::connect(addr) {
            Ok(s) => break s,
            Err(_) if t.elapsed() < Duration::from_secs(5) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("{e}"),
        }
    };
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
    // The request is in flight once the backend has it (not after a guessed delay).
    got_rx.recv_timeout(Duration::from_secs(10)).expect("the request never reached the backend");
    let term = Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap();
    assert!(term.success());

    let mut got = Vec::new();
    let mut buf = [0u8; 1024];
    while !got.ends_with(b"done") {
        let n = s.read(&mut buf).unwrap();
        assert!(n > 0, "in-flight response cut: {:?}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&buf[..n]);
    }
    assert!(got.starts_with(b"HTTP/1.1 200"));
    // New connections are no longer accepted (listener closed or connection dropped at once).
    std::thread::sleep(Duration::from_millis(100));
    // Must be a prompt refusal or close, not a hang until our read timeout.
    let probe = Instant::now();
    let refused = match TcpStream::connect(addr) {
        Err(_) => true,
        Ok(mut n) => {
            n.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let _ = n.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n");
            matches!(n.read(&mut buf), Ok(0)) || matches!(n.read(&mut buf), Err(e) if e.kind() != std::io::ErrorKind::WouldBlock && e.kind() != std::io::ErrorKind::TimedOut)
        }
    };
    assert!(probe.elapsed() < Duration::from_secs(1), "new connection hung instead of being refused");
    assert!(refused, "a new connection was served during shutdown");
    let t = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        assert!(t.elapsed() < Duration::from_secs(5), "process did not exit after the last connection");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(0));
}

/// As root (the Linux test container): ports are opened as root, then the process runs as
/// `nobody` and still serves. Elsewhere it only checks that --check resolves the user.
#[test]
fn run_user_drops_root_after_binding() {
    let port = free_port();
    let c = write_config(
        "run-user",
        &format!("run: {{ user: nobody }}\nlisten: {{ http: \"127.0.0.1:{port}\" }}\nlog: {{ access: off }}\nsites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n    tls: off\n    health: off\n"),
    );
    let check = Command::new(BIN).arg("-c").arg(&c).arg("--check").output().unwrap();
    assert!(check.status.success(), "{}", String::from_utf8_lossy(&check.stderr));
    let bad = write_config("run-nouser", "run: { user: no-such-user-xyz }\nsites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n");
    let out = Command::new(BIN).arg("-c").arg(&bad).arg("--check").output().unwrap();
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("run.user"));
    if uniproxy_io::effective_uid() != 0 || !cfg!(target_os = "linux") {
        return;
    }
    // Single process: the uid checked below is the serving process's.
    let mut child = Command::new(BIN).arg("-c").arg(&c).args(["--threads", "2", "--no-supervisor"]).stderr(Stdio::piped()).spawn().unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let t = Instant::now();
    let mut s = loop {
        match TcpStream::connect(addr) {
            Ok(s) => break s,
            Err(_) if t.elapsed() < Duration::from_secs(5) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("{e}"),
        }
    };
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).unwrap();
    assert!(buf[..n].starts_with(b"HTTP/1.1 503"), "serves after the drop");
    let status = std::fs::read_to_string(format!("/proc/{}/status", child.id())).unwrap();
    let uid_line = status.lines().find(|l| l.starts_with("Uid:")).unwrap().to_string();
    let _ = child.kill();
    let _ = child.wait();
    assert!(uid_line.split_whitespace().skip(1).all(|u| u == "65534"), "real/effective/saved uid: {uid_line}");
}

#[test]
fn log_targets_are_validated_with_positions() {
    let c = write_config(
        "log-bad-target",
        "log:\n  targets:\n    - \"udp@127.0.0.1:514 local9 info\"\nsites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n",
    );
    let out = Command::new(BIN)
        .arg("-c")
        .arg(&c)
        .arg("--check")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains(":3:7: неверная директива log: unknown log facility 'local9'"),
        "{err}"
    );
}

/// Starts the proxy with `log_block` (YAML, a `log:` entry), makes one request, and returns the
/// first syslog datagram that carries it.
fn syslog_line_for_one_request(name: &str, access: &str) -> String {
    let backend = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf) {
                        if n == 0
                            || s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhi")
                                .is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });
        a
    };
    let syslog = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    syslog
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let syslog_port = syslog.local_addr().unwrap().port();
    let port = free_port();
    let c = write_config(
        name,
        &format!(
            "listen: {{ http: \"127.0.0.1:{port}\" }}\nlog: {{ {access}targets: [\"udp@127.0.0.1:{syslog_port} local0 info\"] }}\nsites:\n  a.test:\n    to: [\"{backend}\"]\n    tls: off\n"
        ),
    );
    let _p = Proc(
        Command::new(BIN)
            .arg("-c")
            .arg(&c)
            .args(["--threads", "2"])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let t = Instant::now();
    let mut s = loop {
        match TcpStream::connect(addr) {
            Ok(s) => break s,
            Err(_) if t.elapsed() < Duration::from_secs(5) => {
                std::thread::sleep(Duration::from_millis(20))
            }
            Err(e) => panic!("proxy never listened: {e}"),
        }
    };
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"GET /hello HTTP/1.1\r\nHost: a.test\r\n\r\n")
        .unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 1024];
    while !got.ends_with(b"hi") {
        let n = s.read(&mut buf).unwrap();
        assert!(n > 0, "closed early: {:?}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&buf[..n]);
    }
    // Take the first datagram that carries the request.
    let mut dgram = [0u8; 2048];
    loop {
        let n = syslog.recv(&mut dgram).expect("no syslog datagram arrived");
        let text = String::from_utf8_lossy(&dgram[..n]).into_owned();
        if text.contains("GET /hello") {
            return text;
        }
    }
}

/// The access line of one request goes to a UDP syslog target as an RFC 3164 message, and
/// the access log on stdout still gets it.
#[test]
fn access_line_reaches_a_udp_syslog_target() {
    let line = syslog_line_for_one_request("syslog-e2e", "");
    // RFC 3164: <PRI>Mmm dd hh:mm:ss HOST TAG[PID]: MSG. local0.info = 134.
    assert!(line.starts_with("<134>"), "{line:?}");
    assert!(line.contains(" uniproxy["), "{line:?}");
    assert!(
        line.contains(" 200 "),
        "status in the access line: {line:?}"
    );
    assert!(
        line.ends_with("\"GET /hello\"\n"),
        "the request is the message: {line:?}"
    );
}

/// `access: off` turns off the stdout copy only; the syslog target still gets every line.
#[test]
fn access_off_still_sends_to_syslog() {
    let line = syslog_line_for_one_request("syslog-off", "access: off, ");
    assert!(
        line.starts_with("<134>") && line.ends_with("\"GET /hello\"\n"),
        "{line:?}"
    );
}


/// Backend answering every request with `body`.
fn fixed_backend(body: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let r = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}", body.len());
                    if s.write_all(r.as_bytes()).is_err() {
                        break;
                    }
                }
            });
        }
    });
    a
}

fn get_body(addr: SocketAddr) -> Option<String> {
    try_body(addr).ok()
}

fn try_body(addr: SocketAddr) -> Result<String, String> {
    let mut s = TcpStream::connect(addr).map_err(|e| format!("connect: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(10))).map_err(|e| e.to_string())?;
    s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").map_err(|e| format!("write: {e}"))?;
    let mut out = Vec::new();
    s.read_to_end(&mut out).map_err(|e| format!("read: {e} after {:?}", String::from_utf8_lossy(&out)))?;
    let text = String::from_utf8_lossy(&out).into_owned();
    if text.starts_with("HTTP/1.1 200") {
        Ok(text.rsplit("\r\n\r\n").next().unwrap_or("").to_string())
    } else {
        Err(format!("response: {text:?}"))
    }
}

/// Starts the master; returns it and a channel of its stderr lines.
fn start_master(c: &std::path::Path, port: u16) -> (std::process::Child, std::sync::mpsc::Receiver<String>) {
    let mut child = Command::new(BIN).arg("-c").arg(c).args(["--threads", "2"]).stderr(Stdio::piped()).spawn().unwrap();
    let err = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::BufRead;
        for l in std::io::BufReader::new(err).lines().map_while(Result::ok) {
            let _ = tx.send(l);
        }
    });
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let t = Instant::now();
    while get_body(addr).is_none() {
        assert!(t.elapsed() < Duration::from_secs(10), "master never served");
        std::thread::sleep(Duration::from_millis(20));
    }
    (child, rx)
}

/// The pid in the first stderr line matching `before <pid> after`.
fn worker_pid(rx: &std::sync::mpsc::Receiver<String>, before: &str, after: &str) -> u32 {
    let t = Instant::now();
    loop {
        let l = rx.recv_timeout(Duration::from_secs(10)).expect("no worker line");
        if let Some(rest) = l.split(before).nth(1)
            && let Some((pid, tail)) = rest.split_once(' ').or(Some((rest, "")))
            && tail.starts_with(after)
            && let Ok(pid) = pid.parse()
        {
            return pid;
        }
        assert!(t.elapsed() < Duration::from_secs(10));
    }
}

/// Kills the master (and so its worker) even when the test fails.
struct Reap(std::process::Child);

impl Drop for Reap {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = Command::new("kill").args(["-TERM", &self.0.id().to_string()]).status();
            let t = Instant::now();
            while matches!(self.0.try_wait(), Ok(None)) && t.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(20));
            }
            let _ = self.0.kill();
        }
    }
}

#[test]
fn a_killed_worker_is_restarted_and_waiting_clients_are_served() {
    let b = fixed_backend("ok");
    let port = free_port();
    let c = write_config("sup-kill", &format!("listen: {{ http: \"127.0.0.1:{port}\" }}\nlog: {{ access: off }}\nsites:\n  a.test:\n    to: [\"{b}\"]\n    tls: off\n    health: off\n"));
    let (master, rx) = start_master(&c, port);
    let mut master = Reap(master);
    let pid = worker_pid(&rx, "running worker ", "");
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    assert!(Command::new("kill").args(["-KILL", &pid.to_string()]).status().unwrap().success());
    // The listening socket stays open in the master: this request waits for the new worker.
    let t = Instant::now();
    assert_eq!(get_body(addr).as_deref(), Some("ok"), "request during the restart failed");
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    let new_pid = worker_pid(&rx, "worker ", "started");
    assert_ne!(new_pid, pid);
    let _ = Command::new("kill").args(["-TERM", &master.0.id().to_string()]).status();
    let st = master.0.wait().unwrap();
    assert_eq!(st.code(), Some(0));
}

/// The words of `sd_notify(3)`: when it serves, that it lives, and when it stops.
#[test]
fn systemd_is_told_what_the_process_does() {
    let b = fixed_backend("ok");
    for one_process in [false, true] {
        let port = free_port();
        let c = write_config(&format!("notify-{one_process}"), &format!("listen: {{ http: \"127.0.0.1:{port}\" }}\nlog: {{ access: off }}\nsites:\n  a.test:\n    to: [\"{b}\"]\n    tls: off\n    health: off\n"));
        // (The path of a socket may not be long.)
        let path = std::env::temp_dir().join(format!("up-notify-{}-{one_process}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let systemd = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
        systemd.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut run = Command::new(BIN);
        run.arg("-c").arg(&c).args(["--threads", "1"]).args(one_process.then_some("--no-supervisor")).stderr(Stdio::null());
        let child = run.env("NOTIFY_SOCKET", &path).env("WATCHDOG_USEC", "600000").env_remove("WATCHDOG_PID").spawn().unwrap();
        let mut process = Reap(child);
        let heard = || {
            let mut buf = [0; 100];
            let n = systemd.recv(&mut buf).expect("a word");
            String::from_utf8(buf[..n].to_vec()).unwrap()
        };
        assert_eq!(heard(), "READY=1");
        assert_eq!(get_body(format!("127.0.0.1:{port}").parse().unwrap()).as_deref(), Some("ok"), "it has said that it serves");
        assert_eq!((heard(), heard()), ("WATCHDOG=1".to_owned(), "WATCHDOG=1".to_owned()));
        let _ = Command::new("kill").args(["-TERM", &process.0.id().to_string()]).status();
        if !one_process {
            while heard() != "STOPPING=1" {}
        }
        assert_eq!(process.0.wait().unwrap().code(), Some(0));
        let _ = std::fs::remove_file(&path);
    }
}

/// What stands in the file at the time takes effect with SIGHUP, and not because the worker has crashed.
#[test]
fn a_crash_does_not_bring_up_a_file_that_somebody_is_writing() {
    let (old, new) = (fixed_backend("old"), fixed_backend("new"));
    let port = free_port();
    let yaml = |b: SocketAddr| format!("listen: {{ http: \"127.0.0.1:{port}\" }}\nlog: {{ access: off }}\nsites:\n  a.test:\n    to: [\"{b}\"]\n    tls: off\n    health: off\n");
    // Longer than a pipe takes at once.
    let long = |b| format!("{}{}", yaml(b), "# a comment of many bytes, as a file with thousands of sites has them\n".repeat(4000));
    let c = write_config("sup-draft", &long(old));
    let (master, rx) = start_master(&c, port);
    let master = Reap(master);
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let mut pid = worker_pid(&rx, "running worker ", "");
    // Half of a line, another good one, and no file at all.
    for draft in [Some("sites:\n  a.te".to_owned()), Some(yaml(new)), None] {
        match &draft {
            Some(text) => std::fs::write(&c, text).unwrap(),
            None => std::fs::remove_file(&c).unwrap(),
        }
        assert!(Command::new("kill").args(["-KILL", &pid.to_string()]).status().unwrap().success());
        assert_eq!(get_body(addr).as_deref(), Some("old"), "{draft:?}");
        pid = worker_pid(&rx, "worker ", "started");
    }
    std::fs::write(&c, yaml(new)).unwrap();
    let _ = Command::new("kill").args(["-HUP", &master.0.id().to_string()]).status();
    let t = Instant::now();
    while get_body(addr).as_deref() != Some("new") {
        assert!(t.elapsed() < Duration::from_secs(10), "the reload did not take effect");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn sighup_reloads_without_failing_a_single_request() {
    let b1 = fixed_backend("one");
    let b2 = fixed_backend("two");
    let port = free_port();
    let yaml = |b: SocketAddr| format!("listen: {{ http: \"127.0.0.1:{port}\" }}\nlog: {{ access: off }}\nsites:\n  a.test:\n    to: [\"{b}\"]\n    tls: off\n    health: off\n");
    let c = write_config("sup-reload", &yaml(b1));
    let (master, _rx) = start_master(&c, port);
    let mut master = Reap(master);
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let load = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let (mut ok, mut failed, mut seen_two) = (0u32, 0u32, false);
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                match try_body(addr) {
                    Ok(b) => {
                        ok += 1;
                        seen_two |= b == "two";
                    }
                    Err(e) => {
                        eprintln!("reload test: request failed: {e}");
                        failed += 1;
                    }
                }
            }
            (ok, failed, seen_two)
        })
    };
    std::thread::sleep(Duration::from_millis(300));
    std::fs::write(&c, yaml(b2)).unwrap();
    assert!(Command::new("kill").args(["-HUP", &master.0.id().to_string()]).status().unwrap().success());
    std::thread::sleep(Duration::from_secs(2));
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let (ok, failed, seen_two) = load.join().unwrap();
    assert!(ok > 50, "too few requests: {ok}");
    assert_eq!(failed, 0, "requests failed during the reload ({ok} ok)");
    assert!(seen_two, "the new configuration never served");
    let _ = Command::new("kill").args(["-TERM", &master.0.id().to_string()]).status();
    assert_eq!(master.0.wait().unwrap().code(), Some(0));
}

/// `run.pidfile`: the master writes its pid when it starts and removes the file when it exits.
#[test]
fn pidfile_holds_the_master_pid_and_is_removed_at_exit() {
    let b = fixed_backend("ok");
    let port = free_port();
    let pid_path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("pidfile-{}.pid", std::process::id()));
    let c = write_config(
        "pidfile",
        &format!(
            "run: {{ pidfile: \"{}\" }}\nlisten: {{ http: \"127.0.0.1:{port}\" }}\nlog: {{ access: off }}\nsites:\n  a.test:\n    to: [\"{b}\"]\n    tls: off\n    health: off\n",
            pid_path.display()
        ),
    );
    let (master, _rx) = start_master(&c, port);
    let mut master = Reap(master);
    let written = std::fs::read_to_string(&pid_path).expect("the pid file exists while serving");
    assert_eq!(written.trim(), master.0.id().to_string());
    assert!(Command::new("kill").args(["-TERM", &master.0.id().to_string()]).status().unwrap().success());
    assert_eq!(master.0.wait().unwrap().code(), Some(0));
    assert!(!pid_path.exists(), "the pid file was left behind");
}

/// `run.hard_stop_after`: a request still in flight at shutdown is cut when the grace period
/// ends, not when the backend would have answered.
#[test]
fn hard_stop_after_cuts_a_long_request() {
    let (got_tx, got_rx) = std::sync::mpsc::channel::<()>();
    // Backend takes the request and never answers.
    let backend = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                let got = got_tx.clone();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    if s.read(&mut buf).unwrap_or(0) > 0 {
                        let _ = got.send(());
                        std::thread::sleep(Duration::from_secs(60));
                    }
                });
            }
        });
        a
    };
    let port = free_port();
    let c = write_config(
        "hard-stop",
        &format!("run: {{ hard_stop_after: 1s }}\nlisten: {{ http: \"127.0.0.1:{port}\" }}\nlog: {{ access: off }}\nsites:\n  a.test:\n    to: [\"{backend}\"]\n    tls: off\n    health: off\n"),
    );
    let mut child = Reap(Command::new(BIN).arg("-c").arg(&c).args(["--threads", "2", "--no-supervisor"]).stderr(Stdio::inherit()).spawn().unwrap());
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let t = Instant::now();
    let mut s = loop {
        match TcpStream::connect(addr) {
            Ok(s) => break s,
            Err(_) if t.elapsed() < Duration::from_secs(5) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("{e}"),
        }
    };
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
    got_rx.recv_timeout(Duration::from_secs(10)).expect("the request never reached the backend");
    let stopped = Instant::now();
    assert!(Command::new("kill").args(["-TERM", &child.0.id().to_string()]).status().unwrap().success());

    // The client sees the connection end (EOF or reset), not a response and not a timeout.
    let mut buf = [0u8; 256];
    match s.read(&mut buf) {
        Ok(0) => {}
        Err(e) if e.kind() != std::io::ErrorKind::WouldBlock && e.kind() != std::io::ErrorKind::TimedOut => {}
        other => panic!("the in-flight request was not cut: {other:?}"),
    }
    let status = loop {
        if let Some(st) = child.0.try_wait().unwrap() {
            break st;
        }
        assert!(stopped.elapsed() < Duration::from_secs(15), "process did not exit after hard_stop_after");
        std::thread::sleep(Duration::from_millis(20));
    };
    let waited = stopped.elapsed();
    assert_eq!(status.code(), Some(0));
    assert!(waited >= Duration::from_millis(900), "exited before the grace period: {waited:?}");
    assert!(waited < Duration::from_secs(10), "grace period not applied: {waited:?}");
}

/// Linux only: `run.cpu_map: auto` pins runtime thread i to the i-th allowed CPU. Read back from
/// `Cpus_allowed_list` of each thread in /proc.
#[cfg(target_os = "linux")]
#[test]
fn cpu_map_auto_pins_each_runtime_thread_to_its_cpu() {
    fn parse_cpu_list(s: &str) -> Vec<usize> {
        s.split(',')
            .flat_map(|part| {
                let (a, b) = part.split_once('-').unwrap_or((part, part));
                a.trim().parse::<usize>().unwrap()..=b.trim().parse::<usize>().unwrap()
            })
            .collect()
    }
    fn cpus_allowed(status: &str) -> Vec<usize> {
        let line = status.lines().find_map(|l| l.strip_prefix("Cpus_allowed_list:")).expect("Cpus_allowed_list");
        parse_cpu_list(line.trim())
    }
    let b = fixed_backend("ok");
    let port = free_port();
    let c = write_config(
        "cpu-map",
        &format!("run: {{ cpu_map: auto }}\nlisten: {{ http: \"127.0.0.1:{port}\" }}\nlog: {{ access: off }}\nsites:\n  a.test:\n    to: [\"{b}\"]\n    tls: off\n    health: off\n"),
    );
    let child = Reap(Command::new(BIN).arg("-c").arg(&c).args(["--threads", "2", "--no-supervisor"]).stderr(Stdio::inherit()).spawn().unwrap());
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let t = Instant::now();
    while get_body(addr).is_none() {
        assert!(t.elapsed() < Duration::from_secs(10), "never served");
        std::thread::sleep(Duration::from_millis(20));
    }
    let pid = child.0.id();
    let process = cpus_allowed(&std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap());
    let mut threads = Vec::new();
    for task in std::fs::read_dir(format!("/proc/{pid}/task")).unwrap() {
        let dir = task.unwrap().path();
        let comm = std::fs::read_to_string(dir.join("comm")).unwrap();
        let Some(index) = comm.trim().strip_prefix("uniproxy-").and_then(|n| n.parse::<usize>().ok()) else {
            continue;
        };
        threads.push((index, cpus_allowed(&std::fs::read_to_string(dir.join("status")).unwrap())));
    }
    assert_eq!(threads.len(), 2, "runtime threads: {threads:?}");
    for (index, cpus) in threads {
        assert_eq!(cpus, vec![process[index % process.len()]], "runtime thread {index}");
    }
}

// ---------------------------------------------------------------- listener socket options

/// Backend answering every request with the value of its `X-Forwarded-For` header as body.
fn xff_backend() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(n) if n > 0 => req.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
                let text = String::from_utf8_lossy(&req).into_owned();
                let mut xff = String::new();
                for line in text.lines() {
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("x-forwarded-for")
                    {
                        xff = v.trim().to_string();
                    }
                }
                let _ = s.write_all(
                    format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{xff}", xff.len())
                        .as_bytes(),
                );
            });
        }
    });
    a
}

/// Sends `prefix` then a GET for `a.test` and returns everything the server wrote back.
fn raw_exchange(addr: SocketAddr, prefix: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(prefix).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn wait_listening(addr: SocketAddr) {
    let t = Instant::now();
    while TcpStream::connect(addr).is_err() {
        assert!(t.elapsed() < Duration::from_secs(5), "listener never came up on {addr}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn http_listener_object_form_serves_with_socket_options() {
    let backend = fixed_backend("hi");
    let port = free_port();
    let c = write_config(
        "listen-obj",
        &format!(
            "listen:\n  http:\n    address: \"127.0.0.1:{port}\"\n    backlog: 64\n    \
             keepalive: {{idle: 30s, interval: 10s, count: 3}}\n\
             log: {{ access: off }}\nsites:\n  a.test:\n    to: [\"{backend}\"]\n    tls: off\n"
        ),
    );
    let _p = Proc(Command::new(BIN).arg("-c").arg(&c).args(["--threads", "2"]).stderr(Stdio::inherit()).spawn().unwrap());
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    wait_listening(addr);
    assert_eq!(try_body(addr).unwrap(), "hi");
}

#[test]
fn tcp_listener_object_form_proxies_with_server_options() {
    let backend = echo_backend();
    let port = free_port();
    let c = write_config(
        "tcp-obj",
        &format!(
            "tcp:\n  - listen:\n      address: \"127.0.0.1:{port}\"\n      backlog: 64\n      \
             keepalive: true\n    server_socket: {{keepalive: {{idle: 60s}}, nolinger: true, source: 127.0.0.1}}\n    \
             to: [\"{backend}\"]\n"
        ),
    );
    let _p = Proc(Command::new(BIN).arg("-c").arg(&c).args(["--threads", "2"]).stderr(Stdio::inherit()).spawn().unwrap());
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    wait_listening(addr);
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"socket options").unwrap();
    let mut got = [0u8; 14];
    s.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"socket options");
}

#[test]
fn an_option_the_system_refuses_fails_startup_with_its_name() {
    // A device that does not exist: Linux refuses SO_BINDTODEVICE, macOS has no such option.
    let port = free_port();
    let c = write_config(
        "refused-opt",
        &format!(
            "listen:\n  http:\n    address: \"127.0.0.1:{port}\"\n    interface: nosuchdev0\n\
             log: {{ access: off }}\nsites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n    tls: off\n"
        ),
    );
    let out = Command::new(BIN).arg("-c").arg(&c).args(["--threads", "2"]).output().unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("cannot listen on"), "{err}");
    assert!(err.contains("127.0.0.1"), "{err}");
}

#[test]
fn accept_proxy_takes_the_client_address_from_the_header() {
    let backend = xff_backend();
    let port = free_port();
    let c = write_config(
        "accept-proxy",
        &format!(
            "listen:\n  http:\n    address: \"127.0.0.1:{port}\"\n    proxy_protocol: accept\n\
             log: {{ access: off }}\nsites:\n  a.test:\n    to: [\"{backend}\"]\n    tls: off\n"
        ),
    );
    let _p = Proc(Command::new(BIN).arg("-c").arg(&c).args(["--threads", "2"]).stderr(Stdio::inherit()).spawn().unwrap());
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    wait_listening(addr);
    let text = raw_exchange(addr, b"PROXY TCP4 203.0.113.7 127.0.0.1 40000 80\r\n");
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.ends_with("\r\n\r\n203.0.113.7"), "{text}");
}

/// Whoever reaches the port could say that he is anybody: only the proxies that are named may say so.
#[test]
fn a_proxy_header_counts_only_from_those_that_are_named() {
    let backend = xff_backend();
    for (from, taken) in [("127.0.0.0/8", true), ("10.0.0.0/8", false)] {
        let (port, tcp) = (free_port(), free_port());
        let c = write_config(
            "accept-proxy-from",
            &format!(
                "listen:\n  http: {{ address: \"127.0.0.1:{port}\", proxy_protocol: {{ from: [{from}] }} }}\n\
                 log: {{ access: off }}\nsites:\n  a.test:\n    to: [\"{backend}\"]\n    tls: off\n\
                 tcp:\n  - listen: \"127.0.0.1:{tcp}\"\n    accept_proxy: {{ from: [{from}] }}\n    to: \"{backend}\"\n"
            ),
        );
        let _p = Proc(Command::new(BIN).arg("-c").arg(&c).args(["--threads", "2"]).stderr(Stdio::inherit()).spawn().unwrap());
        for port in [port, tcp] {
            let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            wait_listening(addr);
            let text = raw_exchange(addr, b"PROXY TCP4 203.0.113.7 127.0.0.1 40000 80\r\n");
            assert_eq!(text.starts_with("HTTP/1.1 200"), taken, "{from} {port}: {text}");
        }
    }
}

#[test]
fn accept_proxy_refuses_a_client_without_the_header() {
    let backend = xff_backend();
    let port = free_port();
    let c = write_config(
        "accept-proxy-required",
        &format!(
            "listen:\n  http:\n    address: \"127.0.0.1:{port}\"\n    proxy_protocol: accept\n\
             log: {{ access: off }}\nsites:\n  a.test:\n    to: [\"{backend}\"]\n    tls: off\n"
        ),
    );
    let _p = Proc(Command::new(BIN).arg("-c").arg(&c).args(["--threads", "2"]).stderr(Stdio::inherit()).spawn().unwrap());
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    wait_listening(addr);
    let text = raw_exchange(addr, b"");
    assert!(!text.contains("200 OK"), "{text}");
}

#[test]
fn without_accept_proxy_the_socket_peer_is_the_client() {
    let backend = xff_backend();
    let port = free_port();
    let c = write_config(
        "no-accept-proxy",
        &format!(
            "listen:\n  http:\n    address: \"127.0.0.1:{port}\"\n    backlog: 128\n\
             log: {{ access: off }}\nsites:\n  a.test:\n    to: [\"{backend}\"]\n    tls: off\n"
        ),
    );
    let _p = Proc(Command::new(BIN).arg("-c").arg(&c).args(["--threads", "2"]).stderr(Stdio::inherit()).spawn().unwrap());
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    wait_listening(addr);
    assert_eq!(try_body(addr).unwrap(), "127.0.0.1");
}

#[test]
fn to_proxies_every_host_over_ipv4_and_ipv6_without_a_file() {
    let b = fixed_backend("quick");
    let port = free_port();
    let child = Command::new(BIN)
        .args(["--to", &b.to_string(), "--listen", &format!(":{port}"), "--threads", "2"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _p = Proc(child);
    let get = |ip: &str, host: &str| {
        let mut s = TcpStream::connect(format!("{ip}:{port}")).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).ok()?;
        let mut out = String::new();
        s.read_to_string(&mut out).ok()?;
        Some(out)
    };
    let t = Instant::now();
    while get("127.0.0.1", "a.test").is_none() {
        assert!(t.elapsed() < Duration::from_secs(10), "never served");
        std::thread::sleep(Duration::from_millis(20));
    }
    for (ip, host) in [("127.0.0.1", "anything.example"), ("[::1]", "a.test"), ("127.0.0.1", "[::1]:80")] {
        let r = get(ip, host).unwrap_or_default();
        assert!(r.starts_with("HTTP/1.1 200") && r.ends_with("quick"), "{ip} {host}: {r}");
    }
}

#[test]
fn help_and_version_succeed_and_mistakes_do_not() {
    let run = |args: &[&str]| Command::new(BIN).args(args).current_dir(env!("CARGO_TARGET_TMPDIR")).output().unwrap();
    let help = run(&["--help"]);
    assert!(help.status.success() && String::from_utf8_lossy(&help.stdout).contains("--check"));
    let version = run(&["--version"]);
    assert!(version.status.success() && String::from_utf8_lossy(&version.stdout).starts_with("uniproxy "));
    let wrong = run(&["--bogus"]);
    assert_eq!(wrong.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("--help"));
}

#[test]
fn a_busy_port_is_explained() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap();
    let out = Command::new(BIN).args(["--to", "127.0.0.1:9", "--listen", &addr.to_string()]).output().unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(err.contains(&format!("cannot listen on {addr}")) && err.contains("already listens there"), "{err}");
}

#[test]
fn a_supervised_worker_knows_its_master_and_its_own_identifier() {
    let b = fixed_backend("ok");
    let port = free_port();
    let c = write_config(
        "sup-ids",
        &format!("listen: {{ http: \"127.0.0.1:{port}\" }}\nlog: {{ access: stderr, format: \"LINE %[master_id] %[worker_id]\" }}\nsites:\n  a.test:\n    to: [\"{b}\"]\n    tls: off\n    health: off\n"),
    );
    let (master, rx) = start_master(&c, port);
    let mut master = Reap(master);
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    assert_eq!(get_body(addr).as_deref(), Some("ok"));
    let t = Instant::now();
    let line = loop {
        let l = rx.recv_timeout(Duration::from_secs(10)).expect("no access line");
        if l.starts_with("LINE ") {
            break l;
        }
        assert!(t.elapsed() < Duration::from_secs(10));
    };
    // Both are UUIDs (version 7), and they differ: the master is not the worker.
    let words: Vec<&str> = line.split(' ').collect();
    let [_, master_id, worker_id] = words[..] else { panic!("{line:?}") };
    for id in [master_id, worker_id] {
        assert_eq!(id.len(), 36, "{line:?}");
        assert_eq!(id.as_bytes()[14], b'7', "{line:?}");
    }
    assert_ne!(master_id, worker_id);
    let _ = Command::new("kill").args(["-TERM", &master.0.id().to_string()]).status();
    let _ = master.0.wait();
}
