use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_uniproxy");

fn write_config(name: &str, text: &str) -> PathBuf {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}.yaml", std::process::id()));
    std::fs::write(&p, text).unwrap();
    p
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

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

struct Proc(Child);
impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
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

#[test]
fn unresolvable_backend_fails_startup_with_name() {
    let port = free_port();
    let c = write_config("unres", &format!("tcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: [no-such-host.invalid:80]\n"));
    let out = Command::new(BIN).arg("-c").arg(&c).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("no-such-host.invalid"));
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
    // Backend that answers after 500 ms.
    let backend = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    if s.read(&mut buf).unwrap_or(0) > 0 {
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
    std::thread::sleep(Duration::from_millis(150)); // request is now in flight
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
    let mut child = Command::new(BIN).arg("-c").arg(&c).args(["--threads", "2"]).stderr(Stdio::piped()).spawn().unwrap();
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
