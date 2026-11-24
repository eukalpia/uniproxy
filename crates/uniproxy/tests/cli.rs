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
