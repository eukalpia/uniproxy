//! End-to-end test: real `haproxy.cfg` + SPOE config file converted via `uniproxy-import`
//! and executed by the live `uniproxy` binary against a real SPOP socket agent and HTTP backend.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::support::{free_port, start};
use uniproxy_spoe::agent::{
    Action, AgentHello, Data, FrameDecoder, FrameType, Scope, StatusCode, Version, ack_frame,
    agent_disconnect_frame, agent_hello_frame, decode_haproxy_hello, decode_notify,
};

fn start_http_backend() -> (SocketAddr, Arc<AtomicBool>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    l.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_t = Arc::clone(&stop);
    std::thread::spawn(move || {
        while !stop_t.load(Ordering::Acquire) {
            match l.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = s.read(&mut buf) {
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let score = req
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("x-score").then(|| v.trim().to_string())
                            })
                            .unwrap_or_default();
                        let body = format!("ok;score={score}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });
    (addr, stop)
}

fn start_spop_agent() -> (SocketAddr, Arc<AtomicBool>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    l.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_t = Arc::clone(&stop);
    std::thread::spawn(move || {
        while !stop_t.load(Ordering::Acquire) {
            match l.accept() {
                Ok((mut s, _)) => {
                    let stop_c = Arc::clone(&stop_t);
                    std::thread::spawn(move || {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_millis(50)));
                        let mut dec = FrameDecoder::new(16_380);
                        let mut buf = [0u8; 4096];
                        while !stop_c.load(Ordering::Acquire) {
                            match s.read(&mut buf) {
                                Ok(0) => return,
                                Ok(n) => {
                                    dec.push(&buf[..n]);
                                    while let Ok(Some(frame)) = dec.next_frame() {
                                        match frame.kind() {
                                            Some(FrameType::HaproxyHello) => {
                                                let Ok(hello) = decode_haproxy_hello(&frame.payload) else {
                                                    return;
                                                };
                                                let max_fs = hello.max_frame_size.min(16_380);
                                                dec.set_max_frame_size(max_fs);
                                                let caps = if hello.capabilities.iter().any(|c| c == "pipelining") {
                                                    vec!["pipelining".to_string()]
                                                } else {
                                                    Vec::new()
                                                };
                                                let out = agent_hello_frame(&AgentHello {
                                                    version: Version { major: 2, minor: 0 },
                                                    max_frame_size: max_fs,
                                                    capabilities: caps,
                                                })
                                                .unwrap();
                                                if s.write_all(&out).is_err() {
                                                    return;
                                                }
                                                if hello.healthcheck {
                                                    return;
                                                }
                                            }
                                            Some(FrameType::Notify) => {
                                                let Ok(msgs) = decode_notify(&frame.payload) else { return };
                                                let mut score = 10;
                                                for m in &msgs {
                                                    if let Some(arg) = m.args.iter().find(|a| a.name == "path")
                                                        && let Data::String(bytes) = &arg.value
                                                        && bytes.starts_with(b"/attack")
                                                    {
                                                        score = 95;
                                                    }
                                                }
                                                let out = ack_frame(
                                                    frame.stream_id,
                                                    frame.frame_id,
                                                    &[Action::SetVar {
                                                        scope: Scope::Txn,
                                                        name: "score".into(),
                                                        value: Data::Int32(score),
                                                    }],
                                                )
                                                .unwrap();
                                                if s.write_all(&out).is_err() {
                                                    return;
                                                }
                                            }
                                            Some(FrameType::HaproxyDisconnect) => {
                                                let _ = s.write_all(
                                                    &agent_disconnect_frame(StatusCode::NORMAL, "bye").unwrap(),
                                                );
                                                return;
                                            }
                                            _ => return,
                                        }
                                    }
                                }
                                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
                                Err(_) => return,
                            }
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });
    (addr, stop)
}

fn http_get(port: u16, path: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

#[test]
fn imported_haproxy_spoe_config_runs_in_live_uniproxy_binary() {
    let (backend_addr, stop_be) = start_http_backend();
    let (agent_addr, stop_ag) = start_spop_agent();
    let http_port = free_port();

    let dir = std::env::temp_dir().join(format!("uniproxy-live-spoe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    std::fs::write(
        dir.join("spoe-waf.conf"),
        "\
[waf]
spoe-agent waf-agent
    messages check-request
    option var-prefix waf
    timeout processing 1s
    use-backend waf-agents

spoe-message check-request
    args ip=src path=path
    event on-frontend-http-request
",
    )
    .unwrap();

    let haproxy = format!(
        "\
frontend www
    mode http
    bind 127.0.0.1:{http_port}
    filter spoe engine waf config spoe-waf.conf
    http-request deny deny_status 403 if {{ var(txn.waf.score) -m int gt 50 }}
    http-request set-header X-Score %[var(txn.waf.score)]
    default_backend app

backend app
    mode http
    server app1 {backend_addr}

backend waf-agents
    mode spop
    option spop-check
    server a1 {agent_addr} check inter 500ms rise 1 fall 2
"
    );

    let conv = uniproxy_import::convert(&haproxy, "haproxy.cfg", Some(&dir));
    let yaml = conv
        .yaml
        .unwrap_or_else(|| panic!("import failed: {:?}", conv.diagnostics));
    let cfg_path = dir.join("uniproxy.yaml");
    std::fs::write(&cfg_path, &yaml).unwrap();

    let _running = start(&cfg_path);

    // Wait briefly until the listener accepts our first HTTP request.
    let mut ok_resp = String::new();
    for _ in 0..100 {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", http_port)) {
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let _ = s.write_all(b"GET /ok HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n");
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            if !out.is_empty() {
                ok_resp = out;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "allowed response: {ok_resp}");
    assert!(ok_resp.ends_with("ok;score=10"), "score header not seen by backend: {ok_resp}");

    let blocked = http_get(http_port, "/attack");
    assert!(blocked.starts_with("HTTP/1.1 403"), "blocked response: {blocked}");

    stop_be.store(true, Ordering::Release);
    stop_ag.store(true, Ordering::Release);
    drop(_running);
    let _ = std::fs::remove_dir_all(&dir);
}
