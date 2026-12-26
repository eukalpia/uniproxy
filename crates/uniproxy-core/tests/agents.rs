//! Integration tests for `uniproxy_core::agents` using a real socket-based SPOP test agent
//! built on `uniproxy_spoe::agent`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use uniproxy_addr::UnixAddr;
use uniproxy_config::model::{Address, SpoeHealth};
use uniproxy_core::agents::{
    AgentSet, CallKind, ERR_RESOURCE, ERR_TIMEOUT, ERR_TOO_BIG, EngineConfig, EngineHandle,
    spop_error,
};
use uniproxy_core::health::protocols::{self, Protocol};
use uniproxy_rt as rt;
use uniproxy_spoe::agent::{
    Action, AgentHello, Arg, Data, FrameDecoder, FrameType, Message, Scope, StatusCode, Version,
    ack_frame, agent_disconnect_frame, agent_hello_frame, decode_haproxy_hello, decode_notify,
};

#[derive(Clone)]
enum AgentBehavior {
    /// Normal pipelining agent: echoes a score variable and counts frames.
    Normal {
        pipelining: bool,
        delay: Duration,
        max_frame_size: u32,
        score: i32,
    },
    /// Accepts TCP and finishes HELLO, then never answers NOTIFY.
    SilentAfterHello,
    /// Accepts TCP and never sends AGENT-HELLO.
    SilentOnHello,
    /// Completes HELLO, reads first NOTIFY, then drops the socket without answering.
    DieMidFlight { die_count: Arc<AtomicUsize> },
    /// Completes HELLO, then sends invalid SPOP bytes on first NOTIFY.
    SendGarbage,
    /// Sends the same ACK twice for every NOTIFY.
    AnswerTwice,
    /// Answers the first NOTIFY slowly (after timeout), then answers subsequent ones quickly.
    LateFirstThenFast {
        slow_delay: Duration,
        seen: Arc<AtomicUsize>,
    },
    /// Healthcheck toggle: accepts or disconnects with error on healthcheck HELLO.
    HealthToggle { healthy: Arc<AtomicBool> },
}

struct TestAgent {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    connections: Arc<AtomicUsize>,
    notifies: Arc<AtomicUsize>,
    healthchecks: Arc<AtomicUsize>,
    disconnects_received: Arc<AtomicUsize>,
    join: Option<thread::JoinHandle<()>>,
}

impl TestAgent {
    fn start(behavior: AgentBehavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test agent");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let connections = Arc::new(AtomicUsize::new(0));
        let notifies = Arc::new(AtomicUsize::new(0));
        let healthchecks = Arc::new(AtomicUsize::new(0));
        let disconnects_received = Arc::new(AtomicUsize::new(0));

        let (s, c, n, h, d) = (
            Arc::clone(&stop),
            Arc::clone(&connections),
            Arc::clone(&notifies),
            Arc::clone(&healthchecks),
            Arc::clone(&disconnects_received),
        );
        let join = thread::spawn(move || {
            while !s.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        c.fetch_add(1, Ordering::Relaxed);
                        let (behavior, s, n, h, d) = (
                            behavior.clone(),
                            Arc::clone(&s),
                            Arc::clone(&n),
                            Arc::clone(&h),
                            Arc::clone(&d),
                        );
                        thread::spawn(move || handle_agent_conn(stream, behavior, s, n, h, d));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            connections,
            notifies,
            healthchecks,
            disconnects_received,
            join: Some(join),
        }
    }
}

impl Drop for TestAgent {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn handle_agent_conn(
    mut stream: TcpStream,
    behavior: AgentBehavior,
    stop: Arc<AtomicBool>,
    notifies: Arc<AtomicUsize>,
    healthchecks: Arc<AtomicUsize>,
    disconnects_received: Arc<AtomicUsize>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
    let mut decoder = FrameDecoder::new(16 * 1024 * 1024);
    let mut buf = [0u8; 8192];
    while !stop.load(Ordering::Acquire) {
        let read = match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                continue;
            }
            Err(_) => break,
        };
        decoder.push(&buf[..read]);
        while let Ok(Some(frame)) = decoder.next_frame() {
            match frame.kind() {
                Some(FrameType::HaproxyHello) => {
                    let Ok(hello) = decode_haproxy_hello(&frame.payload) else {
                        return;
                    };
                    if hello.healthcheck {
                        healthchecks.fetch_add(1, Ordering::Relaxed);
                        if let AgentBehavior::HealthToggle { ref healthy } = behavior
                            && !healthy.load(Ordering::Acquire)
                        {
                            let disc = agent_disconnect_frame(StatusCode::UNKNOWN, "unhealthy").unwrap();
                            let _ = stream.write_all(&disc);
                            return;
                        }
                        let reply = agent_hello_frame(&AgentHello {
                            version: Version { major: 2, minor: 0 },
                            max_frame_size: hello.max_frame_size,
                            capabilities: Vec::new(),
                        })
                        .unwrap();
                        let _ = stream.write_all(&reply);
                        return;
                    }
                    if matches!(behavior, AgentBehavior::SilentOnHello) {
                        while !stop.load(Ordering::Acquire) {
                            thread::sleep(Duration::from_millis(10));
                        }
                        return;
                    }
                    let (pipelining, max_frame_size) = match &behavior {
                        AgentBehavior::Normal { pipelining, max_frame_size, .. } => {
                            (*pipelining, hello.max_frame_size.min(*max_frame_size))
                        }
                        _ => (true, hello.max_frame_size),
                    };
                    let caps = if pipelining {
                        vec!["pipelining".to_string()]
                    } else {
                        Vec::new()
                    };
                    let reply = agent_hello_frame(&AgentHello {
                        version: Version { major: 2, minor: 0 },
                        max_frame_size,
                        capabilities: caps,
                    })
                    .unwrap();
                    if stream.write_all(&reply).is_err() {
                        return;
                    }
                }
                Some(FrameType::Notify) => {
                    notifies.fetch_add(1, Ordering::Relaxed);
                    let msgs = decode_notify(&frame.payload).unwrap_or_default();
                    let sid = frame.stream_id;
                    let fid = frame.frame_id;
                    match &behavior {
                        AgentBehavior::SilentAfterHello => {
                            // Never reply.
                        }
                        AgentBehavior::SilentOnHello => return,
                        AgentBehavior::DieMidFlight { die_count } => {
                            if die_count.fetch_sub(1, Ordering::AcqRel) > 0 {
                                return; // drop socket abruptly
                            }
                            let ack = ack_frame(
                                sid,
                                fid,
                                &[Action::SetVar {
                                    scope: Scope::Txn,
                                    name: "ok".into(),
                                    value: Data::Int32(1),
                                }],
                            )
                            .unwrap();
                            let _ = stream.write_all(&ack);
                        }
                        AgentBehavior::SendGarbage => {
                            // Reserved frame type / malformed frame length body -> invalid frame.
                            let _ = stream.write_all(&[0, 0, 0, 6, 99, 0, 0, 0, 0, 0]);
                            let _ = stream.write_all(&[0, 0, 0, 2, 103, 0]);
                            return;
                        }
                        AgentBehavior::AnswerTwice => {
                            let ack = ack_frame(
                                sid,
                                fid,
                                &[Action::SetVar {
                                    scope: Scope::Txn,
                                    name: "v".into(),
                                    value: Data::Int32(77),
                                }],
                            )
                            .unwrap();
                            let _ = stream.write_all(&ack);
                            let _ = stream.write_all(&ack);
                        }
                        AgentBehavior::LateFirstThenFast { slow_delay, seen } => {
                            let n = seen.fetch_add(1, Ordering::AcqRel);
                            let val = if n == 0 {
                                thread::sleep(*slow_delay);
                                111
                            } else {
                                222
                            };
                            let ack = ack_frame(
                                sid,
                                fid,
                                &[Action::SetVar {
                                    scope: Scope::Txn,
                                    name: "seq".into(),
                                    value: Data::Int32(val),
                                }],
                            )
                            .unwrap();
                            if stream.write_all(&ack).is_err() {
                                return;
                            }
                        }
                        AgentBehavior::HealthToggle { .. } => {
                            let ack = ack_frame(
                                sid,
                                fid,
                                &[Action::SetVar {
                                    scope: Scope::Txn,
                                    name: "alive".into(),
                                    value: Data::Bool(true),
                                }],
                            )
                            .unwrap();
                            if stream.write_all(&ack).is_err() {
                                return;
                            }
                        }
                        AgentBehavior::Normal { delay, score, .. } => {
                            if !delay.is_zero() {
                                thread::sleep(*delay);
                            }
                            let mut actions = vec![Action::SetVar {
                                scope: Scope::Txn,
                                name: "score".into(),
                                value: Data::Int32(*score),
                            }];
                            if let Some(first) = msgs.first()
                                && let Some(arg) = first.args.first()
                            {
                                actions.push(Action::SetVar {
                                    scope: Scope::Txn,
                                    name: "echo".into(),
                                    value: arg.value.clone(),
                                });
                            }
                            let ack = ack_frame(sid, fid, &actions).unwrap();
                            if stream.write_all(&ack).is_err() {
                                return;
                            }
                        }
                    }
                }
                Some(FrameType::HaproxyDisconnect) => {
                    disconnects_received.fetch_add(1, Ordering::Relaxed);
                    let reply = agent_disconnect_frame(StatusCode::NORMAL, "bye").unwrap();
                    let _ = stream.write_all(&reply);
                    return;
                }
                _ => {}
            }
        }
    }
}

fn base_config(name: &str, addrs: Vec<Address>) -> EngineConfig {
    EngineConfig {
        name: name.into(),
        servers: addrs,
        hello_timeout: Duration::from_secs(2),
        idle_timeout: Duration::from_secs(30),
        processing_timeout: Duration::from_secs(2),
        max_frame_size: 16_380,
        max_waiting_frames: 20,
        pipelining: true,
        max_pending: 16_384,
        max_conns_per_server: 8,
        health: None,
        dontlog_normal: false,
        log: None,
    }
}

fn sample_msg(text: &str) -> Vec<Message> {
    vec![Message {
        name: "check".into(),
        args: vec![Arg {
            name: "v".into(),
            value: Data::String(text.as_bytes().to_vec()),
        }],
    }]
}

#[test]
fn normal_agent_reuses_connection_and_returns_actions() {
    let agent = TestAgent::start(AgentBehavior::Normal {
        pipelining: true,
        delay: Duration::ZERO,
        max_frame_size: 16_380,
        score: 42,
    });
    let set = AgentSet::start(vec![base_config("waf", vec![Address::Ip(agent.addr)])]).unwrap();
    rt::block_on(async {
        for i in 0..10 {
            let ans = set
                .ask("waf", CallKind::Event("on-frontend-http-request".into()), sample_msg(&format!("req-{i}")))
                .await;
            let actions = ans.outcome.expect("agent should succeed");
            assert_eq!(actions.len(), 2);
            assert_eq!(
                actions[0],
                Action::SetVar {
                    scope: Scope::Txn,
                    name: "score".into(),
                    value: Data::Int32(42),
                }
            );
            assert_eq!(
                actions[1],
                Action::SetVar {
                    scope: Scope::Txn,
                    name: "echo".into(),
                    value: Data::String(format!("req-{i}").into_bytes()),
                }
            );
        }
    });
    assert_eq!(agent.connections.load(Ordering::Relaxed), 1, "sequential calls must reuse one connection");
    assert_eq!(agent.notifies.load(Ordering::Relaxed), 10);
    set.stop();
}

#[test]
fn unix_socket_agent_works() {
    let dir = std::env::temp_dir().join(format!("uniproxy-spoe-unix-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock_path = dir.join("agent.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let s = Arc::clone(&stop);
    let join = thread::spawn(move || {
        while !s.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
                    let mut dec = FrameDecoder::new(16_384);
                    let mut buf = [0u8; 4096];
                    while !s.load(Ordering::Acquire) {
                        let n = match stream.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => n,
                            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
                            Err(_) => break,
                        };
                        dec.push(&buf[..n]);
                        while let Ok(Some(frame)) = dec.next_frame() {
                            match frame.kind() {
                                Some(FrameType::HaproxyHello) => {
                                    let h = decode_haproxy_hello(&frame.payload).unwrap();
                                    let reply = agent_hello_frame(&AgentHello {
                                        version: Version { major: 2, minor: 0 },
                                        max_frame_size: h.max_frame_size,
                                        capabilities: vec!["pipelining".into()],
                                    })
                                    .unwrap();
                                    let _ = stream.write_all(&reply);
                                }
                                Some(FrameType::Notify) => {
                                    let ack = ack_frame(
                                        frame.stream_id,
                                        frame.frame_id,
                                        &[Action::SetVar {
                                            scope: Scope::Txn,
                                            name: "via".into(),
                                            value: Data::String(b"unix".to_vec()),
                                        }],
                                    )
                                    .unwrap();
                                    let _ = stream.write_all(&ack);
                                }
                                _ => {}
                            }
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(2)),
                Err(_) => break,
            }
        }
    });

    let unix = UnixAddr::parse(&format!("unix:{}", sock_path.display())).unwrap().unwrap();
    let engine = EngineHandle::start(base_config("unix_agent", vec![Address::Unix(unix)])).unwrap();
    rt::block_on(async {
        let ans = engine.ask(CallKind::Group("g".into()), sample_msg("hi")).await;
        assert_eq!(
            ans.outcome,
            Ok(vec![Action::SetVar {
                scope: Scope::Txn,
                name: "via".into(),
                value: Data::String(b"unix".to_vec()),
            }])
        );
    });
    engine.stop();
    stop.store(true, Ordering::Release);
    let _ = join.join();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn slow_and_silent_agents_never_exceed_processing_timeout() {
    let silent = TestAgent::start(AgentBehavior::SilentAfterHello);
    let mut cfg = base_config("silent", vec![Address::Ip(silent.addr)]);
    cfg.processing_timeout = Duration::from_millis(60);
    let engine = EngineHandle::start(cfg).unwrap();
    rt::block_on(async {
        let started = Instant::now();
        let ans = engine.ask(CallKind::Event("e".into()), sample_msg("x")).await;
        let elapsed = started.elapsed();
        assert_eq!(ans.outcome, Err(ERR_TIMEOUT));
        assert!(elapsed < Duration::from_millis(300), "must bound wait by processing timeout, took {elapsed:?}");
    });
    engine.stop();

    // Silent on HELLO (never sends AGENT-HELLO): bounded by processing timeout and hello timeout.
    let silent_hello = TestAgent::start(AgentBehavior::SilentOnHello);
    let mut cfg = base_config("silent_hello", vec![Address::Ip(silent_hello.addr)]);
    cfg.hello_timeout = Duration::from_millis(50);
    cfg.processing_timeout = Duration::from_millis(90);
    let engine = EngineHandle::start(cfg).unwrap();
    rt::block_on(async {
        let started = Instant::now();
        let ans = engine.ask(CallKind::Event("e".into()), sample_msg("x")).await;
        let elapsed = started.elapsed();
        assert_eq!(ans.outcome, Err(ERR_TIMEOUT));
        assert!(elapsed < Duration::from_millis(350), "took {elapsed:?}");
    });
    engine.stop();
}

#[test]
fn dead_at_start_fails_fast_and_recovers_after_backoff() {
    // Bind and immediately drop to pick an unused port.
    let closed_addr = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let mut cfg = base_config("dead", vec![Address::Ip(closed_addr)]);
    cfg.processing_timeout = Duration::from_secs(2);
    let engine = EngineHandle::start(cfg).unwrap();
    rt::block_on(async {
        let started = Instant::now();
        let ans = engine.ask(CallKind::Event("e".into()), sample_msg("x")).await;
        assert_eq!(ans.outcome, Err(spop_error(StatusCode::IO)));
        assert!(started.elapsed() < Duration::from_millis(500), "dead server must fail fast, not wait 2s");
    });
    engine.stop();
}

#[test]
fn dies_in_middle_fails_in_flight_then_reconnects() {
    let die_count = Arc::new(AtomicUsize::new(1));
    let agent = TestAgent::start(AgentBehavior::DieMidFlight {
        die_count: Arc::clone(&die_count),
    });
    let mut cfg = base_config("flaky", vec![Address::Ip(agent.addr)]);
    cfg.processing_timeout = Duration::from_millis(500);
    let engine = EngineHandle::start(cfg).unwrap();
    rt::block_on(async {
        let first = engine.ask(CallKind::Event("e".into()), sample_msg("1")).await;
        assert_eq!(first.outcome, Err(spop_error(StatusCode::IO)));
        // Backoff is 50ms; the next call waits out backoff and reconnects cleanly.
        let second = engine.ask(CallKind::Event("e".into()), sample_msg("2")).await;
        assert_eq!(
            second.outcome,
            Ok(vec![Action::SetVar {
                scope: Scope::Txn,
                name: "ok".into(),
                value: Data::Int32(1),
            }])
        );
    });
    assert!(agent.connections.load(Ordering::Relaxed) >= 2);
    engine.stop();
}

#[test]
fn garbage_from_agent_triggers_protocol_error_and_disconnect() {
    let agent = TestAgent::start(AgentBehavior::SendGarbage);
    let mut cfg = base_config("bad", vec![Address::Ip(agent.addr)]);
    cfg.processing_timeout = Duration::from_millis(500);
    let engine = EngineHandle::start(cfg).unwrap();
    rt::block_on(async {
        let ans = engine.ask(CallKind::Event("e".into()), sample_msg("x")).await;
        match ans.outcome {
            Err(code) => assert!(code >= 256, "expected SPOP protocol error 256+N, got {code}"),
            Ok(a) => panic!("garbage must not succeed: {a:?}"),
        }
    });
    engine.stop();
}

#[test]
fn duplicate_ack_and_late_ack_after_timeout_are_dropped_cleanly() {
    // 1. Agent answers twice: first answer succeeds, duplicate is dropped as stray, next works.
    let dup = TestAgent::start(AgentBehavior::AnswerTwice);
    let engine = EngineHandle::start(base_config("dup", vec![Address::Ip(dup.addr)])).unwrap();
    rt::block_on(async {
        for _ in 0..3 {
            let ans = engine.ask(CallKind::Event("e".into()), sample_msg("x")).await;
            assert_eq!(
                ans.outcome,
                Ok(vec![Action::SetVar {
                    scope: Scope::Txn,
                    name: "v".into(),
                    value: Data::Int32(77),
                }])
            );
        }
    });
    assert_eq!(dup.connections.load(Ordering::Relaxed), 1);
    engine.stop();

    // 2. Agent answers question 1 AFTER processing timeout; question 2 gets its own ACK cleanly.
    let late = TestAgent::start(AgentBehavior::LateFirstThenFast {
        slow_delay: Duration::from_millis(400),
        seen: Arc::new(AtomicUsize::new(0)),
    });
    let mut cfg = base_config("late", vec![Address::Ip(late.addr)]);
    // (Enough for the second answer on a busy machine as well.)
    cfg.processing_timeout = Duration::from_millis(250);
    let engine = EngineHandle::start(cfg).unwrap();
    rt::block_on(async {
        let q1 = engine.ask(CallKind::Event("e".into()), sample_msg("1")).await;
        assert_eq!(q1.outcome, Err(ERR_TIMEOUT));
        // Wait for the late ACK of q1 to arrive and be dropped as stray.
        rt::sleep(Duration::from_millis(250)).await;
        let q2 = engine.ask(CallKind::Event("e".into()), sample_msg("2")).await;
        assert_eq!(
            q2.outcome,
            Ok(vec![Action::SetVar {
                scope: Scope::Txn,
                name: "seq".into(),
                value: Data::Int32(222),
            }])
        );
    });
    assert_eq!(late.connections.load(Ordering::Relaxed), 1, "late ACK must not break the connection");
    engine.stop();
}

#[test]
fn non_pipelining_agent_handles_concurrent_requests() {
    let agent = TestAgent::start(AgentBehavior::Normal {
        pipelining: false,
        delay: Duration::from_millis(5),
        max_frame_size: 16_380,
        score: 7,
    });
    let mut cfg = base_config("nopipe", vec![Address::Ip(agent.addr)]);
    cfg.max_conns_per_server = 4;
    let engine = Arc::new(EngineHandle::start(cfg).unwrap());
    rt::block_on(async {
        let (tx, rx) = rt::channel();
        for i in 0..40 {
            let e = Arc::clone(&engine);
            let tx = tx.clone();
            rt::spawn(async move {
                let ans = e.ask(CallKind::Event("e".into()), sample_msg(&format!("np-{i}"))).await;
                tx.send((i, ans));
            });
        }
        drop(tx);
        let mut seen = 0usize;
        while let Some((i, ans)) = rx.recv().await {
            let actions = ans.outcome.expect("non-pipelining call should succeed");
            assert_eq!(
                actions[1],
                Action::SetVar {
                    scope: Scope::Txn,
                    name: "echo".into(),
                    value: Data::String(format!("np-{i}").into_bytes()),
                }
            );
            seen += 1;
        }
        assert_eq!(seen, 40);
    });
    let conns = agent.connections.load(Ordering::Relaxed);
    assert!((1..=4).contains(&conns), "expected 1..=4 connections, got {conns}");
    engine.stop();
}

#[test]
fn five_hundred_concurrent_requests_over_few_connections() {
    let agent = TestAgent::start(AgentBehavior::Normal {
        pipelining: true,
        delay: Duration::ZERO,
        max_frame_size: 16_380,
        score: 99,
    });
    let mut cfg = base_config("heavy", vec![Address::Ip(agent.addr)]);
    cfg.max_waiting_frames = 32;
    cfg.max_conns_per_server = 4;
    cfg.processing_timeout = Duration::from_secs(5);
    let engine = Arc::new(EngineHandle::start(cfg).unwrap());
    rt::block_on(async {
        let (tx, rx) = rt::channel();
        for i in 0..500 {
            let e = Arc::clone(&engine);
            let tx = tx.clone();
            rt::spawn(async move {
                let ans = e.ask(CallKind::Event("e".into()), sample_msg(&format!("m-{i}"))).await;
                tx.send((i, ans));
            });
        }
        drop(tx);
        let mut seen = 0usize;
        while let Some((i, ans)) = rx.recv().await {
            let actions = ans.outcome.unwrap_or_else(|code| panic!("request {i} failed with {code}"));
            assert_eq!(
                actions[1],
                Action::SetVar {
                    scope: Scope::Txn,
                    name: "echo".into(),
                    value: Data::String(format!("m-{i}").into_bytes()),
                }
            );
            seen += 1;
        }
        assert_eq!(seen, 500);
    });
    let conns = agent.connections.load(Ordering::Relaxed);
    assert!((1..=4).contains(&conns), "500 concurrent requests should reuse <= 4 connections, opened {conns}");
    assert_eq!(agent.notifies.load(Ordering::Relaxed), 500);
    engine.stop();
}

#[test]
fn round_robin_and_failover_across_two_servers() {
    let a1 = TestAgent::start(AgentBehavior::Normal {
        pipelining: true,
        delay: Duration::ZERO,
        max_frame_size: 16_380,
        score: 1,
    });
    let a2 = TestAgent::start(AgentBehavior::Normal {
        pipelining: true,
        delay: Duration::ZERO,
        max_frame_size: 16_380,
        score: 2,
    });
    let engine = EngineHandle::start(base_config("rr", vec![Address::Ip(a1.addr), Address::Ip(a2.addr)])).unwrap();
    rt::block_on(async {
        // Warm up both connections then check both servers receive traffic.
        for _ in 0..20 {
            let ans = engine.ask(CallKind::Event("e".into()), sample_msg("rr")).await;
            assert!(ans.outcome.is_ok());
            rt::sleep(Duration::from_millis(2)).await;
        }
        let n1 = a1.notifies.load(Ordering::Relaxed);
        let n2 = a2.notifies.load(Ordering::Relaxed);
        assert!(n1 >= 5 && n2 >= 5, "round-robin must use both servers: n1={n1}, n2={n2}");

        // Kill server 1: traffic fails over cleanly to server 2.
        drop(a1);
        rt::sleep(Duration::from_millis(20)).await;
        let mut ok_after = 0;
        for _ in 0..10 {
            let ans = engine.ask(CallKind::Event("e".into()), sample_msg("after")).await;
            if ans.outcome.is_ok() {
                ok_after += 1;
            }
        }
        assert!(ok_after >= 9, "server 2 must serve traffic after server 1 fails (ok={ok_after})");
    });
    engine.stop();
}

#[test]
fn frame_too_big_and_queue_bound_and_honest_heavy_use() {
    // 1. Frame too big -> ERR_TOO_BIG (3), connection stays usable for normal frames.
    let agent = TestAgent::start(AgentBehavior::Normal {
        pipelining: true,
        delay: Duration::ZERO,
        max_frame_size: 512,
        score: 5,
    });
    let mut cfg = base_config("sized", vec![Address::Ip(agent.addr)]);
    cfg.max_frame_size = 512;
    let engine = EngineHandle::start(cfg).unwrap();
    rt::block_on(async {
        let big = engine.ask(CallKind::Event("e".into()), sample_msg(&"A".repeat(1000))).await;
        assert_eq!(big.outcome, Err(ERR_TOO_BIG));
        let small = engine.ask(CallKind::Event("e".into()), sample_msg("ok")).await;
        assert!(small.outcome.is_ok(), "connection must stay healthy after FrameTooBig");
    });
    engine.stop();

    // 2. Queue bound (`max_pending`) -> ERR_RESOURCE (2) when saturated.
    let silent = TestAgent::start(AgentBehavior::SilentAfterHello);
    let mut cfg = base_config("bounded", vec![Address::Ip(silent.addr)]);
    cfg.max_pending = 2;
    cfg.processing_timeout = Duration::from_millis(120);
    let engine = Arc::new(EngineHandle::start(cfg).unwrap());
    rt::block_on(async {
        let (tx, rx) = rt::channel();
        let e1 = Arc::clone(&engine);
        let tx1 = tx.clone();
        rt::spawn(async move {
            tx1.send(e1.ask(CallKind::Event("e".into()), sample_msg("1")).await);
        });
        let e2 = Arc::clone(&engine);
        rt::spawn(async move {
            tx.send(e2.ask(CallKind::Event("e".into()), sample_msg("2")).await);
        });
        rt::sleep(Duration::from_millis(15)).await;
        let overflow = engine.ask(CallKind::Event("e".into()), sample_msg("3")).await;
        assert_eq!(overflow.outcome, Err(ERR_RESOURCE));
        assert_eq!(rx.recv().await.unwrap().outcome, Err(ERR_TIMEOUT));
        assert_eq!(rx.recv().await.unwrap().outcome, Err(ERR_TIMEOUT));
    });
    engine.stop();

    // 3. Honest heavy use beside the default queue limit: 1,000 sequential/pipelined questions
    //    never hit DEFAULT_MAX_PENDING.
    let fast = TestAgent::start(AgentBehavior::Normal {
        pipelining: true,
        delay: Duration::ZERO,
        max_frame_size: 16_380,
        score: 1,
    });
    let engine = Arc::new(EngineHandle::start(base_config("burst", vec![Address::Ip(fast.addr)])).unwrap());
    rt::block_on(async {
        for batch in 0..10 {
            let (tx, rx) = rt::channel();
            for i in 0..100 {
                let e = Arc::clone(&engine);
                let tx = tx.clone();
                rt::spawn(async move {
                    let ans = e.ask(CallKind::Event("e".into()), sample_msg(&format!("{batch}-{i}"))).await;
                    tx.send(ans);
                });
            }
            drop(tx);
            let mut count = 0usize;
            while let Some(ans) = rx.recv().await {
                assert!(ans.outcome.is_ok(), "{:?} after {} ms", ans.outcome, ans.process_ms);
                count += 1;
            }
            assert_eq!(count, 100);
        }
    });
    assert_eq!(fast.notifies.load(Ordering::Relaxed), 1000);
    engine.stop();
}

#[test]
fn idle_timeout_closes_quiet_connection_with_disconnect() {
    let agent = TestAgent::start(AgentBehavior::Normal {
        pipelining: true,
        delay: Duration::ZERO,
        max_frame_size: 16_380,
        score: 1,
    });
    let mut cfg = base_config("idle", vec![Address::Ip(agent.addr)]);
    cfg.idle_timeout = Duration::from_millis(60);
    let engine = EngineHandle::start(cfg).unwrap();
    rt::block_on(async {
        let ans = engine.ask(CallKind::Event("e".into()), sample_msg("1")).await;
        assert!(ans.outcome.is_ok());
        rt::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            agent.disconnects_received.load(Ordering::Relaxed),
            1,
            "idle connection must send HAPROXY-DISCONNECT"
        );
        // Next question opens a fresh connection cleanly.
        let ans2 = engine.ask(CallKind::Event("e".into()), sample_msg("2")).await;
        assert!(ans2.outcome.is_ok());
        assert_eq!(agent.connections.load(Ordering::Relaxed), 2);
    });
    engine.stop();
}

#[test]
fn spop_healthcheck_protocol_and_engine_health() {
    let healthy = Arc::new(AtomicBool::new(true));
    let agent = TestAgent::start(AgentBehavior::HealthToggle {
        healthy: Arc::clone(&healthy),
    });
    rt::block_on(async {
        // Direct Protocol::Spop check passes when healthy.
        let stream = rt::TcpStream::connect(agent.addr).await.unwrap();
        assert!(protocols::run(&stream, &Protocol::Spop).await.is_ok());
        assert!(agent.healthchecks.load(Ordering::Relaxed) >= 1);

        // Fails when agent disconnects healthcheck.
        healthy.store(false, Ordering::Release);
        let stream = rt::TcpStream::connect(agent.addr).await.unwrap();
        assert!(protocols::run(&stream, &Protocol::Spop).await.is_err());

        // Engine-level periodic SPOP health checks mark server down and back up.
        let mut cfg = base_config("hc", vec![Address::Ip(agent.addr)]);
        cfg.health = Some(SpoeHealth {
            every: Duration::from_millis(25),
            timeout: Duration::from_millis(100),
            rise: 2,
            fall: 2,
        });
        let engine = EngineHandle::start(cfg).unwrap();
        rt::sleep(Duration::from_millis(120)).await;
        let down = engine.ask(CallKind::Event("e".into()), sample_msg("x")).await;
        assert_eq!(down.outcome, Err(spop_error(StatusCode::IO)));

        healthy.store(true, Ordering::Release);
        rt::sleep(Duration::from_millis(120)).await;
        let up = engine.ask(CallKind::Event("e".into()), sample_msg("x")).await;
        assert!(up.outcome.is_ok(), "server must rejoin after `rise` healthy probes: {up:?}");
        engine.stop();
    });
}

/// Asks `n` questions at once and gives the answers' codes (`None`: a good one), and how long all took.
fn ask_at_once(cfg: EngineConfig, n: usize) -> (Vec<Option<u32>>, Duration) {
    let engine = Arc::new(EngineHandle::start(cfg).unwrap());
    let begin = Instant::now();
    let codes = rt::block_on(async {
        let (tx, rx) = rt::channel();
        for i in 0..n {
            let (e, tx) = (Arc::clone(&engine), tx.clone());
            rt::spawn(async move {
                tx.send(e.ask(CallKind::Event("e".into()), sample_msg(&i.to_string())).await.outcome.err());
            });
        }
        drop(tx);
        let mut codes = Vec::new();
        while let Some(code) = rx.recv().await {
            codes.push(code);
        }
        codes
    });
    (codes, begin.elapsed())
}

#[test]
fn ten_thousand_questions_to_an_agent_that_hangs_all_end_in_time() {
    let agent = TestAgent::start(AgentBehavior::SilentAfterHello);
    let mut cfg = base_config("hangs", vec![Address::Ip(agent.addr)]);
    cfg.processing_timeout = Duration::from_millis(500);
    let (codes, took) = ask_at_once(cfg, 10_000);
    assert_eq!(codes.len(), 10_000);
    assert!(codes.iter().all(|c| *c == Some(ERR_TIMEOUT)), "each has its answer, and it is that the time is up");
    // The work for one question does not grow with the number of those that wait.
    assert!(took < Duration::from_secs(4), "{took:?}");
}

#[test]
fn an_agent_that_takes_one_question_at_a_time_gets_as_many_connections_as_it_needs() {
    let agent = TestAgent::start(AgentBehavior::Normal { pipelining: false, delay: Duration::from_millis(100), max_frame_size: 16_380, score: 1 });
    let model = {
        let yaml = format!("spoe:\n  waf:\n    to: [\"{}\"]\n    messages: {{m: {{event: on-frontend-http-request, args: [\"ip=src\"]}}}}\nsites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n    spoe: [waf]\n", agent.addr);
        uniproxy_config::from_yaml(&yaml, "test.yaml").unwrap()
    };
    let mut cfg = EngineConfig::from_model(&model.spoe[0], None);
    cfg.processing_timeout = Duration::from_secs(5);
    // One connection for each would take 20 s, and eight 2.5 s.
    let (codes, took) = ask_at_once(cfg, 200);
    assert!(codes.iter().all(Option::is_none), "{codes:?}");
    assert!(took < Duration::from_secs(2), "{took:?}");
}

/// It may not even read what is written to it, and that must not pile up here.
#[test]
fn a_connection_to_the_only_agent_is_given_up_when_nothing_comes_from_it() {
    let agent = TestAgent::start(AgentBehavior::SilentAfterHello);
    let mut cfg = base_config("mute", vec![Address::Ip(agent.addr)]);
    cfg.processing_timeout = Duration::from_millis(60);
    let engine = EngineHandle::start(cfg).unwrap();
    rt::block_on(async {
        for i in 0..8 {
            let answer = engine.ask(CallKind::Event("e".into()), sample_msg(&i.to_string())).await;
            assert_eq!(answer.outcome, Err(ERR_TIMEOUT), "the only agent is asked all the same");
        }
    });
    let connections = agent.connections.load(Ordering::Relaxed);
    assert!((2..=4).contains(&connections), "{connections}");
}

#[test]
fn an_agent_may_set_a_variable_that_any_field_of_the_configuration_names() {
    let yaml = "spoe:\n  waf:\n    to: [\"127.0.0.1:1\"]\n    messages: {m: {event: on-frontend-http-request, args: [\"ip=src\"]}}\n\
                sites:\n  a.test:\n    spoe: [waf]\n    routes:\n      - to: [\"127.0.0.1:2\"]\n        response_headers: {set: {X-Score: \"%[var(txn.waf.score)]\"}}\n";
    let config = uniproxy_config::from_yaml(yaml, "test.yaml").unwrap();
    let known = uniproxy_core::agents::compile::collect_known_vars(&config, "waf");
    assert!(known.contains("txn.waf.score"), "{known:?}");
}

/// It says goodbye, or something that is no answer, and reads nothing: the socket to it is closed all
/// the same.
#[test]
fn a_connection_that_is_given_up_ends_also_when_the_agent_does_not_read() {
    const LARGE: usize = 1 << 20;
    for goodbye in [agent_disconnect_frame(StatusCode::NORMAL, "bye").unwrap(), vec![0, 0, 0, 2, 103, 0]] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let agent = thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut decoder = FrameDecoder::new(16 * LARGE as u32);
            let mut buf = [0u8; 1024];
            let hello = loop {
                let n = s.read(&mut buf).unwrap();
                decoder.push(&buf[..n]);
                if let Some(frame) = decoder.next_frame().unwrap() {
                    break decode_haproxy_hello(&frame.payload).unwrap();
                }
            };
            let own = AgentHello { version: Version { major: 2, minor: 0 }, max_frame_size: hello.max_frame_size, capabilities: vec!["pipelining".into()] };
            s.write_all(&agent_hello_frame(&own).unwrap()).unwrap();
            // The questions have begun to come, and there are more of them than the system takes.
            s.read_exact(&mut buf).unwrap();
            s.write_all(&goodbye).unwrap();
            let since = Instant::now();
            while s.write_all(&[0]).is_ok() && since.elapsed() < Duration::from_secs(8) {
                thread::sleep(Duration::from_millis(50));
            }
            since.elapsed()
        });
        let mut cfg = base_config("deaf", vec![Address::Ip(addr)]);
        cfg.max_frame_size = 2 * LARGE as u32;
        cfg.processing_timeout = Duration::from_secs(20);
        let engine = Arc::new(EngineHandle::start(cfg).unwrap());
        rt::block_on(async {
            let (tx, rx) = rt::channel();
            for _ in 0..16 {
                let (engine, tx) = (Arc::clone(&engine), tx.clone());
                rt::spawn(async move { tx.send(engine.ask(CallKind::Event("e".into()), sample_msg(&"x".repeat(LARGE))).await.outcome.is_err()) });
            }
            for _ in 0..16 {
                assert_eq!(rx.recv().await, Some(true), "nobody waits for an agent that has left");
            }
        });
        let took = agent.join().unwrap();
        assert!(took < Duration::from_secs(4), "{took:?}");
        engine.stop();
    }
}
