//! TCP listener SPOE integration tests: all TCP events (`on-client-session`,
//! `on-frontend-tcp-request`, `on-switching-rules`, `on-backend-tcp-request`,
//! `on-server-session`, `on-tcp-response`), `send-spoe-group` in `session`/`content`/`response`,
//! reject by agent variable, pool selection via `on-switching-rules`, and `continue_on_error`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdListener, TcpStream as StdStream};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use uniproxy_acl::cond::AclSet;
use uniproxy_buf::Buf;
use uniproxy_core::agents::{AgentSet, compile_registry};
use uniproxy_core::gate::{Gate, Global};
use uniproxy_core::lb::{Algo, Pool};
use uniproxy_core::meter::Meter;
use uniproxy_core::names::lookup::LookupSet;
use uniproxy_core::tcp::{TcpProxyConfig, serve_pools};
use uniproxy_core::tcp_rules::{EntryInput, EntryTarget, PoolInput, TcpRules};
use uniproxy_rt::{self as rt, LocalAccept, TcpListener};
use uniproxy_spoe::agent::{
    Action, AgentHello, Data, FrameDecoder, FrameType, Message, Scope, StatusCode, Version,
    ack_frame, agent_disconnect_frame, agent_hello_frame, decode_haproxy_hello, decode_notify,
};

type Handler = Arc<dyn Fn(&[Message]) -> Vec<Action> + Send + Sync>;

struct SocketAgent {
    addr: SocketAddr,
    calls: Arc<AtomicUsize>,
    seen_events: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl SocketAgent {
    fn start(handler: impl Fn(&[Message]) -> Vec<Action> + Send + Sync + 'static) -> Self {
        let listener = StdListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen_events = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let handler: Handler = Arc::new(handler);
        let (calls_t, seen_t, stop_t) = (Arc::clone(&calls), Arc::clone(&seen_events), Arc::clone(&stop));
        let join = std::thread::spawn(move || {
            let mut conns = Vec::new();
            while !stop_t.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let (calls, seen, stop, handler) = (
                            Arc::clone(&calls_t),
                            Arc::clone(&seen_t),
                            Arc::clone(&stop_t),
                            Arc::clone(&handler),
                        );
                        conns.push(std::thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
                            serve_conn(stream, calls, seen, stop, handler);
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
            for j in conns {
                let _ = j.join();
            }
        });
        Self { addr, calls, seen_events, stop, join: Some(join) }
    }
}

impl Drop for SocketAgent {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn serve_conn(
    mut stream: StdStream,
    calls: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handler: Handler,
) {
    let mut dec = FrameDecoder::new(16_380);
    let mut buf = [0u8; 4096];
    while !stop.load(Ordering::Acquire) {
        match stream.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => {
                dec.push(&buf[..n]);
                while let Ok(Some(frame)) = dec.next_frame() {
                    match frame.kind() {
                        Some(FrameType::HaproxyHello) => {
                            let Ok(hello) = decode_haproxy_hello(&frame.payload) else { return };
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
                            if stream.write_all(&out).is_err() {
                                return;
                            }
                            if hello.healthcheck {
                                return;
                            }
                        }
                        Some(FrameType::Notify) => {
                            let Ok(messages) = decode_notify(&frame.payload) else { return };
                            calls.fetch_add(1, Ordering::Relaxed);
                            if let Ok(mut s) = seen.lock() {
                                for m in &messages {
                                    s.push(m.name.clone());
                                }
                            }
                            let actions = handler(&messages);
                            let out = ack_frame(frame.stream_id, frame.frame_id, &actions).unwrap();
                            if stream.write_all(&out).is_err() {
                                return;
                            }
                        }
                        Some(FrameType::HaproxyDisconnect) => {
                            let _ = stream.write_all(&agent_disconnect_frame(StatusCode::NORMAL, "bye").unwrap());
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
}

fn reply_backend(reply: &'static [u8]) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            rt::spawn(async move {
                let buf = rt::buf_pool().get();
                let _ = s.recv(buf).await;
                let _ = s.send_all(Buf::from_vec(reply.to_vec())).await;
                let _ = s.shutdown_write();
            });
        }
    });
    addr
}

fn start_tcp_listener(yaml: &str, pools: Vec<Arc<Pool>>) -> (SocketAddr, Arc<AgentSet>) {
    let cfg = uniproxy_config::from_yaml(yaml, "tcp.yaml").unwrap_or_else(|e| panic!("{e:?}"));
    let acls = AclSet::new();
    let registry = compile_registry(&cfg, &acls).unwrap();
    let agents = Arc::new(AgentSet::from_config(&cfg, |_| None).unwrap());
    let lookups = Arc::new(LookupSet::default());
    lookups.ask_agents(Arc::clone(&agents));

    let t = &cfg.tcp[0];
    let mut pool_inputs = vec![PoolInput { name: None, by_name: false, tuning: None, sticks: None, pins: None, instead: None }];
    let mut entries = Vec::new();
    for (idx, r) in t.routes.iter().enumerate() {
        pool_inputs.push(PoolInput {
            instead: None,
            name: r.name.as_deref(),
            by_name: false,
            tuning: None,
            sticks: None,
            pins: None,
        });
        entries.push(EntryInput {
            cond: r.cond.as_ref(),
            target: EntryTarget::Pool(idx + 1),
        });
    }
    let attached: Vec<&str> = t.spoe.iter().map(|e| e.text.as_str()).collect();
    let rules = TcpRules::compile_pools_with_spoe(
        &t.acls,
        &t.tcp_request,
        &t.tcp_response,
        acls,
        pool_inputs,
        entries,
        Some((&registry, &attached)),
    )
    .unwrap()
    .map(|r| Arc::new(r.with_lookups(lookups)));

    let listener = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = listener.local_addr().unwrap();
    let pickers = pools.iter().map(|p| p.picker(0)).collect();
    let proxy_cfg = Rc::new(TcpProxyConfig {
        stick: None,
        connect_timeout: Duration::from_secs(2),
        queue_timeout: Duration::from_secs(2),
        patience: Duration::from_secs(5).into(),
        retries: 1,
        abort_on_close: false,
        accept_proxy: false.into(),
        tls: None,
        gate: Gate::new("tcp-spoe", 1000, Global::new(1000)),
        proxy_header_timeout: Duration::from_secs(1),
        rules,
    });
    rt::spawn(serve_pools(LocalAccept::Own(listener), pickers, proxy_cfg, Meter::default(), None));
    (addr, agents)
}

fn pool_of(addr: SocketAddr) -> Arc<Pool> {
    Pool::new(vec![(addr, 1, false)], Algo::RoundRobin)
}

fn arg_bytes<'a>(msg: &'a Message, name: &str) -> Option<&'a [u8]> {
    msg.args.iter().find(|a| a.name == name).and_then(|a| match &a.value {
        Data::String(b) | Data::Binary(b) => Some(b.as_slice()),
        _ => None,
    })
}

fn talk_tcp(addr: SocketAddr, send: &[u8]) -> Vec<u8> {
    let mut s = StdStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    if !send.is_empty() {
        s.write_all(send).unwrap();
    }
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    out
}

#[test]
fn all_tcp_events_and_switching_and_response_reject_work() {
    let agent = SocketAgent::start(|msgs| {
        let mut actions = Vec::new();
        for m in msgs {
            match m.name.as_str() {
                "ev-sess" => actions.push(Action::SetVar {
                    scope: Scope::Sess,
                    name: "s_ok".into(),
                    value: Data::Bool(true),
                }),
                "ev-fe-req" => {
                    let head = arg_bytes(m, "head").unwrap_or(b"");
                    let bad = head.starts_with(b"DENY");
                    actions.push(Action::SetVar {
                        scope: Scope::Txn,
                        name: "block_req".into(),
                        value: Data::Bool(bad),
                    });
                }
                "ev-be-req" => actions.push(Action::SetVar {
                    scope: Scope::Txn,
                    name: "be_seen".into(),
                    value: Data::Bool(true),
                }),
                "ev-switch" => {
                    let head = arg_bytes(m, "head").unwrap_or(b"");
                    let dest = if head.starts_with(b"VIP!") { b"vip".as_slice() } else { b"std".as_slice() };
                    actions.push(Action::SetVar {
                        scope: Scope::Txn,
                        name: "route".into(),
                        value: Data::String(dest.to_vec()),
                    });
                }
                "ev-srv" => actions.push(Action::SetVar {
                    scope: Scope::Txn,
                    name: "srv_ok".into(),
                    value: Data::Bool(true),
                }),
                "ev-resp" => {
                    let resp = arg_bytes(m, "resp").unwrap_or(b"");
                    let bad = resp.starts_with(b"EVIL");
                    actions.push(Action::SetVar {
                        scope: Scope::Txn,
                        name: "block_resp".into(),
                        value: Data::Bool(bad),
                    });
                }
                _ => {}
            }
        }
        actions
    });

    rt::block_on(async {
        let std_be = reply_backend(b"OK-STD");
        let vip_be = reply_backend(b"EVIL-RESP");
        let yaml = format!(
            "spoe:\n  eng:\n    to: [\"{}\"]\n    messages:\n      ev-sess: {{ event: on-client-session, args: [\"ip=src\"] }}\n      ev-fe-req: {{ event: on-frontend-tcp-request, args: [\"head=req.payload(0,4)\"] }}\n      ev-be-req: {{ event: on-backend-tcp-request, args: [\"ip=src\"] }}\n      ev-switch: {{ event: on-switching-rules, args: [\"head=req.payload(0,4)\"] }}\n      ev-srv: {{ event: on-server-session, args: [\"ip=src\"] }}\n      ev-resp: {{ event: on-tcp-response, args: [\"resp=res.payload(0,4)\"] }}\ntcp:\n  - listen: \"127.0.0.1:9001\"\n    spoe: [eng]\n    to: [\"{}\"]\n    tcp_request:\n      - \"inspect-delay 2s\"\n      - \"content reject if {{ var(txn.eng.block_req) -m bool }}\"\n    tcp_response:\n      - \"inspect-delay 2s\"\n      - \"content reject if {{ var(txn.eng.block_resp) -m bool }}\"\n    routes:\n      - name: vip\n        if: \"{{ var(txn.eng.route) -m str vip }}\"\n        to: [\"{}\"]\n",
            agent.addr, std_be, vip_be
        );
        let (front, _agents) = start_tcp_listener(&yaml, vec![pool_of(std_be), pool_of(vip_be)]);

        // 1. Normal request -> all 6 TCP events fire in order, routed to default pool, response allowed.
        let r1 = rt::aside(move || talk_tcp(front, b"GOOD")).await.unwrap();
        assert_eq!(r1, b"OK-STD");
        let seen = agent.seen_events.lock().unwrap().clone();
        assert_eq!(seen, vec!["ev-sess", "ev-fe-req", "ev-be-req", "ev-switch", "ev-srv", "ev-resp"]);

        // 2. Request rejected by `tcp-request content` using `on-frontend-tcp-request` variable.
        let r2 = rt::aside(move || talk_tcp(front, b"DENY")).await.unwrap();
        assert!(r2.is_empty(), "denied request must get no backend bytes: {r2:?}");

        // 3. Request routed to `vip` by `on-switching-rules`, then `vip`'s `EVIL-RESP` is rejected
        //    by `tcp-response content` using `on-tcp-response`'s variable!
        let r3 = rt::aside(move || talk_tcp(front, b"VIP!")).await.unwrap();
        assert!(r3.is_empty(), "EVIL-RESP must be rejected by on-tcp-response: {r3:?}");
    });
}

#[test]
fn tcp_send_spoe_group_in_session_content_response_and_continue_on_error() {
    // 1. Explicit `send-spoe-group` in `session`, `content`, and `response`.
    let agent = SocketAgent::start(|msgs| {
        let mut actions = Vec::new();
        for m in msgs {
            match m.name.as_str() {
                "m-sess" => actions.push(Action::SetVar {
                    scope: Scope::Sess,
                    name: "s".into(),
                    value: Data::Int32(1),
                }),
                "m-cnt" => actions.push(Action::SetVar {
                    scope: Scope::Txn,
                    name: "c".into(),
                    value: Data::Int32(2),
                }),
                "m-res" => {
                    let resp = arg_bytes(m, "r").unwrap_or(b"");
                    actions.push(Action::SetVar {
                        scope: Scope::Txn,
                        name: "drop".into(),
                        value: Data::Bool(resp.starts_with(b"NOPE")),
                    });
                }
                _ => {}
            }
        }
        actions
    });

    rt::block_on(async {
        let bad_be = reply_backend(b"NOPE");
        let yaml = format!(
            "spoe:\n  g:\n    to: [\"{}\"]\n    messages:\n      m-sess: {{ args: [\"src\"] }}\n      m-cnt: {{ args: [\"src\"] }}\n      m-res: {{ args: [\"r=res.payload(0,4)\"] }}\n    groups:\n      gs: [m-sess]\n      gc: [m-cnt]\n      gr: [m-res]\ntcp:\n  - listen: \"127.0.0.1:9001\"\n    to: [\"{}\"]\n    tcp_request:\n      - \"inspect-delay 2s\"\n      - \"session send-spoe-group g gs\"\n      - \"content send-spoe-group g gc if {{ var(sess.g.s) -m int eq 1 }}\"\n    tcp_response:\n      - \"inspect-delay 2s\"\n      - \"content send-spoe-group g gr if {{ var(txn.g.c) -m int eq 2 }}\"\n      - \"content reject if {{ var(txn.g.drop) -m bool }}\"\n",
            agent.addr, bad_be
        );
        let (front, _agents) = start_tcp_listener(&yaml, vec![pool_of(bad_be)]);
        let res = rt::aside(move || talk_tcp(front, b"HI")).await.unwrap();
        assert!(res.is_empty(), "response must be rejected after all 3 send-spoe-group stages ran");
        let seen = agent.seen_events.lock().unwrap().clone();
        assert_eq!(seen, vec!["m-sess", "m-cnt", "m-res"]);

        // 2. Slow agent with `continue_on_error: false` vs `true`: bounded by `processing` timeout.
        let slow = SocketAgent::start(|msgs| {
            if msgs.iter().any(|m| m.name == "slow-s") {
                std::thread::sleep(Duration::from_millis(200));
            }
            vec![]
        });
        let ok_be = reply_backend(b"DONE");
        let yaml_off = format!(
            "spoe:\n  s:\n    to: [\"{}\"]\n    pipelining: false\n    timeouts: {{ processing: 40ms }}\n    continue_on_error: false\n    messages:\n      slow-s: {{ event: on-client-session, args: [\"src\"] }}\n      after-c: {{ event: on-frontend-tcp-request, args: [\"src\"] }}\ntcp:\n  - listen: \"127.0.0.1:9001\"\n    spoe: [s]\n    to: [\"{}\"]\n",
            slow.addr, ok_be
        );
        let (front_off, _a1) = start_tcp_listener(&yaml_off, vec![pool_of(ok_be)]);
        let before = slow.calls.load(Ordering::Relaxed);
        let started = Instant::now();
        let out = rt::aside(move || talk_tcp(front_off, b"x")).await.unwrap();
        assert_eq!(out, b"DONE");
        assert!(started.elapsed() < Duration::from_millis(180));
        assert_eq!(slow.calls.load(Ordering::Relaxed) - before, 1, "after-c must be skipped when continue_on_error is false");

        let yaml_on = format!(
            "spoe:\n  s:\n    to: [\"{}\"]\n    pipelining: false\n    timeouts: {{ processing: 40ms }}\n    continue_on_error: true\n    messages:\n      slow-s: {{ event: on-client-session, args: [\"src\"] }}\n      after-c: {{ event: on-frontend-tcp-request, args: [\"src\"] }}\ntcp:\n  - listen: \"127.0.0.1:9001\"\n    spoe: [s]\n    to: [\"{}\"]\n",
            slow.addr, ok_be
        );
        let (front_on, _a2) = start_tcp_listener(&yaml_on, vec![pool_of(ok_be)]);
        let before2 = slow.calls.load(Ordering::Relaxed);
        let out2 = rt::aside(move || talk_tcp(front_on, b"x")).await.unwrap();
        assert_eq!(out2, b"DONE");
        assert_eq!(slow.calls.load(Ordering::Relaxed) - before2, 2, "after-c must still run when continue_on_error is true");
    });
}
