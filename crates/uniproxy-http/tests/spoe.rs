//! HTTP/1 and HTTP/2 SPOE integration tests: events, `send-spoe-group`, deny by variable,
//! `on-switching-rules`, `on-server-session`, `on-http-response`, `continue_on_error`,
//! and bounded slow/dead agent behavior.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::support::{backend, client, connect, front, h2c, ok, one, read_resp};
use uniproxy_config::model::Address;
use uniproxy_core::agents::AgentSet;
use uniproxy_core::names::lookup::LookupSet;
use uniproxy_http::{HttpOptions, HttpService};
use uniproxy_rt as rt;
use uniproxy_spoe::agent::{
    Action, AgentHello, Data, FrameDecoder, FrameType, Message, Scope, StatusCode, Version,
    ack_frame, agent_disconnect_frame, agent_hello_frame, decode_haproxy_hello, decode_notify,
};

type Handler = Arc<dyn Fn(&[Message]) -> Vec<Action> + Send + Sync>;

struct SocketAgent {
    addr: SocketAddr,
    calls: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl SocketAgent {
    fn start(delay: Duration, handler: impl Fn(&[Message]) -> Vec<Action> + Send + Sync + 'static) -> Self {
        let listener = StdListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let handler: Handler = Arc::new(handler);
        let calls_t = Arc::clone(&calls);
        let stop_t = Arc::clone(&stop);
        let join = std::thread::spawn(move || {
            let mut conns = Vec::new();
            while !stop_t.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let calls = Arc::clone(&calls_t);
                        let stop = Arc::clone(&stop_t);
                        let handler = Arc::clone(&handler);
                        conns.push(std::thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
                            serve_conn(stream, delay, calls, stop, handler);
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
        Self { addr, calls, stop, join: Some(join) }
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
    mut stream: std::net::TcpStream,
    delay: Duration,
    calls: Arc<AtomicUsize>,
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
                            if !delay.is_zero() {
                                std::thread::sleep(delay);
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

fn proxy_spoe(yaml: &str) -> (SocketAddr, Arc<HttpService>) {
    let cfg = uniproxy_config::from_yaml(yaml, "test.yaml").unwrap_or_else(|e| panic!("{e:?}"));
    let agents = Arc::new(AgentSet::from_config(&cfg, |_| None).unwrap());
    let lookups = Arc::new(LookupSet::default());
    lookups.ask_agents(agents);
    let svc = HttpService::build(&cfg, HttpOptions::default(), |a| match a {
        Address::Ip(sa) => Ok(*sa),
        other => Err(format!("{other:?}")),
    })
    .unwrap_or_else(|e| panic!("{e}"))
    .with_lookups(lookups);
    let svc = Arc::new(svc);
    let addr = front(&svc, None);
    (addr, svc)
}

fn arg_str<'a>(msg: &'a Message, name: &str) -> Option<&'a [u8]> {
    msg.args.iter().find(|a| a.name == name).and_then(|a| match &a.value {
        Data::String(b) | Data::Binary(b) => Some(b.as_slice()),
        _ => None,
    })
}

fn arg_int(msg: &Message, name: &str) -> Option<i64> {
    msg.args.iter().find(|a| a.name == name).and_then(|a| match &a.value {
        Data::Int32(v) => Some(i64::from(*v)),
        Data::Uint32(v) => Some(i64::from(*v)),
        Data::Int64(v) => Some(*v),
        Data::Uint64(v) => Some(*v as i64),
        _ => None,
    })
}

#[test]
fn http1_and_http2_deny_and_allow_by_agent_variable_and_session_once() {
    let agent = SocketAgent::start(Duration::ZERO, |msgs| {
        let mut actions = Vec::new();
        for m in msgs {
            match m.name.as_str() {
                "init-sess" => {
                    actions.push(Action::SetVar {
                        scope: Scope::Sess,
                        name: "sess_tag".into(),
                        value: Data::String(b"verified".to_vec()),
                    });
                }
                "check-req" => {
                    let path = arg_str(m, "path").unwrap_or(b"");
                    let bad = path.starts_with(b"/block");
                    actions.push(Action::SetVar {
                        scope: Scope::Txn,
                        name: "score".into(),
                        value: Data::Int32(if bad { 95 } else { 10 }),
                    });
                }
                _ => {}
            }
        }
        actions
    });

    rt::block_on(async {
        let b = backend(|s| {
            let tag = s.header("x-sess").unwrap_or_default();
            let score = s.header("x-score").unwrap_or_default();
            ok(&format!("tag={tag};score={score}"))
        });
        let yaml = format!(
            "spoe:\n  waf:\n    to: [\"{}\"]\n    messages:\n      init-sess:\n        event: on-client-session\n        args: [\"ip=src\"]\n      check-req:\n        event: on-frontend-http-request\n        args: [\"path=path\"]\nsites:\n  a.test:\n    spoe: [waf]\n    to: [\"{}\"]\n    http_request:\n      - \"deny deny_status 403 if {{ var(txn.waf.score) -m int gt 50 }}\"\n      - \"set-header X-Sess %[var(sess.waf.sess_tag)]\"\n      - \"set-header X-Score %[var(txn.waf.score)]\"\n",
            agent.addr, b.addr
        );
        let (p, _svc) = proxy_spoe(&yaml);

        // HTTP/1: two requests on one keep-alive connection.
        // Request 1 allowed (score 10), request 2 denied (score 95). `on-client-session` fires once.
        let calls_before = agent.calls.load(Ordering::Relaxed);
        let (r1, r2) = client(move || {
            let mut s = connect(p);
            let mut pending = Vec::new();
            s.write_all(b"GET /ok HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let r1 = read_resp(&mut s, &mut pending, false).unwrap();
            s.write_all(b"GET /block HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap();
            let r2 = read_resp(&mut s, &mut pending, false).unwrap();
            (r1, r2)
        })
        .await;
        assert_eq!(r1.status, 200, "{}", r1.head);
        assert_eq!(r1.body, b"tag=verified;score=10");
        assert_eq!(r2.status, 403, "{}", r2.head);
        // 1 on-client-session + 2 on-frontend-http-request = 3 calls total (NOT 4!).
        assert_eq!(agent.calls.load(Ordering::Relaxed) - calls_before, 3);

        // HTTP/2: multiplexed allow + deny on one H2 connection; `on-client-session` fires once.
        let calls_h2 = agent.calls.load(Ordering::Relaxed);
        let (h1, h2) = client(move || {
            let mut c = h2c::Client::connect(p);
            let s1 = c.send("GET", "a.test", "/ok2", &[], None);
            let r1 = c.read(s1);
            let s2 = c.send("GET", "a.test", "/block2", &[], None);
            (r1, c.read(s2))
        })
        .await;
        assert_eq!(h1.status, 200);
        assert_eq!(h1.body, b"tag=verified;score=10");
        assert_eq!(h2.status, 403);
        assert_eq!(agent.calls.load(Ordering::Relaxed) - calls_h2, 3);
    });
}

#[test]
fn all_http_events_and_send_spoe_group_run_in_order() {
    let agent = SocketAgent::start(Duration::ZERO, |msgs| {
        let mut actions = Vec::new();
        for m in msgs {
            match m.name.as_str() {
                "ev-switch" => {
                    let target = if arg_str(m, "p") == Some(b"/vip") { b"vip".as_slice() } else { b"std".as_slice() };
                    actions.push(Action::SetVar {
                        scope: Scope::Req,
                        name: "tier".into(),
                        value: Data::String(target.to_vec()),
                    });
                }
                "ev-be-req" => {
                    actions.push(Action::SetVar {
                        scope: Scope::Txn,
                        name: "be_tag".into(),
                        value: Data::String(b"from-be-event".to_vec()),
                    });
                }
                "ev-srv" => {
                    let sid = arg_int(m, "sid").unwrap_or(-1);
                    actions.push(Action::SetVar {
                        scope: Scope::Txn,
                        name: "srv_seen".into(),
                        value: Data::Int64(sid),
                    });
                }
                "ev-resp" => {
                    let st = arg_int(m, "st").unwrap_or(0);
                    actions.push(Action::SetVar {
                        scope: Scope::Txn,
                        name: "resp_st".into(),
                        value: Data::Int64(st),
                    });
                }
                "grp-msg" => {
                    actions.push(Action::SetVar {
                        scope: Scope::Txn,
                        name: "grp".into(),
                        value: Data::String(b"ran".to_vec()),
                    });
                }
                _ => {}
            }
        }
        actions
    });

    rt::block_on(async {
        let vip_be = backend(|s| {
            let tag = s.header("x-be").unwrap_or_default();
            format!("HTTP/1.1 201 Created\r\ncontent-length: {}\r\n\r\nVIP:{tag}", 4 + tag.len()).into_bytes()
        });
        let std_be = backend(|_| ok("STD"));
        let yaml = format!(
            "spoe:\n  eng:\n    to: [\"{}\"]\n    messages:\n      ev-switch:\n        event: on-switching-rules\n        args: [\"p=path\"]\n      ev-be-req:\n        event: on-backend-http-request\n        args: [\"p=path\"]\n      ev-srv:\n        event: on-server-session\n        args: [\"sid=srv_id\"]\n      ev-resp:\n        event: on-http-response\n        args: [\"st=status\"]\n      grp-msg:\n        args: [\"p=path\"]\n    groups:\n      g1: [grp-msg]\nsites:\n  a.test:\n    spoe: [eng]\n    routes:\n      - name: vip\n        if: \"{{ var(req.eng.tier) -m str vip }}\"\n        to: [\"{}\"]\n        http_request:\n          - \"set-header X-Be %[var(txn.eng.be_tag)]\"\n        http_response:\n          - \"send-spoe-group eng g1\"\n          - \"set-header X-Resp-St %[var(txn.eng.resp_st)]\"\n          - \"set-header X-Srv-Seen %[var(txn.eng.srv_seen)]\"\n          - \"set-header X-Grp %[var(txn.eng.grp)]\"\n      - name: std\n        to: [\"{}\"]\n",
            agent.addr, vip_be.addr, std_be.addr
        );
        let (p, _svc) = proxy_spoe(&yaml);

        let r_vip = client(move || one(p, b"GET /vip HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap()).await;
        assert_eq!(r_vip.status, 201, "{}", r_vip.head);
        assert_eq!(r_vip.header("x-resp-st").as_deref(), Some("201"), "{}", r_vip.head);
        assert_eq!(r_vip.header("x-srv-seen").as_deref(), Some("1"), "{}", r_vip.head);
        assert_eq!(r_vip.header("x-grp").as_deref(), Some("ran"), "{}", r_vip.head);
        assert_eq!(r_vip.body, b"VIP:from-be-event");

        let r_std = client(move || one(p, b"GET /other HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap()).await;
        assert_eq!(r_std.status, 200, "{}", r_std.head);
        assert_eq!(r_std.body, b"STD");
    });
}

#[test]
fn slow_agent_and_continue_on_error_on_and_off() {
    // Slow agent takes 200ms on `m1` (exceeding 45ms processing timeout -> err=1),
    // and answers `m2` quickly when called (only happens if continue_on_error is true).
    // Uses `pipelining: false` on the engine so `m2` gets a fresh connection without waiting
    // behind `m1`'s blocked reader thread in the test agent.
    let slow = SocketAgent::start(Duration::ZERO, |msgs| {
        if msgs.iter().any(|m| m.name == "m1") {
            std::thread::sleep(Duration::from_millis(200));
            return vec![];
        }
        vec![Action::SetVar {
            scope: Scope::Txn,
            name: "after".into(),
            value: Data::String(b"ran".to_vec()),
        }]
    });

    rt::block_on(async {
        let b = backend(|s| ok(&format!("err={}", s.header("x-err").unwrap_or_default())));

        // 1. continue_on_error: false -> `m1` times out (45ms), `m2` is skipped.
        let yaml_off = format!(
            "spoe:\n  slow:\n    to: [\"{}\"]\n    pipelining: false\n    timeouts: {{ processing: 45ms }}\n    continue_on_error: false\n    set_on_error: err\n    messages:\n      m1: {{ event: on-frontend-http-request, args: [\"path\"] }}\n      m2: {{ event: on-http-response, args: [\"status\"] }}\nsites:\n  a.test:\n    spoe: [slow]\n    to: [\"{}\"]\n    http_request:\n      - \"set-header X-Err %[var(txn.slow.err)]\"\n    http_response:\n      - \"set-header X-After %[var(txn.slow.after)]\"\n",
            slow.addr, b.addr
        );
        let (p_off, _s1) = proxy_spoe(&yaml_off);
        let before_off = slow.calls.load(Ordering::Relaxed);
        let started = Instant::now();
        let resp = client(move || one(p_off, b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap()).await;
        let elapsed = started.elapsed();
        assert_eq!(resp.status, 200, "{}", resp.head);
        assert_eq!(resp.body, b"err=1");
        assert_eq!(resp.header("x-after").as_deref(), Some(""), "m2 must be skipped when continue_on_error is false");
        assert!(elapsed < Duration::from_millis(180), "must not wait for slow agent: {elapsed:?}");
        assert_eq!(slow.calls.load(Ordering::Relaxed) - before_off, 1);

        // 2. continue_on_error: true -> `m1` times out (45ms), `m2` STILL runs and sets `txn.slow.after`.
        let yaml_on = format!(
            "spoe:\n  slow:\n    to: [\"{}\"]\n    pipelining: false\n    timeouts: {{ processing: 45ms }}\n    continue_on_error: true\n    set_on_error: err\n    messages:\n      m1: {{ event: on-frontend-http-request, args: [\"path\"] }}\n      m2: {{ event: on-http-response, args: [\"status\"] }}\nsites:\n  a.test:\n    spoe: [slow]\n    to: [\"{}\"]\n    http_request:\n      - \"set-header X-Err %[var(txn.slow.err)]\"\n    http_response:\n      - \"set-header X-After %[var(txn.slow.after)]\"\n",
            slow.addr, b.addr
        );
        let (p_on, _s2) = proxy_spoe(&yaml_on);
        let before_on = slow.calls.load(Ordering::Relaxed);
        let resp2 = client(move || one(p_on, b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap()).await;
        assert_eq!(resp2.status, 200, "{}", resp2.head);
        assert_eq!(resp2.body, b"err=1");
        assert_eq!(resp2.header("x-after").as_deref(), Some("ran"), "m2 must run when continue_on_error is true");
        assert_eq!(slow.calls.load(Ordering::Relaxed) - before_on, 2);
    });
}

#[test]
fn listen_tcp_request_session_send_spoe_group_works_on_http() {
    let agent = SocketAgent::start(Duration::ZERO, |_| {
        vec![Action::SetVar {
            scope: Scope::Sess,
            name: "admitted".into(),
            value: Data::String(b"yes".to_vec()),
        }]
    });

    rt::block_on(async {
        let b = backend(|s| ok(&s.header("x-admitted").unwrap_or_default()));
        let yaml = format!(
            "listen:\n  tcp_request:\n    - \"session send-spoe-group gate check\"\nspoe:\n  gate:\n    to: [\"{}\"]\n    messages:\n      m: {{ args: [\"src\"] }}\n    groups:\n      check: [m]\nsites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"set-header X-Admitted %[var(sess.gate.admitted)]\"\n",
            agent.addr, b.addr
        );
        let (p, _svc) = proxy_spoe(&yaml);
        let resp = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap()).await;
        assert_eq!(resp.status, 200, "{}", resp.head);
        assert_eq!(resp.body, b"yes");
    });
}

/// The value of the first argument of every message, by its name.
type Heard = Arc<std::sync::Mutex<Vec<(String, Vec<u8>)>>>;

fn listening() -> (SocketAgent, Heard) {
    let heard = Heard::default();
    let all = Arc::clone(&heard);
    let agent = SocketAgent::start(Duration::ZERO, move |msgs| {
        for m in msgs {
            let first = m.args.first().map(|a| match &a.value {
                Data::String(b) | Data::Binary(b) => b.clone(),
                _ => Vec::new(),
            });
            all.lock().unwrap().push((m.name.clone(), first.unwrap_or_default()));
        }
        vec![Action::SetVar { scope: Scope::Txn, name: "seen".into(), value: Data::Int32(1) }]
    });
    (agent, heard)
}

/// The rule that has asked takes the answer, whatever its arguments have become while it waited.
#[test]
fn a_question_that_changes_is_asked_once() {
    let (agent, heard) = listening();
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        let yaml = format!(
            "spoe:\n  bot:\n    to: [\"{}\"]\n    messages:\n      front: {{ event: on-frontend-http-request, args: [\"id=uuid()\", \"n=rand()\"] }}\n      server: {{ event: on-server-session, args: [\"id=uuid()\"] }}\n      back: {{ event: on-http-response, args: [\"id=uuid()\", \"at=date_us()\"] }}\n      more: {{ args: [\"id=uuid()\"] }}\n    groups: {{ g: [more] }}\nsites:\n  a.test:\n    spoe: [bot]\n    to: [\"{}\"]\n    http_request: [\"send-spoe-group bot g\", \"deny unless {{ var(txn.bot.seen) -m int 1 }}\"]\n    http_response: [\"send-spoe-group bot g\"]\n",
            agent.addr, b.addr
        );
        let (p, _svc) = proxy_spoe(&yaml);
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap()).await;
        assert_eq!((r.status, r.body.as_slice()), (200, &b"hi"[..]));
        let names: Vec<String> = heard.lock().unwrap().iter().map(|(name, _)| name.clone()).collect();
        assert_eq!(names, ["front", "more", "server", "back", "more"]);
    });
}

/// As the rules of a site: they are about what comes to it, whichever route takes it.
#[test]
fn the_engines_of_a_site_go_with_its_requests_and_not_with_its_routes() {
    let (agent, heard) = listening();
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        let yaml = format!(
            "spoe:\n  waf:\n    to: [\"{}\"]\n    messages:\n      back: {{ event: on-backend-http-request, args: [\"h=req.hdr(host)\"] }}\n      server: {{ event: on-server-session, args: [\"h=req.hdr(host)\"] }}\n      answer: {{ event: on-http-response, args: [\"s=res.hdr(content-length)\"] }}\nsites:\n  inner.test:\n    routes:\n      - {{ name: app, to: [\"{}\"] }}\n  public.test:\n    spoe: [waf]\n    routes:\n      - {{ path: /never, to: [\"127.0.0.1:1\"] }}\n      - {{ use_route: app }}\n",
            agent.addr, b.addr
        );
        let (p, _svc) = proxy_spoe(&yaml);
        for (host, asked) in [("inner.test", 0), ("public.test", 3)] {
            let r = client(move || one(p, format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).unwrap()).await;
            assert_eq!(r.status, 200);
            assert_eq!(heard.lock().unwrap().len(), asked, "{host}: {:?}", heard.lock().unwrap());
        }
    });
}

/// As for a rule that looks at the body.
#[test]
fn an_agent_that_is_asked_about_the_body_gets_it() {
    let (agent, heard) = listening();
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        for (engine, rules) in [("    spoe: [waf]\n", ""), ("", "    http_request: [\"send-spoe-group waf g\"]\n")] {
            heard.lock().unwrap().clear();
            let event = if rules.is_empty() { "event: on-frontend-http-request, " } else { "" };
            let yaml = format!(
                "spoe:\n  waf:\n    to: [\"{}\"]\n    messages:\n      look: {{ {event}args: [\"b=req.body\"] }}\n    groups: {{ g: [look] }}\nsites:\n  a.test:\n{engine}    to: [\"{}\"]\n{rules}",
                agent.addr, b.addr
            );
            let (p, _svc) = proxy_spoe(&yaml);
            let r = client(move || {
                let mut s = connect(p);
                s.write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 6\r\n\r\n").unwrap();
                std::thread::sleep(Duration::from_millis(50));
                s.write_all(b"attack").unwrap();
                read_resp(&mut s, &mut Vec::new(), false).unwrap()
            })
            .await;
            assert_eq!(r.status, 200);
            assert_eq!(*heard.lock().unwrap(), [("look".to_owned(), b"attack".to_vec())]);
        }
    });
}

/// When a connection to a server is chosen there is no answer yet: a cookie is the client's.
#[test]
fn a_question_about_a_server_reads_the_cookies_of_the_client() {
    let (agent, heard) = listening();
    rt::block_on(async {
        let b = backend(|_| b"HTTP/1.1 200 OK\r\nset-cookie: sid=theirs\r\ncontent-length: 2\r\n\r\nhi".to_vec());
        let yaml = format!(
            "spoe:\n  bot:\n    to: [\"{}\"]\n    messages:\n      server: {{ event: on-server-session, args: [\"c=cookie(sid)\"] }}\n      back: {{ event: on-http-response, args: [\"c=cookie(sid)\"] }}\nsites:\n  a.test:\n    spoe: [bot]\n    to: [\"{}\"]\n",
            agent.addr, b.addr
        );
        let (p, _svc) = proxy_spoe(&yaml);
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nCookie: sid=mine\r\nConnection: close\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 200);
        let heard = heard.lock().unwrap().clone();
        assert_eq!(heard, [("server".to_string(), b"mine".to_vec()), ("back".to_string(), b"theirs".to_vec())]);
    });
}
