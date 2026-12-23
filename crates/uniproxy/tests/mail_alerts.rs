//! E-mail alerts from the outside: a site's server goes down and one mail arrives, with the right
//! content; a mail server that never answers costs nothing but its own timeout, and does not hold
//! up the requests or the shutdown.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::support::{Proc, api, free_port, start, write_config};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// A backend: every request is answered 200 with `name` while `healthy`, and 503 otherwise.
fn backend(name: &'static str, healthy: Arc<AtomicBool>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let healthy = healthy.clone();
            std::thread::spawn(move || {
                let mut head = [0u8; 2048];
                let _ = s.read(&mut head);
                // Every path fails while it is unhealthy: a check may ask for any path.
                let (reply, body) = if healthy.load(Ordering::SeqCst) { ("200 OK", name) } else { ("503 Service Unavailable", "") };
                let _ = s.write_all(format!("HTTP/1.1 {reply}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
            });
        }
    });
    port
}

/// One request to the proxy, read to its end. `None`: no answer at all.
fn get(port: u16, host: &str) -> Option<String> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    s.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).ok()?;
    let mut said = String::new();
    s.read_to_string(&mut said).ok()?;
    Some(said)
}

/// A mail server that takes every message and keeps what it was given.
struct Smtp {
    port: u16,
    /// The envelope and the data of each message, as they came: `MAIL FROM`, `RCPT TO`, `EHLO`
    /// and the lines of the data, with the dots undone.
    mails: Arc<Mutex<Vec<Vec<String>>>>,
}

fn smtp() -> Smtp {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let mails: Arc<Mutex<Vec<Vec<String>>>> = Arc::default();
    let kept = mails.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let kept = kept.clone();
            std::thread::spawn(move || {
                let _ = s.write_all(b"220 mail.test ESMTP\r\n");
                let mut lines = BufReader::new(s.try_clone().unwrap());
                let mut mail = Vec::new();
                let mut in_data = false;
                loop {
                    let mut line = String::new();
                    if lines.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    let line = line.trim_end_matches("\r\n").to_string();
                    if in_data {
                        if line == "." {
                            in_data = false;
                            mail.push("<end>".to_string());
                            kept.lock().unwrap().push(std::mem::take(&mut mail));
                            let _ = s.write_all(b"250 2.0.0 queued\r\n");
                        } else {
                            mail.push(line.strip_prefix('.').map_or(line.clone(), str::to_string));
                        }
                        continue;
                    }
                    mail.push(line.clone());
                    let reply: &[u8] = if line.starts_with("EHLO ") {
                        b"250-mail.test\r\n250 SIZE 1000000\r\n"
                    } else if line.starts_with("MAIL FROM:") || line.starts_with("RCPT TO:") {
                        b"250 2.1.0 ok\r\n"
                    } else if line == "DATA" {
                        in_data = true;
                        b"354 end with a dot\r\n"
                    } else if line == "QUIT" {
                        let _ = s.write_all(b"221 bye\r\n");
                        return;
                    } else {
                        b"500 what?\r\n"
                    };
                    let _ = s.write_all(reply);
                }
            });
        }
    });
    Smtp { port, mails }
}

/// A mail server that accepts and never says a word.
fn silent_smtp() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for s in l.incoming() {
            held.extend(s);
        }
    });
    port
}

fn until(limit: Duration, what: &str, cond: impl Fn() -> bool) {
    let t = Instant::now();
    while !cond() {
        assert!(t.elapsed() < limit, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn config(proxy: u16, mail: u16, backends: &[(&str, u16)]) -> String {
    let sites: String = backends
        .iter()
        .map(|(host, port)| {
            format!(
                "  {host}:\n    tls: off\n    to: [\"127.0.0.1:{port}\"]\n    health: {{ path: /health, every: 30ms, rise: 1, fall: 1, init_state: fully-up }}\n"
            )
        })
        .collect();
    let alerts = "    alerts: { mailers: ops, from: proxy@example.com, to: [ops@example.com], hostname: lb1 }\n";
    let with_alerts = sites.replace("    tls: off\n", &format!("    tls: off\n{alerts}"));
    format!(
        "listen: {{ http: \"127.0.0.1:{proxy}\", https: off }}\nmailers:\n  ops: {{ servers: [\"127.0.0.1:{mail}\"], timeout: 2s }}\nsites:\n{with_alerts}"
    )
}

#[test]
fn a_server_that_goes_down_is_mailed_once_with_the_facts() {
    let healthy = Arc::new(AtomicBool::new(true));
    let b = backend("app", healthy.clone());
    let mail = smtp();
    let port = free_port();
    // The mail server is named, not addressed: its name is resolved, here to loopback.
    let text = config(port, mail.port, &[("app.example.com", b)]).replace("servers: [\"127.0.0.1:", "servers: [\"localhost:");
    let _p: Proc = start(&write_config("mail-down", &text));
    until(Duration::from_secs(10), "the site does not serve", || get(port, "app.example.com").is_some_and(|r| r.starts_with("HTTP/1.1 200")));

    healthy.store(false, Ordering::SeqCst);
    until(Duration::from_secs(10), "no mail arrives", || !mail.mails.lock().unwrap().is_empty());
    std::thread::sleep(Duration::from_millis(400));

    let mails = mail.mails.lock().unwrap();
    assert_eq!(mails.len(), 1, "one change, one mail: {mails:?}");
    let m = &mails[0];
    assert!(m.contains(&"EHLO lb1".to_string()), "{m:?}");
    assert!(m.contains(&"MAIL FROM:<proxy@example.com>".to_string()), "{m:?}");
    assert!(m.contains(&"RCPT TO:<ops@example.com>".to_string()), "{m:?}");
    let text = m.join("\n");
    assert!(text.contains("From: proxy@example.com"), "{text}");
    assert!(text.contains("To: ops@example.com"), "{text}");
    assert!(text.contains("Subject: [UniProxy Alert] Server app.example.com/127.0.0.1:"), "{text}");
    assert!(text.contains(" is DOWN, reason: Layer7 wrong status"), "{text}");
    assert!(text.contains("0 active and 0 backup servers left."), "{text}");
    assert!(text.contains("Message-ID: <"), "{text}");
    assert!(text.contains("Date: "), "{text}");
}

#[test]
fn a_mail_server_that_never_answers_does_not_delay_requests_or_the_shutdown() {
    let sick = Arc::new(AtomicBool::new(true));
    let app = backend("app", sick.clone());
    let other = backend("other", Arc::new(AtomicBool::new(true)));
    let mail_port = silent_smtp();
    let port = free_port();
    let mut p: Proc = start(&write_config("mail-silent", &config(port, mail_port, &[("app.example.com", app), ("other.example.com", other)])));
    until(Duration::from_secs(10), "the site does not serve", || get(port, "other.example.com").is_some_and(|r| r.starts_with("HTTP/1.1 200")));

    // `app` goes down: its alert starts a dialogue that is never answered.
    sick.store(false, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(300));
    let t = Instant::now();
    for _ in 0..20 {
        let answer = get(port, "other.example.com").expect("answered");
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    }
    assert!(t.elapsed() < Duration::from_secs(3), "20 requests took {:?} while the mail server is silent", t.elapsed());

    // The shutdown does not wait for the mail server either.
    let pid = p.0.id().to_string();
    std::process::Command::new("kill").args(["-TERM", &pid]).status().unwrap();
    let stopped = Instant::now();
    loop {
        if let Ok(Some(_)) = p.0.try_wait() {
            break;
        }
        assert!(stopped.elapsed() < Duration::from_secs(4), "the process waits for the mail server");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_server_added_at_run_time_is_mailed_with_the_alerts_of_its_route() {
    let healthy = Arc::new(AtomicBool::new(true));
    let a = backend("a", Arc::new(AtomicBool::new(true)));
    let b = backend("b", healthy.clone());
    let mail = smtp();
    let (port, admin) = (free_port(), free_port());
    let text = format!(
        "listen: {{http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\"}}\napi: {{token: {TOKEN}}}\nmailers:\n  ops: {{ servers: [\"127.0.0.1:{}\"], timeout: 2s }}\nsites:\n  app.example.com:\n    tls: off\n    routes:\n      - name: app\n        path: \"/*\"\n        to: [{{addr: \"127.0.0.1:{a}\", name: a}}]\n        health: {{ path: /health, every: 30ms, rise: 1, fall: 1, init_state: fully-up }}\n        alerts: {{ mailers: ops, from: proxy@example.com, to: [ops@example.com], hostname: lb1 }}\n",
        mail.port
    );
    let _p: Proc = start(&write_config("mail-added", &text));
    until(Duration::from_secs(10), "the site does not serve", || get(port, "app.example.com").is_some_and(|r| r.starts_with("HTTP/1.1 200")));

    assert_eq!(api(admin, TOKEN, &format!("add server app/b 127.0.0.1:{b} check weight 1 maxconn 100")), "New server registered.\n");
    assert_eq!(api(admin, TOKEN, "enable server app/b"), "");
    // A server that is added at run time starts without its checks, as in HAProxy's `add server`.
    assert_eq!(api(admin, TOKEN, "enable health app/b"), "");
    until(Duration::from_secs(10), "the new server does not serve", || {
        get(port, "app.example.com").is_some_and(|r| r.starts_with("HTTP/1.1 200")) && (0..4).any(|_| get(port, "app.example.com").is_some_and(|r| r.ends_with('b')))
    });

    healthy.store(false, Ordering::SeqCst);
    until(Duration::from_secs(10), "no mail arrives", || !mail.mails.lock().unwrap().is_empty());
    std::thread::sleep(Duration::from_millis(400));
    let mails = mail.mails.lock().unwrap();
    let downs: Vec<String> = mails.iter().map(|m| m.join("\n")).filter(|t| t.contains(" is DOWN")).collect();
    assert_eq!(downs.len(), 1, "{mails:?}");
    // Named by the runtime API: `b`, the name the server was added with.
    assert!(downs[0].contains("Subject: [UniProxy Alert] Server app.example.com/app/b is DOWN"), "{}", downs[0]);
    assert!(downs[0].contains("1 active and 0 backup servers left."), "{}", downs[0]);
}
