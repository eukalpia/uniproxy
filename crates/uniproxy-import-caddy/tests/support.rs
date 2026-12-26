//! A Caddyfile is imported, the result runs in the HTTP service of UniProxy, and requests go through it to servers
//! that say what they have got.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdListener, TcpStream};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use uniproxy_config::model::{Address, Config};
use uniproxy_http::{HttpOptions, HttpService, Worker, serve_http};
use uniproxy_import_caddy::{Conversion, Diagnostic, Nowhere, Severity, convert};
use uniproxy_rt::{self as rt, LocalAccept, TcpListener};

pub fn conv(src: &str) -> Conversion {
    convert(src, "Caddyfile", &Nowhere)
}

/// Without errors: the configuration, what has been said, and the text.
pub fn ok(src: &str) -> (Config, Vec<Diagnostic>, String) {
    let c = conv(src);
    let errors: Vec<&Diagnostic> = c.diagnostics.iter().filter(|d| d.severity == Severity::Error).collect();
    assert!(errors.is_empty(), "{errors:#?}\n{src}");
    let yaml = c.yaml.expect("no errors, and no configuration");
    let cfg = uniproxy_config::from_yaml(&yaml, "uniproxy.yaml").unwrap_or_else(|e| panic!("{e:?}\n{yaml}"));
    starts(&cfg, &yaml);
    (cfg, c.diagnostics, yaml)
}

/// What only the service sees: names that no route has, rules that do not go together. Names of servers are not
/// looked up.
pub fn starts(cfg: &Config, yaml: &str) {
    let addr = |a: &Address| Ok(if let Address::Ip(addr) = a { *addr } else { "127.0.0.1:9".parse().unwrap() });
    // (Certificates that a test names are nowhere.)
    if let Err(e) = HttpService::build(cfg, HttpOptions::default(), addr)
        && !e.to_string().contains("No such file")
    {
        panic!("{e}\n{yaml}");
    }
}

pub fn yaml(src: &str) -> String {
    ok(src).2
}

/// With an error at `line` that says `what`, and without a configuration.
pub fn refused(src: &str, line: usize, what: &str) {
    let c = conv(src);
    assert!(c.yaml.is_none(), "imported:\n{}\n{src}", c.yaml.unwrap_or_default());
    let found = c.diagnostics.iter().any(|d| d.severity == Severity::Error && d.line == line && d.message.contains(what));
    assert!(found, "no error in line {line} with {what:?}: {:#?}\n{src}", c.diagnostics);
}

pub fn warned(src: &str, line: usize, what: &str) {
    let (_, said, _) = ok(src);
    assert!(said.iter().any(|d| d.severity == Severity::Warning && d.line == line && d.message.contains(what)), "no warning in line {line} with {what:?}: {said:#?}\n{src}");
}

/// The body of one site, `:80`, with these lines.
pub fn site(lines: &str) -> String {
    format!(":80 {{\n{lines}\n}}\n")
}

/// A server that answers with its name, a line for each field that it has got, and `fields` in the head.
pub fn server(name: &str, status: &str, fields: &str) -> SocketAddr {
    let l = StdListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (name, status, fields) = (name.to_owned(), status.to_owned(), fields.to_owned());
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let (name, status, fields) = (name.clone(), status.clone(), fields.clone());
            std::thread::spawn(move || {
                let mut got = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    while let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&got[..end]).into_owned();
                        got.drain(..end + 4);
                        let body = format!("{name}\n{}\n", head.replace("\r\n", "\n"));
                        let length = if head.starts_with("HEAD ") { String::new() } else { body.clone() };
                        let answer = format!("HTTP/1.1 {status}\r\ncontent-length: {}\r\n{fields}\r\n{length}", body.len());
                        if s.write_all(answer.as_bytes()).is_err() {
                            return;
                        }
                    }
                    match s.read(&mut buf) {
                        Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
            });
        }
    });
    addr
}

/// Files in a directory of the test's own, removed at its end.
pub struct Dir(pub PathBuf);

impl Dir {
    pub fn new(name: &str, files: &[(&str, &str)]) -> Dir {
        let dir = std::env::temp_dir().join(format!("uniproxy-caddy-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (file, text) in files {
            let path = dir.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        // (The temporary directory of macOS is a link.)
        Dir(dir.canonicalize().unwrap())
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What came back.
#[derive(Debug, Clone)]
pub struct Answer {
    pub status: u16,
    pub head: String,
    pub body: String,
}

impl Answer {
    pub fn all(&self, name: &str) -> Vec<String> {
        let of = |l: &str| l.split_once(':').filter(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_owned());
        self.head.lines().skip(1).filter_map(of).collect()
    }

    pub fn header(&self, name: &str) -> Option<String> {
        self.all(name).into_iter().next()
    }

    /// The name of the server that has answered.
    pub fn by(&self) -> &str {
        self.body.lines().next().unwrap_or("")
    }

    /// The target of the request that the server has got.
    pub fn target(&self) -> &str {
        self.body.lines().nth(1).and_then(|l| l.split(' ').nth(1)).unwrap_or("")
    }

    /// A field that the server has got.
    pub fn got(&self, name: &str) -> Option<String> {
        self.body.lines().skip(2).filter_map(|l| l.split_once(':')).find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_owned())
    }
}

/// A running proxy.
pub struct Proxy {
    addr: SocketAddr,
    stop: Arc<std::sync::atomic::AtomicBool>,
    pub yaml: String,
}

impl Proxy {
    /// Imports `src` and runs what comes of it.
    pub fn of(src: &str) -> Proxy {
        let (cfg, _, yaml) = ok(src);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (send, recv) = mpsc::channel();
        let (stopped, text) = (stop.clone(), yaml.clone());
        std::thread::spawn(move || {
            rt::block_on(async move {
                let svc = HttpService::build(&cfg, HttpOptions::default(), |a| match a {
                    Address::Ip(addr) => Ok(*addr),
                    other => Err(format!("{other:?}")),
                });
                let svc = Arc::new(svc.unwrap_or_else(|e| panic!("{e}\n{text}")));
                let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
                send.send(l.local_addr().unwrap()).unwrap();
                rt::spawn(serve_http(LocalAccept::Own(l), Rc::new(Worker::new(svc, 0, None))));
                while !stopped.load(std::sync::atomic::Ordering::Relaxed) {
                    rt::sleep(Duration::from_millis(10)).await;
                }
            });
        });
        let addr = recv.recv_timeout(Duration::from_secs(20)).unwrap_or_else(|_| panic!("the proxy has not started:\n{yaml}"));
        Proxy { addr, stop, yaml }
    }

    /// The answer to `line`, a method and a target, with `fields` (each with its line break).
    pub fn ask(&self, line: &str, fields: &str) -> Answer {
        self.maybe(line, fields).unwrap_or_else(|| panic!("no answer to {line}\n{}", self.yaml))
    }

    pub fn maybe(&self, line: &str, fields: &str) -> Option<Answer> {
        let host = if fields.to_ascii_lowercase().contains("host:") { "" } else { "Host: a.test\r\n" };
        let mut s = TcpStream::connect(self.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(format!("{line} HTTP/1.1\r\n{host}{fields}Connection: close\r\n\r\n").as_bytes()).ok()?;
        let mut all = Vec::new();
        let _ = s.read_to_end(&mut all);
        let end = all.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head = String::from_utf8_lossy(&all[..end]).into_owned();
        let status = head.split(' ').nth(1)?.parse().ok()?;
        Some(Answer { status, head, body: String::from_utf8_lossy(&all[end + 4..]).into_owned() })
    }

    pub fn get(&self, path: &str) -> Answer {
        self.ask(&format!("GET {path}"), "")
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}
