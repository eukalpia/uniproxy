//! `dns_provider` of the whole program: a webhook writes the record, a name server shows it, the authority is asked
//! then, and the record goes. What a process that was killed has left behind is removed by the next one.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use uniproxy_dns::Name;
use uniproxy_dns::wire::{Message, TYPE_SOA, TYPE_TXT};

use crate::acme_ca::{Ca, start as start_ca};
use crate::support::master::{is_there, kill};
use crate::support::tls::seen;
use crate::support::{Proc, api, free_port};

const BIN: &str = env!("CARGO_BIN_EXE_uniproxy");
const TOKEN: &str = "0123456789abcdef0123456789abcdef";
/// Not of the form that `show env` hides by itself.
const VARIABLE: &str = "DNS_EDITOR";
const SECRET: &str = "h00k-s3cret-of-the-test";

type Records = Arc<Mutex<BTreeMap<String, Vec<String>>>>;

/// A resolver that knows these records and one zone. (Its servers cannot be reached, so the proxy asks here.)
fn name_server(records: Records) -> SocketAddr {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = udp.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0; 2048];
        while let Ok((n, from)) = udp.recv_from(&mut buf) {
            let Ok(m) = Message::decode(&buf[..n]) else { continue };
            let q = &m.questions[0];
            let name = q.name.to_string();
            let wire = |n: &str| Name::parse(n).unwrap().as_wire().to_vec();
            let answers: Vec<(Vec<u8>, Vec<u8>)> = match q.qtype {
                TYPE_SOA if name == "uniproxy-e2e.com" => vec![(wire(&name), [wire("ns.test"), wire("root.test"), vec![0; 20]].concat())],
                TYPE_TXT => records.lock().unwrap().get(&name).into_iter().flatten().map(|v| (wire(&name), [&[v.len() as u8], v.as_bytes()].concat())).collect(),
                _ => Vec::new(),
            };
            let mut out = vec![buf[0], buf[1], 0x81, 0x80, 0, 1, 0, answers.len() as u8, 0, 0, 0, 0];
            out.extend_from_slice(&buf[12..12 + q.name.as_wire().len() + 4]);
            for (owner, data) in answers {
                out.extend_from_slice(&owner);
                out.extend_from_slice(&q.qtype.to_be_bytes());
                out.extend_from_slice(&[0, 1, 0, 0, 0, 60, 0, data.len() as u8]);
                out.extend_from_slice(&data);
            }
            let _ = udp.send_to(&out, from);
        }
    });
    addr
}

/// The webhook: writes into `records`, for whoever knows the secret.
fn hook(records: Records) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let mut text = String::new();
            let mut buf = [0; 4096];
            while !text.ends_with('}') {
                match s.read(&mut buf) {
                    Ok(n @ 1..) => text.push_str(&String::from_utf8_lossy(&buf[..n])),
                    _ => break,
                }
            }
            let field = |key: &str| text.split(&format!("\"{key}\":\"")).nth(1).and_then(|r| r.split('"').next()).unwrap_or_default().to_owned();
            let status = if text.contains(&format!("Authorization: Bearer {SECRET}\r\n")) { "200 OK" } else { "401 Unauthorized" };
            if status.starts_with("200") {
                let (name, value) = (field("fqdn").trim_end_matches('.').to_owned(), field("value"));
                let mut records = records.lock().unwrap();
                let values = records.entry(name).or_default();
                if text.starts_with("POST /present ") {
                    values.push(value);
                } else {
                    values.retain(|v| *v != value);
                }
            }
            let _ = s.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes());
        }
    });
    port
}

struct Setup {
    dir: PathBuf,
    ca: Ca,
    records: Records,
    https: u16,
    admin: u16,
    stderr: PathBuf,
}

fn setup(tag: &str) -> Setup {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("providers-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (http, https, admin) = (free_port(), free_port(), free_port());
    let ca = start_ca(http, &dir.join("roots.pem"), false);
    let records = Records::default();
    let (dns, hook) = (name_server(records.clone()), hook(records.clone()));
    let text = format!(
        "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\", admin: \"127.0.0.1:{admin}\" }}\n\
         api: {{ token: {TOKEN} }}\nlog: {{ access: off }}\ndns: {{ servers: [\"{dns}\"] }}\n\
         tls: {{ acme_ca: \"{}\", storage: storage }}\n\
         sites:\n  \"*.wild.uniproxy-e2e.com\":\n    to: \"127.0.0.1:9\"\n    health: off\n    \
         tls: {{ dns_provider: {{ webhook: {{ url: \"http://127.0.0.1:{hook}\", token: \"env:{VARIABLE}\" }} }} }}\n",
        ca.url
    );
    std::fs::write(dir.join("uniproxy.yaml"), text).unwrap();
    let stderr = dir.join("stderr.txt");
    Setup { dir, ca, records, https, admin, stderr }
}

impl Setup {
    fn start(&self) -> Proc {
        let said = std::fs::OpenOptions::new().create(true).append(true).open(&self.stderr).unwrap();
        let mut c = Command::new(BIN);
        c.arg("-c").arg(self.dir.join("uniproxy.yaml")).args(["--threads", "2"]);
        c.env("UNIPROXY_ACME_CA_ROOT", self.dir.join("roots.pem")).env(VARIABLE, SECRET);
        Proc(c.stdout(Stdio::null()).stderr(said).spawn().unwrap())
    }

    fn values(&self) -> Vec<String> {
        self.records.lock().unwrap().get("_acme-challenge.wild.uniproxy-e2e.com").cloned().unwrap_or_default()
    }

    fn said(&self) -> String {
        std::fs::read_to_string(&self.stderr).unwrap_or_default()
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("the proxy said:\n{}", self.said());
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
    let began = Instant::now();
    while !ok() {
        assert!(began.elapsed() < Duration::from_secs(40), "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_wildcard_is_proved_by_the_provider_of_its_site_and_the_secret_is_not_shown() {
    let s = setup("wildcard");
    let _proxy = s.start();
    wait_for("the certificate", || seen(s.https, "a.wild.uniproxy-e2e.com").is_some());
    assert_eq!(s.ca.state.lock().unwrap().challenge_posts, ["dns *.wild.uniproxy-e2e.com"], "though the section asks over HTTP");
    wait_for("the record goes", || s.values().is_empty());

    let env = api(s.admin, TOKEN, "show env");
    assert!(env.contains(&format!("{VARIABLE}=<hidden>")), "{env}");
    for text in [env, api(s.admin, TOKEN, "show ssl cert"), api(s.admin, TOKEN, "acme status"), s.said()] {
        assert!(!text.contains(SECRET), "{text}");
    }
}

#[test]
fn what_a_killed_process_has_left_in_the_dns_is_removed_by_the_next_one() {
    let s = setup("killed");
    let others = "v=spf1 -all".to_owned();
    s.records.lock().unwrap().insert("_acme-challenge.wild.uniproxy-e2e.com".into(), vec![others.clone()]);
    // The authority does not come to an end, so the record is there.
    s.ca.state.lock().unwrap().hold = true;
    let mut proxy = s.start();
    wait_for("the order waits for the authority", || !s.ca.state.lock().unwrap().challenge_posts.is_empty());
    let left = s.values();
    assert_eq!(left.len(), 2);
    // The master first: it would start another worker.
    proxy.0.kill().unwrap();
    proxy.0.wait().unwrap();
    let worker = s.said().split("running worker ").nth(1).and_then(|r| r.split_whitespace().next()?.parse().ok()).expect("a worker");
    kill("-KILL", worker);
    wait_for("the worker is dead", || !is_there(worker));
    assert_eq!(s.values(), left);

    let _proxy = s.start();
    wait_for("the old record is removed", || !s.values().contains(&left[1]));
    assert!(s.values().contains(&others));
    wait_for("it is told", || s.said().contains("that an earlier order has left is removed"));
}
