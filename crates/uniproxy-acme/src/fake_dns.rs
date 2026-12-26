//! A name server for the tests, over UDP and TCP at one port: the resolver, the server of the zones, and one that
//! takes signed updates, all in one. A test changes what it says while it runs.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::{Arc, Mutex, MutexGuard};

use uniproxy_dns::Name;
use uniproxy_dns::wire::{Message, RData, TYPE_A, TYPE_CNAME, TYPE_NS, TYPE_SOA, TYPE_TXT};

use crate::tsig::{Tsig, tests as signed};

/// The one server of all zones.
const SERVER: &str = "ns.fake.test";

#[derive(Default)]
pub(crate) struct State {
    /// The names where a zone begins.
    pub zones: Vec<&'static str>,
    pub aliases: BTreeMap<&'static str, &'static str>,
    pub txt: BTreeMap<String, Vec<String>>,
    /// So many questions for TXT are answered as if there was nothing yet.
    pub slow: u32,
    pub silent: bool,
    /// Updates that are signed with this are taken.
    pub key: Option<Tsig>,
    /// The code of the answers to updates, if they are refused.
    pub refuses: u8,
    /// Answers to updates have no signature.
    pub unsigned: bool,
    /// How many times TXT was asked for.
    pub looks: u32,
}

pub(crate) struct FakeDns {
    pub addr: SocketAddr,
    state: Arc<Mutex<State>>,
}

fn wire(name: &str) -> Vec<u8> {
    Name::parse(name).unwrap().as_wire().to_vec()
}

impl FakeDns {
    pub fn start(state: State) -> FakeDns {
        let (udp, tcp) = std::iter::repeat_with(|| {
            let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            let tcp = TcpListener::bind(udp.local_addr().unwrap());
            (udp, tcp)
        })
        .find_map(|(udp, tcp)| Some((udp, tcp.ok()?)))
        .unwrap();
        let addr = udp.local_addr().unwrap();
        let state = Arc::new(Mutex::new(state));
        let (of_udp, of_tcp) = (state.clone(), state.clone());
        std::thread::spawn(move || {
            let mut buf = [0; 4096];
            while let Ok((n, from)) = udp.recv_from(&mut buf) {
                if let Some(answer) = answer(&mut lock(&of_udp), &buf[..n]) {
                    let _ = udp.send_to(&answer, from);
                }
            }
        });
        std::thread::spawn(move || {
            for stream in tcp.incoming() {
                let Ok(mut s) = stream else { return };
                let mut len = [0; 2];
                if s.read_exact(&mut len).is_err() {
                    continue;
                }
                let mut message = vec![0; usize::from(u16::from_be_bytes(len))];
                if s.read_exact(&mut message).is_ok()
                    && let Some(answer) = answer(&mut lock(&of_tcp), &message)
                {
                    let _ = s.write_all(&[&(answer.len() as u16).to_be_bytes(), &answer[..]].concat());
                }
            }
        });
        FakeDns { addr, state }
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    pub fn shared(&self) -> Arc<Mutex<State>> {
        self.state.clone()
    }

    /// The values at `name`.
    pub fn txt(&self, name: &str) -> Vec<String> {
        self.state().txt.get(name).cloned().unwrap_or_default()
    }

    /// What asks this server for everything.
    pub fn net(&self) -> crate::DnsNet {
        crate::DnsNet::new(vec![self.addr]).with_port(self.addr.port())
    }
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(|p| p.into_inner())
}

fn answer(state: &mut State, message: &[u8]) -> Option<Vec<u8>> {
    if state.silent {
        return None;
    }
    let m = Message::decode(message).ok()?;
    if m.header.opcode == 5 {
        return Some(update(state, &m, message));
    }
    let q = &m.questions[0];
    let name = q.name.to_string();
    let soa = |zone: &str| (zone.to_owned(), TYPE_SOA, [wire(SERVER), wire("root.fake.test"), vec![0; 20]].concat());
    let mut answers: Vec<(String, u16, Vec<u8>)> = Vec::new();
    let mut authority = Vec::new();
    match q.qtype {
        TYPE_CNAME => answers.extend(state.aliases.get(name.as_str()).map(|to| (name.clone(), TYPE_CNAME, wire(to)))),
        TYPE_SOA => match state.zones.iter().find(|z| **z == name) {
            Some(zone) => answers.push(soa(zone)),
            None => {
                let above = |z: &&&str| name.ends_with(&format!(".{z}"));
                authority.extend(state.zones.iter().filter(above).max_by_key(|z| z.len()).map(|z| soa(z)));
            }
        },
        TYPE_NS if state.zones.contains(&name.as_str()) => answers.push((name.clone(), TYPE_NS, wire(SERVER))),
        TYPE_A if name == SERVER => answers.push((name.clone(), TYPE_A, vec![127, 0, 0, 1])),
        TYPE_TXT => {
            state.looks += 1;
            if state.slow > 0 {
                state.slow -= 1;
            } else {
                let text = |v: &String| (name.clone(), TYPE_TXT, [&[v.len() as u8], v.as_bytes()].concat());
                answers.extend(state.txt.get(&name).into_iter().flatten().map(text));
            }
        }
        _ => {}
    }
    let end = 12 + q.name.as_wire().len() + 4;
    let mut out = vec![message[0], message[1], 0x84, 0, 0, 1, 0, answers.len() as u8, 0, authority.len() as u8, 0, 0];
    out.extend_from_slice(&message[12..end]);
    for (owner, kind, data) in answers.iter().chain(&authority) {
        out.extend_from_slice(&wire(owner));
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
    }
    Some(out)
}

fn update(state: &mut State, m: &Message, message: &[u8]) -> Vec<u8> {
    let plain = |code: u8| vec![message[0], message[1], 0xa8, code, 0, 0, 0, 0, 0, 0, 0, 0];
    let Some(key) = state.key.take() else { return plain(4) };
    let known = signed::is_signed(&key, message);
    let zone = m.questions[0].name.to_string();
    let code = match state.refuses {
        _ if !known => 9,
        0 if !state.zones.contains(&zone.as_str()) => 9,
        code => code,
    };
    for r in m.authority.iter().filter(|_| code == 0) {
        let RData::Txt(strings) = &r.data else { continue };
        let value = String::from_utf8(strings.concat()).unwrap();
        let values = state.txt.entry(r.name.to_string()).or_default();
        match r.class {
            1 if !values.contains(&value) => values.push(value),
            254 => values.retain(|v| *v != value),
            _ => {}
        }
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let answer = if known && !state.unsigned { signed::answered(&key, message, code, now) } else { plain(code) };
    state.key = Some(key);
    answer
}
