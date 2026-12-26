//! A small DNS server, over UDP and TCP, whose answers a test changes as it goes.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TYPE_A: u16 = 1;
const TYPE_SRV: u16 = 33;

/// A record without its owner: type and data.
#[derive(Clone)]
pub struct Record(u16, Vec<u8>);

pub fn a(ip: [u8; 4]) -> Record {
    Record(TYPE_A, ip.to_vec())
}

pub fn srv(weight: u16, port: u16, target: &str) -> Record {
    let numbers = [1, weight, port].into_iter().flat_map(u16::to_be_bytes);
    Record(TYPE_SRV, numbers.chain(labels(target)).collect())
}

/// A TXT record of one character string per part.
pub fn txt(parts: &[&[u8]]) -> Record {
    let mut data = Vec::new();
    for p in parts {
        data.push(p.len() as u8);
        data.extend_from_slice(p);
    }
    Record(16, data)
}

pub type Zone = HashMap<&'static str, Vec<Record>>;

#[derive(Default)]
struct State {
    zone: Zone,
    /// The port each query came from.
    ports: Vec<u16>,
    silent: bool,
    /// Sent before every true answer: with a wrong id, and to another question.
    forged: Option<Record>,
}

pub struct NameServer {
    pub addr: SocketAddr,
    state: Arc<Mutex<State>>,
}

impl NameServer {
    pub fn start(zone: Zone) -> NameServer {
        // The same port for both protocols.
        let (udp, tcp) = std::iter::repeat_with(|| {
            let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            let tcp = TcpListener::bind(udp.local_addr().unwrap());
            (udp, tcp)
        })
        .find_map(|(udp, tcp)| Some((udp, tcp.ok()?)))
        .unwrap();
        let addr = udp.local_addr().unwrap();
        let state = Arc::new(Mutex::new(State { zone, ..State::default() }));
        let (for_udp, for_tcp) = (state.clone(), state.clone());
        std::thread::spawn(move || serve_udp(&udp, &for_udp));
        std::thread::spawn(move || serve_tcp(&tcp, &for_tcp));
        NameServer { addr, state }
    }

    /// Without records there is no such name.
    pub fn set(&self, name: &'static str, records: Vec<Record>) {
        self.state.lock().unwrap().zone.insert(name, records);
    }

    pub fn stop_answering(&self) {
        self.state.lock().unwrap().silent = true;
    }

    pub fn forge_first(&self, record: Record) {
        self.state.lock().unwrap().forged = Some(record);
    }

    pub fn ports(&self) -> Vec<u16> {
        self.state.lock().unwrap().ports.clone()
    }

    /// Waits for `n` more queries, and for their answers to be taken in.
    pub fn after_queries(&self, n: usize) {
        let (goal, started) = (self.ports().len() + n, Instant::now());
        while self.ports().len() < goal {
            assert!(started.elapsed() < Duration::from_secs(5), "no more queries");
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(60));
    }
}

fn serve_udp(socket: &UdpSocket, state: &Mutex<State>) {
    let mut buf = [0u8; 2048];
    loop {
        let Ok((n, from)) = socket.recv_from(&mut buf) else { return };
        let (query, forged, silent) = {
            let mut s = state.lock().unwrap();
            s.ports.push(from.port());
            (buf[..n].to_vec(), s.forged.clone(), s.silent)
        };
        if silent {
            continue;
        }
        if let Some(record) = forged {
            let mut other_id = query.clone();
            other_id[0] ^= 0xff;
            let mut other_name = query.clone();
            other_name[13] ^= 0x01;
            for q in [other_id, other_name] {
                socket.send_to(&answer(&q, std::slice::from_ref(&record)), from).unwrap();
            }
        }
        let mut reply = answer(&query, &records(state, &query));
        if reply.len() > 1232 {
            reply = answer(&query, &[]);
            reply[2] |= 0x02; // truncated
            reply[3] &= 0xf0; // and no error
        }
        socket.send_to(&reply, from).unwrap();
    }
}

fn serve_tcp(listener: &TcpListener, state: &Mutex<State>) {
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { return };
        let mut len = [0u8; 2];
        s.read_exact(&mut len).unwrap();
        let mut query = vec![0u8; usize::from(u16::from_be_bytes(len))];
        s.read_exact(&mut query).unwrap();
        let reply = answer(&query, &records(state, &query));
        s.write_all(&(reply.len() as u16).to_be_bytes()).unwrap();
        // In two pieces: a reader has to put them together.
        let (one, two) = reply.split_at(reply.len() / 2);
        s.write_all(one).unwrap();
        s.flush().unwrap();
        std::thread::sleep(Duration::from_millis(5));
        s.write_all(two).unwrap();
    }
}

/// The records for the question of `query`.
fn records(state: &Mutex<State>, query: &[u8]) -> Vec<Record> {
    let end = question_end(query);
    let kind = u16::from_be_bytes([query[end - 4], query[end - 3]]);
    let state = state.lock().unwrap();
    let of_name = state.zone.iter().find(|(name, _)| labels(name) == query[12..end - 4]);
    of_name.map_or_else(Vec::new, |(_, r)| r.iter().filter(|r| r.0 == kind).cloned().collect())
}

fn question_end(query: &[u8]) -> usize {
    let mut at = 12;
    while query[at] != 0 {
        at += 1 + usize::from(query[at]);
    }
    at + 5
}

/// An answer to `query`; without records, "no such name".
fn answer(query: &[u8], records: &[Record]) -> Vec<u8> {
    let mut out = query[..2].to_vec();
    out.extend([0x81, if records.is_empty() { 0x83 } else { 0x80 }]);
    out.extend([0, 1]);
    out.extend((records.len() as u16).to_be_bytes());
    out.extend([0, 0, 0, 0]);
    out.extend(&query[12..question_end(query)]);
    for Record(kind, data) in records {
        out.extend([0xc0, 12]); // the name of the question
        out.extend(kind.to_be_bytes());
        out.extend([0, 1, 0, 0, 0, 60]);
        out.extend((data.len() as u16).to_be_bytes());
        out.extend(data);
    }
    out
}

fn labels(name: &str) -> Vec<u8> {
    let mut out: Vec<u8> = name.split('.').flat_map(|l| std::iter::once(l.len() as u8).chain(l.bytes())).collect();
    out.push(0);
    out
}
