//! A check over UDP: one datagram, and an answer that looks right (`health.udp`, `health.dns`). There
//! is no connection to see: a server that says nothing has failed, and one whose port is closed says so.

use std::time::Duration;

use uniproxy_config::model::CheckKind;
use uniproxy_dns::Name;
use uniproxy_dns::wire::encode_query;
use uniproxy_rt::{self as rt, UdpSocket};

use super::http_probe::contains;
use super::{CheckParams, Outcome, Vars, target};
use crate::lb::Server;

/// What is asked, and which answer is good.
#[derive(Debug, Clone)]
pub enum UdpProbe {
    Bytes { send: Vec<u8>, begins: Vec<u8>, contains: Vec<u8> },
    /// A query for the address of a name. Any answer to it is good: the server is there and works.
    Dns(Name),
}

/// The type `A` of a query, and how long an answer may be.
const ADDRESS: u16 = 1;
const ANSWER: u16 = 1232;
/// The header of a DNS message.
const HEADER: usize = 12;

impl UdpProbe {
    /// `None`: `kind` is a check of another sort.
    pub(super) fn of(kind: &CheckKind) -> Option<Result<UdpProbe, String>> {
        match kind {
            CheckKind::Udp { send, begins, contains } => Some(Ok(UdpProbe::Bytes { send: send.clone(), begins: begins.clone(), contains: contains.clone() })),
            CheckKind::Dns { name } => Some(Name::parse(name).map(UdpProbe::Dns).map_err(|e| format!("health.dns {name}: {e:?}"))),
            _ => None,
        }
    }

    fn question(&self) -> Vec<u8> {
        match self {
            UdpProbe::Bytes { send, .. } => send.clone(),
            UdpProbe::Dns(name) => {
                let id = getrandom::u32().map_or(0, |n| n as u16);
                encode_query(id, name, ADDRESS, ANSWER)
            }
        }
    }

    fn is_answer(&self, question: &[u8], said: &[u8]) -> bool {
        match self {
            UdpProbe::Bytes { begins, contains: part, .. } => said.starts_with(begins) && contains(said, part),
            // The same id, and the mark of an answer.
            UdpProbe::Dns(_) => said.len() >= HEADER && said[..2] == question[..2] && said[2] & 0x80 != 0,
        }
    }
}

/// Asks `server` and waits for the answer. What else comes is passed over: the check has a timeout.
pub(super) async fn run(server: &Server, p: &CheckParams, probe: &UdpProbe) -> Result<Outcome, String> {
    let plan = target::plan(server, p, &Vars::default())?;
    let addr = plan.addrs.first().and_then(|a| a.inet()).ok_or("the server has no address for UDP")?;
    let problem = |e: std::io::Error| {
        server.lost();
        format!("Layer4 connection problem: {e}")
    };
    let socket = UdpSocket::connect_with(addr, &plan.way.socket).map_err(problem)?;
    let question = probe.question();
    socket.send(uniproxy_buf::Buf::from_vec(question.clone())).await.0.map_err(problem)?;
    let mut buf = rt::buf_pool().get();
    loop {
        buf.clear();
        let (got, back) = socket.recv(buf).await;
        buf = back;
        got.map_err(problem)?;
        if probe.is_answer(&question, buf.as_slice()) {
            return Ok(Outcome::Pass);
        }
        // Somebody who sends without end does not keep the thread.
        rt::sleep(Duration::from_millis(1)).await;
    }
}
