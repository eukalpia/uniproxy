//! The agent check: one connection and one line of reply every `inter`, applied to the server.

use std::net::SocketAddr;
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_config::model::AgentCheck;
use uniproxy_rt::{self as rt, note};

use super::http_probe::recv_into;
use crate::agent::{self, AgentReply, REPLY_LIMIT};
use crate::lb::Server;
use crate::way::Way;

/// Agent check loop: one connect, one line, every `inter`. Failures keep the last state. Ends when
/// the server has been taken out of its pool. The log gets a line when something changes, not one for
/// each check.
pub(super) async fn agent_loop(server: &Server, a: &AgentCheck, timeout: Duration, way: &Way) {
    let mut trouble: Option<String> = None;
    while !server.is_gone() {
        let started = rt::now();
        if server.is_placed() && server.agent_enabled() {
            let now = match agent_once(server, a, timeout, way).await {
                Ok(reply) => {
                    agent::apply(server, &reply);
                    reply.problem.map(|word| format!("says something that is not understood: {word:?}"))
                }
                Err(why) => Some(format!("failed: {why}")),
            };
            if now != trouble {
                match &now {
                    Some(what) => note!("agent check for server {} {what}", server.name()),
                    None => note!("agent check for server {} is well again", server.name()),
                }
                trouble = now;
            }
        }
        rt::sleep_until(started + a.inter).await;
    }
}

pub(super) async fn agent_once(server: &Server, a: &AgentCheck, timeout: Duration, way: &Way) -> Result<AgentReply, String> {
    // `agent-addr` names the agent's address; without it the agent is on the server's.
    // What the operator has said since then counts.
    let said = server.checks_elsewhere();
    let ip = match said.agent_addr.or(a.addr) {
        Some(ip) => ip,
        None => server.addr().ip().ok_or("the server is a unix socket: there is no port next to it")?,
    };
    let addr = SocketAddr::new(ip, said.agent_port.unwrap_or(a.port));
    let send = said.agent_send.as_deref().or(a.send.as_deref()).filter(|text| !text.is_empty());
    let exchange = async {
        let stream = way.open(addr.into()).await.map_err(|e| format!("connect: {e}"))?;
        if let Some(send) = send {
            let (r, _) = stream.send_all(Buf::from_vec(send.to_vec())).await;
            r.map_err(|e| format!("write: {e}"))?;
        }
        let mut acc = Vec::new();
        loop {
            if recv_into(&stream, &mut acc, REPLY_LIMIT).await? == 0 || acc.contains(&b'\n') || acc.len() >= REPLY_LIMIT {
                break;
            }
        }
        let end = acc.iter().position(|&b| b == b'\n').unwrap_or(acc.len());
        agent::parse_reply(&acc[..end]).map_err(|e| format!("bad reply: {e:?}"))
    };
    match rt::timeout(timeout, exchange).await {
        Ok(r) => r,
        Err(_) => Err(format!("no reply within {timeout:?}")),
    }
}
