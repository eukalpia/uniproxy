//! Sends one mail to one mail server: connect, then the dialogue of [`smtp::Dialogue`], all of it
//! inside one timeout.

use std::net::SocketAddr;
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_config::model::Address;
use uniproxy_rt as rt;

use super::message::{self, Outgoing};
use super::smtp::{Dialogue, Step};
use crate::names::{Names, Target};

/// Sends `mail` to `server` and waits for the server to take it, for `timeout` at most.
pub async fn send(names: &Names, server: &Address, timeout: Duration, mail: &Outgoing) -> Result<(), String> {
    let work = async {
        let addrs = addresses(names, server);
        if addrs.is_empty() {
            return Err("no address for the server yet".to_string());
        }
        let stream = connect_any(&addrs).await?;
        let bytes = message::build(mail);
        let mut dialogue = Dialogue::new(&mail.hostname, &mail.from, &mail.to, &bytes)?;
        converse(&stream, &mut dialogue).await
    };
    match rt::timeout(timeout, work).await {
        Ok(result) => result,
        Err(_) => Err(format!("no end of the dialogue within {timeout:?}")),
    }
}

/// The addresses of a mail server: a literal one, or what its name is found to be.
fn addresses(names: &Names, server: &Address) -> Vec<SocketAddr> {
    match server {
        Address::Ip(a) => vec![*a],
        Address::Name { host, port } => {
            let target = Target::One { host: host.clone(), port: *port };
            names.servers(&target).into_iter().flat_map(|a| a.list).collect()
        }
        Address::Any { .. } | Address::Unix(_) => Vec::new(),
    }
}

/// The first address that accepts the connection; the error of the last one otherwise.
async fn connect_any(addrs: &[SocketAddr]) -> Result<rt::TcpStream, String> {
    let mut last = String::from("no address");
    for &addr in addrs {
        match rt::TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last = format!("connect {addr}: {e}"),
        }
    }
    Err(last)
}

/// Runs the dialogue on the stream until the server takes the mail or the dialogue fails.
async fn converse(stream: &rt::TcpStream, dialogue: &mut Dialogue) -> Result<(), String> {
    let mut step = dialogue.feed(&[]);
    loop {
        match step {
            Step::Write(bytes) => {
                let (sent, _) = stream.send_all(Buf::from_vec(bytes)).await;
                sent.map_err(|e| format!("write: {e}"))?;
                step = dialogue.feed(&[]);
            }
            Step::Delivered(quit) => {
                // The mail is taken; the server's answer to QUIT does not matter.
                let _ = stream.send_all(Buf::from_vec(quit)).await;
                return Ok(());
            }
            Step::Failed(why) => return Err(why),
            Step::Wait => {
                let (got, buf) = stream.recv(rt::buf_pool().get()).await;
                match got {
                    Ok(0) => return Err(dialogue.closed().unwrap_or_else(|| "the connection was closed".into())),
                    Ok(_) => step = dialogue.feed(buf.as_slice()),
                    Err(e) => return Err(format!("read: {e}")),
                }
            }
        }
    }
}
