//! The TXT lookup of `challenge-ready dns`: the servers of the `dns` section are asked in turn, and
//! the first that answers decides. A reply that is not ours is skipped until the time is up.

use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use uniproxy_acme::{LookupFuture, TxtLookup, TxtSource};
use uniproxy_buf::Buf;
use uniproxy_dns::{Name, TxtError, TxtQuery};
use uniproxy_rt as rt;

/// How long one server has to answer.
const PATIENCE: Duration = Duration::from_secs(3);

/// The lookup over the servers of the configuration.
pub(super) struct Servers(Vec<SocketAddr>);

/// The lookup of a client, over `servers` (empty: every lookup fails).
pub(super) fn source(servers: Vec<SocketAddr>) -> TxtSource {
    TxtSource(Rc::new(Servers(servers)))
}

impl TxtLookup for Servers {
    fn lookup(&self, name: &str) -> LookupFuture {
        let servers = self.0.clone();
        let name = name.to_string();
        Box::pin(async move { lookup(&servers, &name).await })
    }
}

/// A transaction id that differs from the last one, from the clock and a counter.
fn next_id() -> u16 {
    static COUNTER: AtomicU16 = AtomicU16::new(0);
    let clock = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.subsec_nanos() as u16);
    clock ^ COUNTER.fetch_add(0x9e37, Ordering::Relaxed)
}

async fn lookup(servers: &[SocketAddr], name: &str) -> Result<Vec<Vec<u8>>, String> {
    let wire = Name::parse(name).map_err(|e| format!("{name}: {e:?}"))?;
    let query = TxtQuery::new(wire, next_id());
    let datagram = query.datagram();
    let mut last = "no server is configured in dns".to_string();
    for &server in servers {
        let socket = match rt::UdpSocket::connect(server) {
            Ok(s) => s,
            Err(e) => {
                last = format!("{server}: {e}");
                continue;
            }
        };
        if let Err(e) = socket.send(Buf::from_vec(datagram.clone())).await.0 {
            last = format!("{server}: {e}");
            continue;
        }
        let answer = rt::timeout(PATIENCE, async {
            loop {
                let (r, buf) = socket.recv(rt::buf_pool().get()).await;
                r?;
                match query.answer(buf.as_slice()) {
                    Err(TxtError::Mismatch | TxtError::Malformed) => continue,
                    other => return Ok::<_, std::io::Error>(other),
                }
            }
        })
        .await;
        match answer {
            Ok(Ok(Ok(values))) => return Ok(values),
            Ok(Ok(Err(e))) => last = format!("{server}: {e:?}"),
            Ok(Err(e)) => last = format!("{server}: {e}"),
            Err(_) => last = format!("{server}: no answer"),
        }
    }
    Err(last)
}

#[cfg(test)]
#[allow(dead_code)]
#[path = "../../../uniproxy-core/tests/support/dns.rs"]
mod name_server;

#[cfg(test)]
mod tests {
    use super::name_server::{NameServer, txt};
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn the_values_come_from_a_real_name_server_and_a_missing_name_is_an_error() {
        let mut zone = HashMap::new();
        zone.insert("_acme-challenge.shop.example.com", vec![txt(&[b"abc", b"def"]), txt(&[b"other"])]);
        let ns = NameServer::start(zone);
        let servers = vec![ns.addr];
        let got = rt::block_on(async { source(servers.clone()).0.lookup("_acme-challenge.shop.example.com").await });
        assert_eq!(got, Ok(vec![b"abcdef".to_vec(), b"other".to_vec()]));
        let missing = rt::block_on(async { source(servers).0.lookup("_acme-challenge.nope.example.com").await });
        assert!(missing.is_err(), "{missing:?}");
    }

    #[test]
    fn no_configured_server_is_an_error_at_once() {
        let got = rt::block_on(async { source(Vec::new()).0.lookup("_acme-challenge.example.com").await });
        assert!(got.is_err());
    }
}
