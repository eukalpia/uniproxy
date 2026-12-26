//! Updates of a zone by RFC 2136, as BIND, Knot and PowerDNS take them, signed with a shared key (TSIG).
//! They go over TCP: an address cannot be forged there, and nothing is lost on the way without a word.

use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use uniproxy_dns::Name;
use uniproxy_dns::update::{Change, OPCODE_UPDATE, encode_txt_update};
use uniproxy_dns::wire::{Message, RCODE_NOERROR, RCODE_SERVFAIL};

use super::TTL;
use crate::dns_net::{DnsNet, Record, over_tcp, parse, random_id};
use crate::error::Error;
use crate::tsig::{Tsig, TsigAlg};

/// For one update with its answer.
const PATIENCE: Duration = Duration::from_secs(10);
const TRIES: u32 = 3;

pub(super) struct Rfc2136 {
    server: SocketAddr,
    tsig: Tsig,
    zone: Option<Name>,
    net: DnsNet,
}

/// Why an update did not come to an end.
enum Trouble {
    /// Another attempt may help.
    ForNow(String),
    ForGood(String),
}

impl Rfc2136 {
    pub fn new(server: SocketAddr, key: &str, alg: TsigAlg, secret: &[u8], zone: Option<&str>, net: DnsNet) -> Result<Rfc2136, Error> {
        if secret.is_empty() {
            return Err(Error::Config("rfc2136: the secret is empty".into()));
        }
        Ok(Rfc2136 { server, tsig: Tsig::new(parse(key)?, alg, secret), zone: zone.map(parse).transpose()?, net })
    }

    pub fn server(&self) -> SocketAddr {
        self.server
    }

    pub async fn add(&self, record: &Record, limit: Instant) -> Result<(), Error> {
        self.change(record, Change::Add { ttl: TTL }, limit).await
    }

    pub async fn remove(&self, record: &Record, limit: Instant) -> Result<(), Error> {
        self.change(record, Change::Remove, limit).await
    }

    /// The zone of `name`: as the operator says, as the server says, or as the DNS does.
    async fn zone(&self, name: &Name) -> Result<Name, Error> {
        match &self.zone {
            Some(zone) if name.is_in(zone) => Ok(zone.clone()),
            Some(zone) => Err(Error::Failed(format!("rfc2136: {name} is not in the zone {zone} of the configuration"))),
            None => match self.net.zone_at(self.server, name).await {
                Some(zone) => Ok(zone),
                None => self.net.zone(name).await,
            },
        }
    }

    /// (To add or to remove a record twice is the same as once.)
    async fn change(&self, record: &Record, change: Change, limit: Instant) -> Result<(), Error> {
        let name = parse(&record.name)?;
        let zone = self.zone(&name).await?;
        let mut pause = Duration::from_secs(1);
        let mut tries = 1;
        loop {
            let why = match self.send(&zone, &name, record, change).await {
                Ok(()) => return Ok(()),
                Err(Trouble::ForNow(_)) if tries < TRIES && Instant::now() + pause < limit => {
                    uniproxy_rt::sleep(pause).await;
                    (tries, pause) = (tries + 1, pause * 2);
                    continue;
                }
                Err(Trouble::ForNow(why) | Trouble::ForGood(why)) => why,
            };
            return Err(Error::Failed(format!("rfc2136: {}: update of {zone}: {why}", self.server)));
        }
    }

    async fn send(&self, zone: &Name, name: &Name, record: &Record, change: Change) -> Result<(), Trouble> {
        let id = random_id().map_err(Trouble::ForNow)?;
        let mut message = encode_txt_update(id, zone, name, record.value.as_bytes(), change);
        let mac = self.tsig.sign(&mut message, now());
        let answer = uniproxy_rt::timeout(PATIENCE, over_tcp(self.server, &message)).await;
        let answer = answer.map_err(|_| Trouble::ForNow("no answer".into()))?.map_err(|e| Trouble::ForNow(e.to_string()))?;
        read_answer(&answer, id, &self.tsig, &mac, now())
    }
}

/// Whether the answer to the update `id`, signed with `mac`, says that it is done.
fn read_answer(answer: &[u8], id: u16, tsig: &Tsig, mac: &[u8], now: u64) -> Result<(), Trouble> {
    let (header, _) = Message::decode_questions(answer).map_err(|e| Trouble::ForGood(format!("a broken answer: {e:?}")))?;
    if header.id != id || !header.response || header.opcode != OPCODE_UPDATE {
        return Err(Trouble::ForGood("the answer is to something else".into()));
    }
    let signed = tsig.check(answer, mac, now);
    match (header.rcode, signed) {
        (RCODE_NOERROR, Ok(())) => Ok(()),
        (RCODE_SERVFAIL, _) => Err(Trouble::ForNow(rcode(header.rcode))),
        // A refusal may come without a signature: then its reason is no more than a hint.
        (code, Ok(())) => Err(Trouble::ForGood(rcode(code))),
        (RCODE_NOERROR, Err(e)) => Err(Trouble::ForGood(e)),
        (code, Err(e)) => Err(Trouble::ForGood(format!("{} ({e})", rcode(code)))),
    }
}

fn rcode(code: u8) -> String {
    match code {
        1 => "FORMERR: the server does not understand it".into(),
        2 => "SERVFAIL: the server cannot do it now".into(),
        4 => "NOTIMP: the server takes no updates".into(),
        5 => "REFUSED: the key may not change this name".into(),
        9 => "NOTAUTH: the server does not serve the zone, or does not take the key".into(),
        10 => "NOTZONE: the name is not in the zone".into(),
        other => format!("error {other}"),
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// For the fuzz target.
pub(crate) fn takes_answer(answer: &[u8]) -> bool {
    let Ok(key) = Name::parse("key") else { return false };
    read_answer(answer, 7, &Tsig::new(key, TsigAlg::HmacSha256, b"secret"), &[0; 32], 1_700_000_000).is_ok()
}
