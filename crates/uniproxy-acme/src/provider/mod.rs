//! Whoever writes the TXT records of dns-01 into the DNS: an API of the provider, a name server that takes
//! updates (RFC 2136), or a helper of the operator over HTTP.
//!
//! A provider adds one record beside those that are there, and removes that one and no other: a record is
//! known by its name and its value, which is a digest that only this server has asked for.

mod acme_dns;
mod api;
mod cloudflare;
mod rfc2136;
mod webhook;

use std::fmt;
use std::net::SocketAddr;
use std::time::Instant;

use uniproxy_dns::Name;
use uniproxy_tls::RootsChoice;

use crate::dns_net::{DnsNet, Record};
use crate::error::Error;
use crate::http::parse_own_url;
use crate::tsig::TsigAlg;

pub use acme_dns::Accounts;
pub(crate) use rfc2136::takes_answer;

/// How long the records live in caches: the shortest that all providers take.
const TTL: u32 = 60;

/// A text that is shown to nobody.
#[derive(Clone, PartialEq, Eq)]
pub struct Hidden(String);

impl Hidden {
    pub fn new(text: impl Into<String>) -> Hidden {
        Hidden(text.into())
    }
}

impl fmt::Debug for Hidden {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<hidden>")
    }
}

/// The bytes of a TSIG key, which are shown to nobody.
#[derive(Clone, PartialEq, Eq)]
pub struct TsigSecret(Vec<u8>);

impl TsigSecret {
    /// From base64, as `tsig-keygen` and `keymgr` write it.
    ///
    /// # Errors
    ///
    /// What is wrong, without the text.
    pub fn from_base64(text: &str) -> Result<TsigSecret, String> {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD.decode(text.trim()).map_err(|_| "the secret of a TSIG key is base64, and this is not".to_string())?;
        if bytes.len() < 16 {
            return Err("the secret of a TSIG key has 16 bytes or more".into());
        }
        Ok(TsigSecret(bytes))
    }
}

impl fmt::Debug for TsigSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<hidden>")
    }
}

/// How a webhook knows us.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookAuth {
    None,
    Bearer(Hidden),
    Basic { user: String, password: Hidden },
}

/// Who writes the records, and with which rights.
#[derive(Debug, Clone)]
pub enum ProviderConfig {
    /// The API of Cloudflare. `zone_id`: the one zone that is written to, for a token that may not list them.
    Cloudflare { token: Hidden, zone_id: Option<String> },
    /// Updates of a zone by RFC 2136, signed with TSIG. `zone`: `None`: the server is asked.
    Rfc2136 { server: SocketAddr, key: String, algorithm: TsigAlg, secret: TsigSecret, zone: Option<String> },
    /// A server with the protocol of acme-dns. `roots`: whom to trust when it speaks HTTPS.
    AcmeDns { url: String, accounts: Accounts, roots: RootsChoice },
    /// `POST <url>/present` and `POST <url>/cleanup` with `{"fqdn": ..., "value": ...}`.
    Webhook { url: String, auth: HookAuth, roots: RootsChoice },
}

enum Kind {
    Cloudflare(cloudflare::Cloudflare),
    Rfc2136(Box<rfc2136::Rfc2136>),
    AcmeDns(acme_dns::AcmeDns),
    Webhook(webhook::Webhook),
}

/// A provider that is ready to be used. Belongs to one thread; orders share it.
pub struct Provider {
    label: String,
    kind: Kind,
    net: DnsNet,
}

/// The right to have records at some names, until this is dropped. (Only acme-dns has too little room for all.)
pub(crate) struct Turn {
    _taken: Option<acme_dns::Taken>,
}

/// The address of a provider: a secret goes there, so that it has to be `https`, but on this machine.
fn safe_url(text: &str) -> Result<crate::http::Url, Error> {
    let url = parse_own_url(text)?;
    if !url.secure && !url.is_local() {
        return Err(Error::Config(format!("{text}: only https is good enough here: http is for this machine (localhost)")));
    }
    Ok(url)
}

impl fmt::Debug for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Provider({})", self.label)
    }
}

impl Provider {
    /// `label`: what the records on the disk are remembered with, so that the same provider removes them after a
    /// restart. `net`: who is asked about names.
    ///
    /// # Errors
    ///
    /// [`Error::Config`] for an address or a name that is none.
    pub fn new(label: impl Into<String>, config: ProviderConfig, net: DnsNet) -> Result<Provider, Error> {
        let kind = match config {
            ProviderConfig::Cloudflare { token, zone_id } => Kind::Cloudflare(cloudflare::Cloudflare::new(token, zone_id)?),
            ProviderConfig::Rfc2136 { server, key, algorithm, secret, zone } => {
                Kind::Rfc2136(Box::new(rfc2136::Rfc2136::new(server, &key, algorithm, &secret.0, zone.as_deref(), net.clone())?))
            }
            ProviderConfig::AcmeDns { url, accounts, roots } => Kind::AcmeDns(acme_dns::AcmeDns::new(safe_url(&url)?, accounts, roots)?),
            ProviderConfig::Webhook { url, auth, roots } => Kind::Webhook(webhook::Webhook::new(safe_url(&url)?, auth, roots)?),
        };
        Ok(Provider { label: label.into(), kind, net })
    }

    /// Checks the settings as [`new`](Self::new) does, without anything that is asked.
    pub fn check(config: ProviderConfig) -> Result<(), Error> {
        Provider::new("", config, DnsNet::new(Vec::new())).map(drop)
    }

    #[cfg(test)]
    pub(crate) fn cloudflare_at(label: &str, token: &str, url: &str, roots: RootsChoice, net: DnsNet) -> Provider {
        Provider { label: label.into(), kind: Kind::Cloudflare(cloudflare::Cloudflare::at(Hidden::new(token), None, url, roots).unwrap()), net }
    }

    pub(crate) fn label(&self) -> &str {
        &self.label
    }

    pub(crate) fn net(&self) -> &DnsNet {
        &self.net
    }

    /// A server that is known to have the zones, for when the DNS does not tell.
    pub(crate) fn server(&self) -> Option<SocketAddr> {
        match &self.kind {
            Kind::Rfc2136(p) => Some(p.server()),
            _ => None,
        }
    }

    /// Where the record for `domain` (the name without `*.`) is written to: the name `_acme-challenge.<domain>`, or
    /// what that stands for. acme-dns has names of its own, and whether `_acme-challenge` leads there is seen when
    /// the servers are looked at.
    pub(crate) async fn place(&self, domain: &str) -> Result<Name, Error> {
        let name = crate::dns_net::parse(&crate::dns01::record_name(domain))?;
        self.net.alias(&name).await
    }

    /// Waits for the turn to write the records of `domains`.
    pub(crate) async fn turn(&self, domains: &[String], limit: Instant) -> Result<Turn, Error> {
        match &self.kind {
            Kind::AcmeDns(p) => Ok(Turn { _taken: Some(p.take(domains, limit).await?) }),
            _ => Ok(Turn { _taken: None }),
        }
    }

    /// Adds `record`, which proves `domain`, beside those that are there. One that is there already is fine.
    pub(crate) async fn add(&self, domain: &str, record: &Record, limit: Instant) -> Result<(), Error> {
        match &self.kind {
            Kind::Cloudflare(p) => p.add(record, limit).await,
            Kind::Rfc2136(p) => p.add(record, limit).await,
            Kind::AcmeDns(p) => p.add(domain, record, limit).await,
            Kind::Webhook(p) => p.add(record, limit).await,
        }
    }

    /// Removes `record` and no other of its name. One that is not there is fine.
    pub(crate) async fn remove(&self, record: &Record, limit: Instant) -> Result<(), Error> {
        match &self.kind {
            Kind::Cloudflare(p) => p.remove(record, limit).await,
            Kind::Rfc2136(p) => p.remove(record, limit).await,
            // It has no way to do that: the next two values take the place of the last ones.
            Kind::AcmeDns(_) => Ok(()),
            Kind::Webhook(p) => p.remove(record, limit).await,
        }
    }
}
