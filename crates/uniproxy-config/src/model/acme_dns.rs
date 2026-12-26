//! Who writes the TXT records of dns-01, and certificates on demand.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use super::secret::Secret;

/// A secret that the configuration names and does not hold: `env:NAME` or `file:PATH`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretRef {
    /// The value of the variable, which is read with the configuration, and its name.
    Env { name: String, value: Secret },
    /// Read at the start, from the directory of the configuration on. A line break at the end is not a part of it.
    File(PathBuf),
}

/// `dns_provider` of a section, `tls.acme_dns_provider`, or `tls: {dns_provider: ...}` of a site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsProvider {
    /// `cloudflare: {token, zone_id}`. `zone_id`: for a token that may not list the zones.
    Cloudflare { token: SecretRef, zone_id: Option<String> },
    /// `rfc2136: {server, key, secret, algorithm, zone}`: updates of a name server, signed with TSIG.
    Rfc2136 { server: SocketAddr, key: String, secret: SecretRef, algorithm: TsigAlgorithm, zone: Option<String> },
    /// `acme_dns: {url, accounts, ca}`. `accounts`: JSON by domain, as `/register` answers.
    AcmeDns { url: String, accounts: SecretRef, ca: Option<PathBuf> },
    /// `webhook: {url, token | user and password, ca}`.
    Webhook { url: String, auth: WebhookAuth, ca: Option<PathBuf> },
}

impl DnsProvider {
    /// The variables of the environment that it takes its secrets from.
    pub fn variables(&self) -> impl Iterator<Item = &str> {
        let secret = match self {
            DnsProvider::Cloudflare { token, .. } => Some(token),
            DnsProvider::Rfc2136 { secret, .. } => Some(secret),
            DnsProvider::AcmeDns { accounts, .. } => Some(accounts),
            DnsProvider::Webhook { auth: WebhookAuth::Token(secret) | WebhookAuth::Password { password: secret, .. }, .. } => Some(secret),
            DnsProvider::Webhook { auth: WebhookAuth::None, .. } => None,
        };
        secret.into_iter().filter_map(|s| match s {
            SecretRef::Env { name, .. } => Some(name.as_str()),
            SecretRef::File(_) => None,
        })
    }
}

/// How a webhook knows us.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebhookAuth {
    None,
    /// `Authorization: Bearer ...`.
    Token(SecretRef),
    /// `Authorization: Basic ...`.
    Password { user: String, password: SecretRef },
}

/// The algorithm of a TSIG key. HMAC-MD5 and HMAC-SHA1 are not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TsigAlgorithm {
    #[default]
    HmacSha256,
    HmacSha384,
    HmacSha512,
}

/// `tls.on_demand`: certificates that are ordered when a client asks for a name, for sites with `tls: on_demand`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnDemand {
    /// `ask`: `GET <ask>?domain=<name>` has to say 200 before anything is ordered.
    pub ask: String,
    /// `at_once`: orders that run at the same time.
    pub at_once: u32,
    /// `per_hour`: orders for names that have no certificate yet. The renewals are not counted.
    pub per_hour: u32,
    /// `names`: certificates that are kept.
    pub names: u32,
    /// `wait`: how long a handshake waits for its certificate.
    pub wait: Duration,
    /// `refused`: how long a "no" of `ask` is remembered.
    pub refused: Duration,
    /// `unused`: a certificate that no client has asked for so long is not renewed.
    pub unused: Duration,
}

impl OnDemand {
    /// With the defaults for all but `ask`.
    pub fn new(ask: String) -> OnDemand {
        OnDemand {
            ask,
            at_once: 4,
            // Let's Encrypt takes 300 orders of an account in 3 hours.
            per_hour: 90,
            names: 10_000,
            wait: Duration::from_secs(30),
            refused: Duration::from_secs(60),
            unused: Duration::from_secs(30 * 24 * 3600),
        }
    }
}
