//! ACME v2 client (RFC 8555) on `uniproxy-rt`.
//!
//! The pieces, bottom up:
//!
//! * `jws`: base64url, ES256 account keys, JWK thumbprints, flattened JWS.
//! * `http`: an HTTPS/1.1 client over `uniproxy-tls`, one request per connection.
//! * [`AcmeClient`]: the directory, the account, orders and the HTTP-01 flow with nonce and
//!   backoff handling.
//! * [`ChallengeStore`]: the token-to-key-authorization map the HTTP listener serves from
//!   `/.well-known/acme-challenge/<token>`.
//! * [`Provider`]: writes the TXT records of DNS-01 into the DNS, and takes them out again.
//! * [`needs_renewal`]: when to renew.
//!
//! ```ignore
//! let challenges = uniproxy_acme::ChallengeStore::new();
//! // ... the HTTP listener on port 80 answers GET /.well-known/acme-challenge/<token>
//! // with challenges.get(token) ...
//! uniproxy_rt::block_on(async {
//!     let mut cfg = uniproxy_acme::AcmeConfig::new(DIRECTORY, "/var/lib/uniproxy/acme", challenges);
//!     cfg.agree_to_terms = true;
//!     let mut client = uniproxy_acme::AcmeClient::new(cfg).await?;
//!     let issued = client.issue(&["example.com", "www.example.com"]).await?;
//!     // issued.cert_path and issued.key_path are ready for CertStore::from_pem
//! });
//! ```

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod account;
mod ari;
mod ask;
mod challenge;
mod client;
mod control;
mod dns01;
mod dns_net;
mod eab;
mod error;
mod http;
mod internal;
mod jws;
mod leftovers;
mod parse;
mod provider;
mod renewal;
mod storage;
mod temp;
mod tls_alpn;
mod tsig;
mod txt;
#[cfg(test)]
mod fake_dns;
#[cfg(test)]
mod net_tests;
#[cfg(test)]
mod net_provider_tests;
#[cfg(test)]
mod net_order_tests;
#[cfg(test)]
mod net_request_tests;
#[cfg(test)]
mod net_dns_tests;
#[cfg(test)]
mod net_alpn_tests;

pub use ari::{ASK_AGAIN, RenewalInfo, Window, certificate_id};
pub use ask::{Answer, Ask};
pub use challenge::ChallengeStore;
pub use eab::{Eab, EabFiles, MacAlg};
pub use client::{AcmeClient, AcmeConfig, ChallengeType, Issued, KeyCurve, Request};
pub use control::{CertRow, Control};
pub use dns01::{DnsChallenges, Entry as DnsEntry};
pub use dns_net::{DnsNet, Record};
pub use error::{Error, Problem};
pub use parse::check_dns_name;
pub use internal::{Authority, Leaf, clock_may_be_right, root_in};
pub use leftovers::sweep;
pub use provider::{Accounts, Hidden, HookAuth, Provider, ProviderConfig, TsigSecret};
pub use renewal::{expiry_and_renewal, needs_renewal, renewal_as_asked};
pub use storage::pair_paths;
pub use temp::temporary;
pub use tsig::TsigAlg;
pub use txt::{LookupFuture, TxtLookup, TxtSource};
pub use uniproxy_tls::RootsChoice;

/// Internal parsers exposed for fuzz targets.
#[doc(hidden)]
pub mod fuzz {
    use std::time::Duration;

    use crate::{Error, http, parse};

    pub struct ParsedUrl {
        pub host: String,
        pub port: u16,
        pub target: String,
    }

    pub fn parse_url(s: &str) -> Result<ParsedUrl, Error> {
        let u = http::parse_url(s)?;
        Ok(ParsedUrl { host: u.host, port: u.port, target: u.target })
    }

    pub fn build_get_request(s: &str) -> Result<Vec<u8>, Error> {
        let u = http::parse_url(s)?;
        http::build_request("GET", &u, &[], None)
    }

    #[allow(clippy::type_complexity)] // the parts of what is private outside of the fuzz targets
    pub fn parse_message(
        acc: &[u8],
        method: &str,
        eof: bool,
        clean: bool,
    ) -> Result<Option<(u16, Vec<(String, String)>, Vec<u8>)>, Error> {
        Ok(http::parse_message(acc, method, eof, clean)?.map(|r| (r.status, r.headers, r.body)))
    }

    pub fn parse_ca_json(body: &[u8]) -> Option<(Option<usize>, Option<usize>, bool)> {
        let v = parse::parse_json(body).ok()?;
        let order_authzs = parse::parse_order(&v).ok().map(|o| o.authorizations.len());
        let authz_challs = parse::parse_authz(&v).ok().map(|a| a.challenges.len());
        let has_problem = parse::parse_problem(400, body).is_some();
        Some((order_authzs, authz_challs, has_problem))
    }

    pub fn check_dns_name(name: &str, wildcards: bool) -> bool {
        parse::check_dns_name(name, wildcards).is_ok()
    }

    pub fn poll_wait(retry_after: Option<&str>, delay: Duration) -> Duration {
        parse::poll_wait(retry_after, delay)
    }

    pub fn backoff(attempt: u32, retry_after: Option<&str>) -> Option<Duration> {
        parse::backoff(attempt, retry_after)
    }

    /// The answer of a CA about when to renew: whether it names a time.
    pub fn renewal_window(body: &[u8]) -> bool {
        crate::ari::read_window(body, None).is_ok_and(|w| (w.start..w.end).contains(&w.pick()))
    }

    /// The answer of a name server to an update: whether it counts, without the key that it must be signed with.
    pub fn takes_update_answer(answer: &[u8]) -> bool {
        crate::provider::takes_answer(answer)
    }

    pub fn check_chain(chain: &[u8], names: &[String], public_point: &[u8]) -> bool {
        parse::check_chain(chain, names, public_point).is_ok()
    }
}
