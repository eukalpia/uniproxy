//! ACME v2 client (RFC 8555) for HTTP-01 challenges, on `uniproxy-rt`.
//!
//! The pieces, bottom up:
//!
//! * `jws`: base64url, ES256 account keys, JWK thumbprints, flattened JWS.
//! * `http`: an HTTPS/1.1 client over `uniproxy-tls`, one request per connection.
//! * [`AcmeClient`]: the directory, the account, orders and the HTTP-01 flow with nonce and
//!   backoff handling.
//! * [`ChallengeStore`]: the token-to-key-authorization map the HTTP listener serves from
//!   `/.well-known/acme-challenge/<token>`.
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
mod challenge;
mod client;
mod control;
mod dns01;
mod eab;
mod error;
mod http;
mod jws;
mod parse;
mod renewal;
mod storage;
mod temp;
mod tls_alpn;
mod txt;
#[cfg(test)]
mod net_tests;
#[cfg(test)]
mod net_order_tests;
#[cfg(test)]
mod net_dns_tests;
#[cfg(test)]
mod net_alpn_tests;

pub use challenge::ChallengeStore;
pub use eab::{Eab, EabFiles, MacAlg};
pub use client::{AcmeClient, AcmeConfig, ChallengeType, Issued, KeyCurve};
pub use control::{CertRow, Control};
pub use dns01::{DnsChallenges, Entry as DnsEntry};
pub use error::{Error, Problem};
pub use renewal::{expiry_and_renewal, needs_renewal};
pub use storage::pair_paths;
pub use temp::temporary;
pub use txt::{LookupFuture, TxtLookup, TxtSource};
pub use uniproxy_tls::RootsChoice;
