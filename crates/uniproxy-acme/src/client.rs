//! The ACME client: directory, account, the order, and the HTTP-01 flow.
//!
//! Every request is a JWS (RFC 8555 section 6.2) signed with the account key, carrying a fresh
//! nonce. Responses carry `Replay-Nonce`, which is reused for the next request. A `badNonce`
//! error is retried with the nonce it came with, and then with nonces that are asked for: a CA of several
//! machines may not know its own. 429 and 5xx responses are retried with
//! exponential backoff, honoring `Retry-After` in seconds. A `Retry-After` longer than five
//! minutes is not waited out: the error is returned instead.

use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant};

use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, SignatureAlgorithm};
use serde_json::{Value, json};
use uniproxy_tls::RootsChoice;

use crate::account::{self, Meta};
use crate::challenge::ChallengeStore;
use crate::dns01::DnsChallenges;
use crate::txt::TxtSource;
use crate::eab::{Eab, EabFiles};
use crate::error::{Error, Problem};
use crate::http::{HttpClient, Response, parse_url};
use crate::parse::{backoff, challenge_failure, check_chain, ip_of, parse_authz, parse_json, parse_order, parse_problem, poll_wait, status_error, str_field, validate_names};
use crate::jws::{AccountKey, b64, key_authorization};
use crate::provider::Provider;
use crate::storage::{make_current, pair_paths, stage_pair};

/// Attempts after the first for a throttled or failing response.
const MAX_RETRIES: u32 = 4;
/// ... and for a nonce that is refused.
const NONCES: u32 = 5;
/// Polling interval: starts at `POLL_MIN`, doubles, capped at `POLL_MAX`.
const POLL_MIN: Duration = Duration::from_secs(1);
const POLL_MAX: Duration = Duration::from_secs(10);

/// Settings for [`AcmeClient::new`].
#[derive(Debug, Clone)]
pub struct AcmeConfig {
    /// The CA's directory URL, for example `https://acme-v02.api.letsencrypt.org/directory`.
    pub directory_url: String,
    /// Contact URIs for the account, for example `mailto:ops@example.com`. May be empty.
    pub contact: Vec<String>,
    /// Directory for the account key, the account metadata and issued certificates. Use a
    /// separate directory for each CA, since the account is specific to one directory.
    pub state_dir: PathBuf,
    /// Trust roots for the CA's TLS certificate. [`RootsChoice::WebPki`] for public CAs,
    /// [`RootsChoice::CustomCaPem`] for a private test CA such as Pebble.
    pub roots: RootsChoice,
    /// Where pending HTTP-01 key authorizations are published. The HTTP listener serves them.
    pub challenges: ChallengeStore,
    /// Time allowed for one order, from newOrder until the chain is downloaded.
    pub order_deadline: Duration,
    /// Timeout for each HTTP request to the CA.
    pub request_timeout: Duration,
    /// The curve of the certificate's key. P-256 by default; HAProxy's default is P-384.
    pub key_curve: KeyCurve,
    /// Certificate profile to request (draft-ietf-acme-profiles), sent as `profile` in `newOrder`.
    /// `None`: the CA's default.
    pub profile: Option<String>,
    /// Account key file (PKCS#8 PEM, P-256). `None`: `account.key.pem` in `state_dir`. A missing
    /// file is created with a new key, as in HAProxy.
    pub account_key: Option<PathBuf>,
    /// Which challenge to answer. HTTP-01 by default.
    pub challenge: ChallengeType,
    /// The TXT records of DNS-01 are published here, for the operator to create.
    pub dns: DnsChallenges,
    /// Wait this long after the TXT records are published, before the CA is asked to check them
    /// (HAProxy `challenge-ready delay` with `dns-delay`). `None`: no wait.
    pub dns_delay: Option<Duration>,
    /// Wait until the operator marks each TXT record as created ([`DnsChallenges::set_ready`]),
    /// before the delay (HAProxy `challenge-ready cli`). Bounded by [`AcmeConfig::dns_timeout`].
    pub dns_cli: bool,
    /// The longest wait for the operator (`dns_cli`). Not counted against `order_deadline`. 600 s,
    /// as HAProxy's `dns-timeout`.
    pub dns_timeout: Duration,
    /// Must be `true`. The CA's terms of service are accepted on the account's behalf (RFC 8555
    /// section 7.3); the client does not do that silently.
    pub agree_to_terms: bool,
    /// External account binding for the CA's `newAccount`. Used only when the account is
    /// created; a stored account is reused without it.
    pub eab: Option<Eab>,
    /// The same credential as files, read only when the account is created (see [`EabFiles`]).
    /// Used when `eab` is `None`.
    pub eab_files: Option<EabFiles>,
    /// `dns_check`: the TXT records are looked up with this until they have the value.
    pub txt: Option<TxtSource>,
    pub dns_check: bool,
    /// Who writes the TXT records of DNS-01. `None`: the operator does.
    pub provider: Option<Rc<Provider>>,
    /// Where the certificates are kept, each in a directory of its name. `None`: in `state_dir`.
    pub certs_dir: Option<PathBuf>,
    /// The next certificate has the key of the last one (HAProxy `reuse-key`). The first one has a new key.
    pub reuse_key: bool,
    /// For the operator's note of a dns-01 record: the provider and the free text of the external
    /// tool (HAProxy `provider-name` and `acme-vars`). Printed as they are, in quotes.
    pub provider_name: Option<String>,
    pub vars: Option<String>,
}

impl AcmeConfig {
    /// A configuration with WebPKI roots, a five-minute order deadline and a 30-second request
    /// timeout. `agree_to_terms` starts out `false`, so the caller has to decide.
    pub fn new(directory_url: impl Into<String>, state_dir: impl Into<PathBuf>, challenges: ChallengeStore) -> AcmeConfig {
        AcmeConfig {
            directory_url: directory_url.into(),
            contact: Vec::new(),
            state_dir: state_dir.into(),
            roots: RootsChoice::WebPki,
            challenges,
            order_deadline: Duration::from_secs(300),
            request_timeout: Duration::from_secs(30),
            agree_to_terms: false,
            eab: None,
            eab_files: None,
            txt: None,
            dns_check: false,
            provider: None,
            certs_dir: None,
            reuse_key: false,
            provider_name: None,
            vars: None,
            dns_timeout: Duration::from_secs(600),
            key_curve: KeyCurve::P256,
            profile: None,
            account_key: None,
            challenge: ChallengeType::Http01,
            dns: DnsChallenges::new(),
            dns_delay: None,
            dns_cli: false,
        }
    }
}

/// The challenge that proves the names (RFC 8555 section 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChallengeType {
    /// The token is served at `/.well-known/acme-challenge/<token>` on port 80.
    #[default]
    Http01,
    /// A TXT record at `_acme-challenge.<name>`. Needed for wildcard names. The record is
    /// created outside the client; see [`AcmeConfig::dns`].
    Dns01,
    /// A handshake with ALPN `acme-tls/1` on port 443, answered by the listener from
    /// `uniproxy_tls::open_alpn_challenge` (RFC 8737).
    TlsAlpn01,
}

/// The curve of the certificate's key (the account key is always P-256).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyCurve {
    #[default]
    P256,
    P384,
}

impl KeyCurve {
    pub(crate) fn algorithm(self) -> &'static SignatureAlgorithm {
        match self {
            KeyCurve::P256 => &PKCS_ECDSA_P256_SHA256,
            KeyCurve::P384 => &PKCS_ECDSA_P384_SHA384,
        }
    }
}

/// A certificate to order.
#[derive(Debug, Clone, Default)]
pub struct Request {
    /// The name that it is kept under: a plain file name.
    pub cert: String,
    /// The DNS names and IP addresses that it is for.
    pub names: Vec<String>,
    /// They are proved by DNS-01 with this provider, whatever the challenge of the client is.
    pub provider: Option<Rc<Provider>>,
    /// The certificate whose place it takes, for the CA to know (RFC 9773, 5; see `ari`).
    pub replaces: Option<String>,
}

/// A certificate issued by [`AcmeClient::issue`], as files on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    /// The names on the certificate, lowercased, in the order requested.
    pub names: Vec<String>,
    /// The certificate chain, leaf first, PEM. Mode `0644`.
    pub cert_path: PathBuf,
    /// The private key, PKCS#8 PEM. Mode `0600`.
    pub key_path: PathBuf,
}

/// An ACME client bound to one directory and one account.
///
/// Methods take `&mut self`: the client serializes its requests and tracks the nonce. Drive it
/// from one task at a time, on the runtime's thread.
pub struct AcmeClient {
    http: HttpClient,
    directory: Directory,
    account: AccountKey,
    /// The account URL, once the account is known. Requests are signed by `kid` after that.
    account_url: Option<String>,
    nonce: Option<String>,
    challenges: ChallengeStore,
    state_dir: PathBuf,
    certs_dir: PathBuf,
    reuse_key: bool,
    provider: Option<Rc<Provider>>,
    key_path: PathBuf,
    contact: Vec<String>,
    order_deadline: Duration,
    eab: Option<Eab>,
    eab_files: Option<EabFiles>,
    dns_timeout: Duration,
    key_curve: KeyCurve,
    profile: Option<String>,
    challenge: ChallengeType,
    dns: DnsChallenges,
    dns_delay: Option<Duration>,
    dns_cli: bool,
    provider_name: Option<String>,
    vars: Option<String>,
    txt: Option<TxtSource>,
    dns_check: bool,
}

struct Directory {
    new_nonce: String,
    new_account: String,
    new_order: String,
}

impl AcmeClient {
    /// Fetches the directory, then loads the account from `state_dir` or creates one.
    ///
    /// Account resolution, in order:
    /// 1. A stored key and account URL for this directory, with a matching thumbprint: reuse
    ///    them, no request.
    /// 2. A stored key without a matching URL: ask the CA for an existing account with
    ///    `onlyReturnExisting`. If there is one, record it.
    /// 3. No stored key, or no account behind it: generate a key (if needed), store it, create
    ///    the account.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] if `agree_to_terms` is false. Network, protocol and storage
    /// errors are returned as they happen.
    pub async fn new(config: AcmeConfig) -> Result<AcmeClient, Error> {
        if !config.agree_to_terms {
            return Err(Error::Config(
                "agree_to_terms must be true: the CA's terms of service are accepted on the account's behalf".into(),
            ));
        }
        let url = parse_url(&config.directory_url)?;
        let http = HttpClient::new(config.roots, config.request_timeout)?.of_ca(&url);
        let resp = http.request("GET", &url, &[], None).await?;
        if resp.status != 200 {
            return Err(status_error(&resp));
        }
        let v = parse_json(&resp.body)?;
        let directory = Directory {
            new_nonce: str_field(&v, "newNonce")?.to_string(),
            new_account: str_field(&v, "newAccount")?.to_string(),
            new_order: str_field(&v, "newOrder")?.to_string(),
        };

        let key_path = config.account_key.clone().unwrap_or_else(|| config.state_dir.join(account::KEY_FILE));
        let stored_key = account::load_key_at(&key_path)?;
        let fresh_key = stored_key.is_none();
        let account = match stored_key {
            Some(key) => key,
            None => AccountKey::generate()?,
        };
        let stored_meta = account::load_meta(&config.state_dir)?;
        let mut client = AcmeClient {
            http,
            directory,
            account,
            account_url: None,
            nonce: None,
            challenges: config.challenges,
            certs_dir: config.certs_dir.unwrap_or_else(|| config.state_dir.clone()),
            state_dir: config.state_dir,
            reuse_key: config.reuse_key,
            provider: config.provider,
            key_path,
            contact: config.contact,
            order_deadline: config.order_deadline,
            eab: config.eab,
            eab_files: config.eab_files,
            dns_timeout: config.dns_timeout,
            key_curve: config.key_curve,
            profile: config.profile,
            challenge: config.challenge,
            dns: config.dns,
            dns_delay: config.dns_delay,
            dns_cli: config.dns_cli,
            provider_name: config.provider_name,
            vars: config.vars,
            txt: config.txt,
            dns_check: config.dns_check,
        };
        client
            .ensure_account(&config.directory_url, stored_meta, fresh_key)
            .await?;
        Ok(client)
    }

    /// The account URL in use.
    pub fn account_url(&self) -> Option<&str> {
        self.account_url.as_deref()
    }

    /// Obtains a certificate for `names` with HTTP-01 and stores it in
    /// `state_dir/<first name>/`.
    ///
    /// Names are lowercased and checked: DNS names only, no wildcards (those need DNS-01), at
    /// least one dot, at most 100 names. For each authorization still pending, the key
    /// authorization is published to the [`ChallengeStore`], the challenge is answered, and the
    /// authorization is polled until it is valid. The published tokens are withdrawn on every
    /// path. Then the order is finalized with a CSR for a fresh ECDSA P-256 key, and the chain
    /// is downloaded and checked: it must cover every name and match the key.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] if an authorization or the order becomes invalid, [`Error::Deadline`]
    /// if the order does not finish in time, [`Error::Problem`] for a CA error document, and the
    /// other variants for transport, protocol, crypto and storage failures.
    pub async fn issue(&mut self, names: &[&str]) -> Result<Issued, Error> {
        let cert = names.first().map(|n| n.to_ascii_lowercase()).unwrap_or_default();
        self.issue_named(&cert, names).await
    }

    /// As [`issue`](Self::issue), but the pair is stored in `state_dir/<cert>/`: the certificate's
    /// name in the configuration (an alias, which may differ from its first name).
    ///
    /// # Errors
    ///
    /// [`Error::Config`] if `cert` is not a plain name, and the errors of [`issue`](Self::issue).
    pub async fn issue_named(&mut self, cert: &str, names: &[&str]) -> Result<Issued, Error> {
        let names = names.iter().map(|n| (*n).to_owned()).collect();
        self.order(Request { cert: cert.to_owned(), names, ..Request::default() }).await
    }

    /// Orders the certificate `wanted`.
    ///
    /// # Errors
    ///
    /// Those of [`issue_named`](Self::issue_named).
    pub async fn order(&mut self, wanted: Request) -> Result<Issued, Error> {
        let how = How {
            provider: wanted.provider.clone().or_else(|| self.provider.clone().filter(|_| self.challenge == ChallengeType::Dns01)),
            challenge: if wanted.provider.is_some() { ChallengeType::Dns01 } else { self.challenge },
            replaces: wanted.replaces,
        };
        let asked: Vec<&str> = wanted.names.iter().map(String::as_str).collect();
        let names = validate_names(&asked, how.challenge == ChallengeType::Dns01)?;
        let cert = wanted.cert.as_str();
        if cert.is_empty()
            || cert.starts_with('.')
            || cert.contains(['/', '\\'])
            || cert.bytes().any(|b| b.is_ascii_control())
        {
            return Err(Error::Config(format!("certificate name {cert:?} is not a plain file name")));
        }
        self.issue_as(cert, names, how).await
    }

    async fn issue_as(&mut self, cert: &str, names: Vec<String>, how: How) -> Result<Issued, Error> {
        let dir = self.certs_dir.join(cert);
        let mut published = Published::of(self, cert);
        let ordered = self.order_certificate(&names, &how, &dir, &mut published).await;
        // Whatever has become of it: what was written into the DNS goes.
        published.clear().await;
        drop(published);
        let (chain, key_pem) = ordered?;

        // The pair is written as one generation and made current with a single rename: a crash
        // between the two files, or a reader in between, sees the old pair or the new one.
        let generation = stage_pair(&dir, &chain, key_pem.as_bytes())?;
        make_current(&dir, &generation)?;
        let (cert_path, key_path) = pair_paths(&dir);
        Ok(Issued { names, cert_path, key_path })
    }

    async fn ensure_account(
        &mut self,
        directory_url: &str,
        stored: Option<Meta>,
        fresh_key: bool,
    ) -> Result<(), Error> {
        let thumbprint = self.account.thumbprint();
        if let Some(meta) = stored.filter(|m| !fresh_key && m.directory == directory_url && m.thumbprint == thumbprint) {
            self.account_url = Some(meta.url);
            return Ok(());
        }
        if fresh_key {
            account::save_key_at(&self.key_path, &self.account)?;
        } else if let Some(url) = self.find_existing_account().await? {
            return self.record_account(directory_url, url);
        }
        let url = self.create_account().await?;
        self.record_account(directory_url, url)
    }

    fn record_account(&mut self, directory_url: &str, url: String) -> Result<(), Error> {
        let meta = Meta {
            directory: directory_url.to_string(),
            url: url.clone(),
            thumbprint: self.account.thumbprint(),
        };
        account::save_meta(&self.state_dir, &meta)?;
        self.account_url = Some(url);
        Ok(())
    }

    /// `onlyReturnExisting` lookup (RFC 8555 section 7.3.1). `None` if the key has no account.
    async fn find_existing_account(&mut self) -> Result<Option<String>, Error> {
        let url = self.directory.new_account.clone();
        let payload = json!({ "onlyReturnExisting": true });
        match self.signed_post(&url, Some(&payload), None).await {
            Ok(resp) => match resp.header("location") {
                Some(location) => Ok(Some(location.to_string())),
                None => Err(Error::Protocol("account lookup returned no Location".into())),
            },
            Err(Error::Problem(p)) if p.kind == "urn:ietf:params:acme:error:accountDoesNotExist" => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn create_account(&mut self) -> Result<String, Error> {
        let url = self.directory.new_account.clone();
        let mut payload = json!({ "termsOfServiceAgreed": true });
        if !self.contact.is_empty() {
            payload["contact"] = json!(self.contact);
        }
        // The files are read here and nowhere else: once the account exists they are not needed.
        let eab = match (&self.eab, &self.eab_files) {
            (Some(eab), _) => Some(eab.clone()),
            (None, Some(files)) => files.load()?,
            (None, None) => None,
        };
        if let Some(eab) = eab {
            payload["externalAccountBinding"] = eab.binding(&self.account, &url)?;
        }
        let resp = self.signed_post(&url, Some(&payload), None).await?;
        resp.header("location")
            .map(str::to_string)
            .ok_or_else(|| Error::Protocol("newAccount response has no Location".into()))
    }

    /// Fetches a resource with POST-as-GET and parses it as JSON.
    async fn fetch_json(&mut self, url: &str) -> Result<Value, Error> {
        let resp = self.signed_post(url, None, None).await?;
        parse_json(&resp.body)
    }

    /// Polls `url` while its `status` is one of `pending`, with a doubling interval that honors
    /// `Retry-After`. Returns the first object whose status is not pending.
    async fn poll_settled(&mut self, url: &str, deadline: Instant, pending: &[&str]) -> Result<Value, Error> {
        let mut delay = POLL_MIN;
        loop {
            let resp = self.signed_post(url, None, None).await?;
            let v = parse_json(&resp.body)?;
            let status = str_field(&v, "status")?.to_string();
            if !pending.contains(&status.as_str()) {
                return Ok(v);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Error::Deadline);
            }
            let wait = poll_wait(resp.header("retry-after"), delay).min(deadline - now);
            uniproxy_rt::sleep(wait).await;
            delay = (delay * 2).min(POLL_MAX);
        }
    }

    /// Sends a JWS-signed request, with the retry policy from the module docs.
    ///
    /// `payload` of `None` is POST-as-GET (an empty payload). `accept` sets the `Accept` header.
    async fn signed_post(
        &mut self,
        url: &str,
        payload: Option<&Value>,
        accept: Option<&str>,
    ) -> Result<Response, Error> {
        let payload_bytes = match payload {
            Some(v) => serde_json::to_vec(v).map_err(|e| Error::Protocol(format!("payload: {e}")))?,
            None => Vec::new(),
        };
        let target = parse_url(url)?;
        let mut retries = 0u32;
        let mut refused = 0;
        loop {
            let nonce = match self.nonce.take() {
                Some(n) => n,
                None => self.new_nonce().await?,
            };
            let mut protected = json!({ "alg": "ES256", "nonce": nonce, "url": url });
            match &self.account_url {
                Some(kid) => protected["kid"] = json!(kid),
                None => protected["jwk"] = self.account.jwk(),
            }
            let jws = self.account.sign_jws(&protected, &payload_bytes)?;
            let body = serde_json::to_vec(&jws).map_err(|e| Error::Protocol(format!("JWS: {e}")))?;
            let mut headers = vec![("Content-Type", "application/jose+json")];
            if let Some(a) = accept {
                headers.push(("Accept", a));
            }
            let resp = self.http.request("POST", &target, &headers, Some(&body)).await?;
            if let Some(n) = resp.header("replay-nonce") {
                self.nonce = Some(n.to_string());
            }
            // (A redirect is none: nobody signs a request for where it leads.)
            if (200..300).contains(&resp.status) {
                return Ok(resp);
            }
            let problem = parse_problem(resp.status, &resp.body);
            if refused < NONCES && problem.as_ref().is_some_and(Problem::is_bad_nonce) {
                refused += 1;
                if refused > 1 {
                    self.nonce = None;
                }
                continue;
            }
            let throttled = resp.status == 429 || problem.as_ref().is_some_and(Problem::is_rate_limited);
            let retryable = throttled || (500..=599).contains(&resp.status);
            if retryable
                && retries < MAX_RETRIES
                && let Some(wait) = backoff(retries, resp.header("retry-after"))
            {
                retries += 1;
                uniproxy_rt::sleep(wait).await;
                continue;
            }
            return Err(match problem {
                Some(p) => Error::Problem(p),
                None => status_error(&resp),
            });
        }
    }

    async fn new_nonce(&mut self) -> Result<String, Error> {
        let url = parse_url(&self.directory.new_nonce)?;
        let resp = self.http.request("HEAD", &url, &[], None).await?;
        if !(200..300).contains(&resp.status) {
            return Err(status_error(&resp));
        }
        resp.header("replay-nonce")
            .map(str::to_string)
            .ok_or_else(|| Error::Protocol("newNonce response has no Replay-Nonce".into()))
    }
}

#[path = "client_order.rs"]
mod order;
use order::{How, Published};

#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;
