//! The ACME client: directory, account, the order, and the HTTP-01 flow.
//!
//! Every request is a JWS (RFC 8555 section 6.2) signed with the account key, carrying a fresh
//! nonce. Responses carry `Replay-Nonce`, which is reused for the next request. A `badNonce`
//! error is retried once with the nonce it came with. 429 and 5xx responses are retried with
//! exponential backoff, honoring `Retry-After` in seconds. A `Retry-After` longer than five
//! minutes is not waited out: the error is returned instead.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde_json::{Value, json};
use uniproxy_tls::RootsChoice;
use x509_parser::extensions::GeneralName;

use crate::account::{self, Meta};
use crate::challenge::ChallengeStore;
use crate::error::{Error, Problem};
use crate::http::{HttpClient, Response, parse_url};
use crate::jws::{AccountKey, b64, key_authorization};
use crate::storage::{make_current, pair_paths, stage_pair};

/// Attempts after the first for a throttled or failing response.
const MAX_RETRIES: u32 = 4;
/// Longest `Retry-After` we are willing to sleep for.
const MAX_RETRY_AFTER_SECS: u64 = 300;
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
    /// Must be `true`. The CA's terms of service are accepted on the account's behalf (RFC 8555
    /// section 7.3); the client does not do that silently.
    pub agree_to_terms: bool,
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
        }
    }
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
    contact: Vec<String>,
    order_deadline: Duration,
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
        let http = HttpClient::new(config.roots, config.request_timeout)?;
        let url = parse_url(&config.directory_url)?;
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

        let stored_key = account::load_key(&config.state_dir)?;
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
            state_dir: config.state_dir,
            contact: config.contact,
            order_deadline: config.order_deadline,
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
        let names = validate_names(names)?;
        let deadline = Instant::now() + self.order_deadline;
        let mut published = Published { store: self.challenges.clone(), tokens: Vec::new() };
        let (chain, key_pem) = self.order_certificate(&names, deadline, &mut published).await?;
        drop(published);

        // The pair is written as one generation and made current with a single rename: a crash
        // between the two files, or a reader in between, sees the old pair or the new one.
        let dir = self.state_dir.join(&names[0]);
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
            account::save_key(&self.state_dir, &self.account)?;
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
        let resp = self.signed_post(&url, Some(&payload), None).await?;
        resp.header("location")
            .map(str::to_string)
            .ok_or_else(|| Error::Protocol("newAccount response has no Location".into()))
    }

    async fn order_certificate(
        &mut self,
        names: &[String],
        deadline: Instant,
        published: &mut Published,
    ) -> Result<(Vec<u8>, String), Error> {
        let identifiers: Vec<Value> = names.iter().map(|n| json!({ "type": "dns", "value": n })).collect();
        let new_order = self.directory.new_order.clone();
        let resp = self.signed_post(&new_order, Some(&json!({ "identifiers": identifiers })), None).await?;
        let order_url = resp
            .header("location")
            .map(str::to_string)
            .ok_or_else(|| Error::Protocol("newOrder response has no Location".into()))?;
        let order = parse_order(&parse_json(&resp.body)?)?;

        // Publish every pending http-01 token first, then tell the CA to validate.
        let thumbprint = self.account.thumbprint();
        let mut answers = Vec::new();
        for authz_url in &order.authorizations {
            let authz = parse_authz(&self.fetch_json(authz_url).await?)?;
            match authz.status.as_str() {
                "valid" => continue,
                "pending" => {}
                other => {
                    return Err(Error::Failed(format!("authorization for {} is {other}", authz.identifier)));
                }
            }
            let Some(ch) = authz.challenges.iter().find(|c| c.kind == "http-01") else {
                return Err(Error::Failed(format!("no http-01 challenge offered for {}", authz.identifier)));
            };
            self.challenges.insert(&ch.token, &key_authorization(&ch.token, &thumbprint))?;
            published.tokens.push(ch.token.clone());
            answers.push((authz_url.clone(), ch.url.clone()));
        }
        for (_, challenge_url) in &answers {
            self.signed_post(challenge_url, Some(&json!({})), None).await?;
        }
        for (authz_url, _) in &answers {
            let authz = parse_authz(&self.poll_settled(authz_url, deadline, &["pending"]).await?)?;
            if authz.status != "valid" {
                return Err(Error::Failed(challenge_failure(&authz)));
            }
        }

        let ready = parse_order(&self.poll_settled(&order_url, deadline, &["pending"]).await?)?;
        if ready.status != "ready" {
            return Err(Error::Failed(format!("order is {} before finalization", ready.status)));
        }
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| Error::Crypto(format!("certificate key: {e}")))?;
        let csr = CertificateParams::new(names.to_vec())
            .and_then(|params| params.serialize_request(&key))
            .map_err(|e| Error::Crypto(format!("CSR: {e}")))?;
        let csr_b64 = b64(csr.der().as_ref());
        self.signed_post(&ready.finalize, Some(&json!({ "csr": csr_b64 })), None).await?;

        let done = parse_order(&self.poll_settled(&order_url, deadline, &["pending", "processing"]).await?)?;
        if done.status != "valid" {
            return Err(Error::Failed(format!("order ended as {}", done.status)));
        }
        let cert_url = done
            .certificate
            .ok_or_else(|| Error::Protocol("valid order has no certificate URL".into()))?;
        let resp = self
            .signed_post(&cert_url, None, Some("application/pem-certificate-chain"))
            .await?;
        check_chain(&resp.body, names, key.public_key_raw())?;
        Ok((resp.body, key.serialize_pem()))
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
        let mut nonce_retried = false;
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
            if resp.status < 400 {
                return Ok(resp);
            }
            let problem = parse_problem(resp.status, &resp.body);
            if !nonce_retried && problem.as_ref().is_some_and(Problem::is_bad_nonce) {
                nonce_retried = true;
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
        if resp.status >= 400 {
            return Err(status_error(&resp));
        }
        resp.header("replay-nonce")
            .map(str::to_string)
            .ok_or_else(|| Error::Protocol("newNonce response has no Replay-Nonce".into()))
    }
}

/// Withdraws published tokens when dropped, on every path out of an order.
struct Published {
    store: ChallengeStore,
    tokens: Vec<String>,
}

impl Drop for Published {
    fn drop(&mut self) {
        for token in &self.tokens {
            self.store.remove(token);
        }
    }
}

struct Order {
    status: String,
    authorizations: Vec<String>,
    finalize: String,
    certificate: Option<String>,
}

struct Authz {
    identifier: String,
    status: String,
    challenges: Vec<Challenge>,
}

struct Challenge {
    kind: String,
    url: String,
    token: String,
    status: String,
    error: Option<Problem>,
}

fn parse_order(v: &Value) -> Result<Order, Error> {
    let authorizations = v
        .get("authorizations")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::Protocol("order has no authorizations".into()))?
        .iter()
        .map(|a| a.as_str().map(str::to_string).ok_or_else(|| Error::Protocol("authorization is not a URL".into())))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Order {
        status: str_field(v, "status")?.to_string(),
        authorizations,
        finalize: str_field(v, "finalize")?.to_string(),
        certificate: v.get("certificate").and_then(Value::as_str).map(str::to_string),
    })
}

fn parse_authz(v: &Value) -> Result<Authz, Error> {
    let identifier = v
        .get("identifier")
        .and_then(|i| i.get("value"))
        .and_then(Value::as_str)
        .unwrap_or("?")
        .to_string();
    let challenges = v
        .get("challenges")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::Protocol("authorization has no challenges".into()))?
        .iter()
        .map(|c| {
            Ok(Challenge {
                kind: str_field(c, "type")?.to_string(),
                url: str_field(c, "url")?.to_string(),
                token: str_field(c, "token").unwrap_or_default().to_string(),
                status: str_field(c, "status").unwrap_or_default().to_string(),
                error: c.get("error").and_then(|e| problem_from(e, 0)),
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(Authz { identifier, status: str_field(v, "status")?.to_string(), challenges })
}

fn challenge_failure(authz: &Authz) -> String {
    let detail = authz
        .challenges
        .iter()
        .find_map(|c| c.error.as_ref().map(|e| format!("{} {}: {e}", c.kind, c.status)))
        .unwrap_or_else(|| "no error detail".into());
    format!("authorization for {} is {}: {detail}", authz.identifier, authz.status)
}

/// Checks a DNS name for HTTP-01 issuance and returns the lowercased list.
pub(crate) fn validate_names(names: &[&str]) -> Result<Vec<String>, Error> {
    if names.is_empty() {
        return Err(Error::Config("no names to issue for".into()));
    }
    if names.len() > 100 {
        return Err(Error::Config("more than 100 names in one order".into()));
    }
    let mut out: Vec<String> = Vec::with_capacity(names.len());
    for raw in names {
        let name = raw.to_ascii_lowercase();
        check_dns_name(&name)?;
        if out.contains(&name) {
            return Err(Error::Config(format!("name {name:?} is listed twice")));
        }
        out.push(name);
    }
    Ok(out)
}

fn check_dns_name(name: &str) -> Result<(), Error> {
    let bad = |why: &str| Error::Config(format!("name {name:?}: {why}"));
    if name.len() > 253 {
        return Err(bad("longer than 253 bytes"));
    }
    if name.contains('*') {
        return Err(bad("wildcards need DNS-01, which this client does not do"));
    }
    if !name.contains('.') {
        return Err(bad("needs at least one dot"));
    }
    for label in name.split('.') {
        let ok = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok {
            return Err(bad("not a valid DNS label"));
        }
    }
    if name.rsplit('.').next().is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit())) {
        return Err(bad("looks like an IP address; IP identifiers are not supported"));
    }
    Ok(())
}

/// Seconds from a `Retry-After` value. HTTP-date values are not parsed and give `None`.
pub(crate) fn retry_after_secs(value: &str) -> Option<u64> {
    let v = value.trim();
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

/// How long to wait between two polls of an order: the server's `Retry-After` when it gives one,
/// else `delay`. Never less than a second: a `Retry-After: 0` would make a tight loop of requests.
pub(crate) fn poll_wait(retry_after: Option<&str>, delay: Duration) -> Duration {
    retry_after.and_then(retry_after_secs).map_or(delay, |secs| Duration::from_secs(secs.max(1)))
}

/// How long to wait before retry number `attempt` (from 0). `None` means give up: the server
/// asked for longer than [`MAX_RETRY_AFTER_SECS`].
///
/// A `Retry-After` is honored, but at least one second, so a zero is not a tight loop.
/// Without one, the wait doubles from 1 second and is capped at 60.
pub(crate) fn backoff(attempt: u32, retry_after: Option<&str>) -> Option<Duration> {
    match retry_after.and_then(retry_after_secs) {
        Some(secs) if secs > MAX_RETRY_AFTER_SECS => None,
        Some(secs) => Some(Duration::from_secs(secs.max(1))),
        None => Some(Duration::from_secs((1u64 << attempt.min(6)).min(60))),
    }
}

fn parse_json(body: &[u8]) -> Result<Value, Error> {
    serde_json::from_slice(body).map_err(|e| Error::Protocol(format!("JSON: {e}")))
}

fn str_field<'a>(v: &'a Value, key: &str) -> Result<&'a str, Error> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Protocol(format!("missing string field {key:?}")))
}

fn problem_from(v: &Value, status: u16) -> Option<Problem> {
    let kind = v.get("type")?.as_str()?.to_string();
    let detail = v.get("detail").and_then(Value::as_str).unwrap_or("").to_string();
    Some(Problem { kind, detail, status })
}

/// The RFC 7807 problem in a response body, if there is one.
pub(crate) fn parse_problem(status: u16, body: &[u8]) -> Option<Problem> {
    let v: Value = serde_json::from_slice(body).ok()?;
    problem_from(&v, status)
}

fn status_error(resp: &Response) -> Error {
    match parse_problem(resp.status, &resp.body) {
        Some(p) => Error::Problem(p),
        None => Error::Status {
            status: resp.status,
            body: String::from_utf8_lossy(&resp.body[..resp.body.len().min(512)]).into_owned(),
        },
    }
}

/// Checks that the leaf covers every name and that its key is ours. Without this a CA bug, or
/// a mix-up between orders, would store a certificate that does not match what we ask for.
fn check_chain(chain: &[u8], names: &[String], public_point: &[u8]) -> Result<(), Error> {
    let leaf = CertificateDer::pem_slice_iter(chain)
        .next()
        .ok_or_else(|| Error::Crypto("CA returned no certificate".into()))?
        .map_err(|e| Error::Crypto(format!("CA returned bad PEM: {e}")))?;
    let (_, cert) = x509_parser::parse_x509_certificate(&leaf)
        .map_err(|e| Error::Crypto(format!("CA returned a bad certificate: {e}")))?;
    let sans: Vec<String> = match cert.subject_alternative_name() {
        Ok(Some(ext)) => ext
            .value
            .general_names
            .iter()
            .filter_map(|g| match g {
                GeneralName::DNSName(d) => Some(d.to_ascii_lowercase()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    for name in names {
        if !sans.contains(name) {
            return Err(Error::Crypto(format!("issued certificate does not cover {name}")));
        }
    }
    // (Not when it begins: the clock here may be behind.)
    if cert.validity().not_after < x509_parser::time::ASN1Time::now() {
        return Err(Error::Crypto("the issued certificate has expired already".into()));
    }
    if cert.public_key().subject_public_key.data.as_ref() != public_point {
        return Err(Error::Crypto("issued certificate does not match the key we generated".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_lowercased_and_checked() {
        assert_eq!(
            validate_names(&["Example.COM", "www.example.com"]).unwrap(),
            ["example.com", "www.example.com"]
        );
        for bad in [
            vec![],
            vec!["localhost"],
            vec!["*.example.com"],
            vec!["exa*mple.com"],
            vec!["-bad.example.com"],
            vec!["bad-.example.com"],
            vec!["under_score.example.com"],
            vec!["double..dot.com"],
            vec!["192.0.2.1"],
            vec!["example.com", "EXAMPLE.com"],
            vec![""],
            vec!["a.b"].into_iter().chain(std::iter::repeat_n("x.com", 100)).collect::<Vec<_>>(),
        ] {
            assert!(validate_names(&bad).is_err(), "accepted {bad:?}");
        }
        let long = format!("{}.com", "a".repeat(64));
        assert!(validate_names(&[long.as_str()]).is_err());
    }

    #[test]
    fn retry_after_takes_seconds_only() {
        assert_eq!(retry_after_secs("7"), Some(7));
        assert_eq!(retry_after_secs(" 120 "), Some(120));
        assert_eq!(retry_after_secs("Wed, 21 Oct 2015 07:28:00 GMT"), None);
        assert_eq!(retry_after_secs("-1"), None);
        assert_eq!(retry_after_secs(""), None);
    }

    #[test]
    fn backoff_doubles_and_honors_retry_after() {
        assert_eq!(backoff(0, None), Some(Duration::from_secs(1)));
        assert_eq!(backoff(1, None), Some(Duration::from_secs(2)));
        assert_eq!(backoff(3, None), Some(Duration::from_secs(8)));
        assert_eq!(backoff(9, None), Some(Duration::from_secs(60)));
        assert_eq!(backoff(0, Some("17")), Some(Duration::from_secs(17)));
        assert_eq!(backoff(0, Some("0")), Some(Duration::from_secs(1)));
        assert_eq!(backoff(0, Some("301")), None);
        assert_eq!(backoff(0, Some("Wed, 21 Oct 2015 07:28:00 GMT")), Some(Duration::from_secs(1)));
    }

    #[test]
    fn poll_wait_is_never_a_tight_loop() {
        let delay = Duration::from_millis(500);
        assert_eq!(poll_wait(Some("0"), delay), Duration::from_secs(1));
        assert_eq!(poll_wait(Some("9"), delay), Duration::from_secs(9));
        assert_eq!(poll_wait(Some("Wed, 21 Oct 2015 07:28:00 GMT"), delay), delay);
        assert_eq!(poll_wait(None, delay), delay);
    }

    #[test]
    fn problem_documents_are_recognised() {
        let body = br#"{"type":"urn:ietf:params:acme:error:badNonce","detail":"stale","status":400}"#;
        let p = parse_problem(400, body).unwrap();
        assert!(p.is_bad_nonce());
        assert!(!p.is_rate_limited());
        assert_eq!(p.detail, "stale");
        assert!(parse_problem(500, b"<html>").is_none());
    }

    #[test]
    fn order_and_authz_objects_parse() {
        let order = json!({
            "status": "pending",
            "authorizations": ["https://ca/authz/1"],
            "finalize": "https://ca/order/1/finalize"
        });
        let o = parse_order(&order).unwrap();
        assert_eq!(o.status, "pending");
        assert_eq!(o.authorizations, ["https://ca/authz/1"]);
        assert!(o.certificate.is_none());

        let authz = json!({
            "status": "pending",
            "identifier": { "type": "dns", "value": "example.com" },
            "challenges": [
                { "type": "tls-alpn-01", "url": "u1", "token": "t1", "status": "pending" },
                { "type": "http-01", "url": "u2", "token": "t2", "status": "pending" }
            ]
        });
        let a = parse_authz(&authz).unwrap();
        let http = a.challenges.iter().find(|c| c.kind == "http-01").unwrap();
        assert_eq!((http.url.as_str(), http.token.as_str()), ("u2", "t2"));
    }
}
