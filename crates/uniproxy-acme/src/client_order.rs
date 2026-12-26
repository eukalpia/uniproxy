//! The order of a certificate: the challenges of its authorizations, the wait for the records of
//! dns-01, the finalization and the download. Runs on the client of `client.rs`.

use std::path::Path;

use rcgen::DistinguishedName;

use super::*;
use crate::dns_net::Record;
use crate::leftovers;
use crate::provider::Turn;

impl AcmeClient {
    pub(super) async fn order_certificate(
        &mut self,
        names: &[String],
        how: &How,
        dir: &Path,
        published: &mut Published,
    ) -> Result<(Vec<u8>, String), Error> {
        let kind = |n: &String| if ip_of(n).is_some() { "ip" } else { "dns" };
        let identifiers: Vec<Value> = names.iter().map(|n| json!({ "type": kind(n), "value": n })).collect();
        let new_order = self.directory.new_order.clone();
        let mut payload = json!({ "identifiers": identifiers });
        if let Some(profile) = &self.profile {
            payload["profile"] = json!(profile);
        }
        if let Some(replaced) = &how.replaces {
            payload["replaces"] = json!(replaced);
        }
        let resp = match self.signed_post(&new_order, Some(&payload), None).await {
            // The CA may know nothing of the last certificate, or has seen another take its place. That is no
            // reason to have none.
            Err(Error::Problem(p)) if how.replaces.is_some() && !p.is_rate_limited() => {
                if let Some(fields) = payload.as_object_mut() {
                    fields.remove("replaces");
                }
                self.signed_post(&new_order, Some(&payload), None).await?
            }
            resp => resp?,
        };
        let order_url = resp
            .header("location")
            .map(str::to_string)
            .ok_or_else(|| Error::Protocol("newOrder response has no Location".into()))?;
        let order = parse_order(&parse_json(&resp.body)?)?;

        // Publish every pending token first, then tell the CA to validate.
        let thumbprint = self.account.thumbprint();
        let wanted = match how.challenge {
            ChallengeType::Http01 => "http-01",
            ChallengeType::Dns01 => "dns-01",
            ChallengeType::TlsAlpn01 => "tls-alpn-01",
        };
        let mut answers = Vec::new();
        for authz_url in &order.authorizations {
            let authz = parse_authz(&self.fetch_json(authz_url).await?)?;
            // The CA's answer is not trusted: only an identifier we asked for (including whether
            // it is a wildcard) is ours to answer.
            let Some(asked) = crate::parse::requested_name(names, &authz) else {
                return Err(Error::Protocol(format!("the CA sent an authorization for {}, which was not asked for", authz.identifier)));
            };
            match authz.status.as_str() {
                "valid" => continue,
                "pending" => {}
                other => {
                    return Err(Error::Failed(format!("authorization for {} is {other}", authz.identifier)));
                }
            }
            let Some(ch) = authz.challenges.iter().find(|c| c.kind == wanted) else {
                return Err(Error::Failed(format!("no {wanted} challenge offered for {}", authz.identifier)));
            };
            let key_auth = key_authorization(&ch.token, &thumbprint);
            match how.challenge {
                ChallengeType::Http01 => {
                    self.challenges.insert(&ch.token, &key_auth)?;
                    published.tokens.push(ch.token.clone());
                }
                ChallengeType::TlsAlpn01 => {
                    let (cert, key) = crate::tls_alpn::challenge_pair(&authz.identifier, &key_auth)?;
                    let guard = uniproxy_tls::open_alpn_challenge(&crate::tls_alpn::server_name(&authz.identifier), &cert, &key)
                        .map_err(|e| Error::Crypto(format!("challenge certificate: {e}")))?;
                    published.alpn.push(guard);
                }
                ChallengeType::Dns01 if how.provider.is_some() => {
                    published.values.push((authz.identifier.clone(), crate::dns01::txt_value(&key_auth)));
                }
                ChallengeType::Dns01 => {
                    published.dns_ids.push(self.dns.insert(&published.cert, &asked, &key_auth)?);
                    published.records.push((crate::dns01::record_name(&authz.identifier), crate::dns01::txt_value(&key_auth)));
                    let provider = self.provider_name.as_deref().map(|p| format!(" provider-name \"{p}\"")).unwrap_or_default();
                    let vars = self.vars.as_deref().map(|v| format!(" acme-vars \"{v}\"")).unwrap_or_default();
                    uniproxy_rt::note!(
                        "acme: {asked}: create the TXT record _acme-challenge.{} with the value {} (when a name and its wildcard are both ordered, the second record is added beside the first, not instead of it){provider}{vars}",
                        authz.identifier,
                        crate::dns01::txt_value(&key_auth)
                    );
                }
            }
            answers.push((authz_url.clone(), ch.url.clone()));
        }
        // The wait for the operator and the delay have their own limits. The order's deadline
        // starts again after them, so a long wait does not use up the time the CA needs.
        if let Some(provider) = &how.provider
            && !published.values.is_empty()
        {
            published.place(provider, &self.state_dir, self.dns_timeout).await?;
            published.records = published.placed.iter().map(|n| (n.record.name.clone(), n.record.value.clone())).collect();
        }
        self.wait_for_records(published).await?;
        let deadline = deadline_after(self.order_deadline)?;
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
        let key = match self.reuse_key.then(|| last_key(dir)).flatten() {
            Some(key) => key,
            None => KeyPair::generate_for(self.key_curve.algorithm()).map_err(|e| Error::Crypto(format!("certificate key: {e}")))?,
        };
        let csr = CertificateParams::new(names.to_vec())
            .and_then(|mut params| {
                // A CA takes a common name for one more name of the order (RFC 8555, 7.4), so there is none.
                params.distinguished_name = DistinguishedName::new();
                params.serialize_request(&key)
            })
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

    /// The wait before a DNS-01 challenge is answered: the operator's signal, then the delay.
    async fn wait_for_records(&mut self, published: &Published) -> Result<(), Error> {
        if published.records.is_empty() {
            return Ok(());
        }
        if self.dns_cli {
            let limit = deadline_after(self.dns_timeout)?;
            while !published.dns_ids.iter().all(|&id| self.dns.is_ready(id)) {
                if Instant::now() >= limit {
                    return Err(Error::Failed(format!("the TXT records were not marked ready within {:?}", self.dns_timeout)));
                }
                uniproxy_rt::sleep(POLL_MIN).await;
            }
        }
        // HAProxy's order: the operator, then the delay, then the lookups.
        if let Some(delay) = self.dns_delay {
            uniproxy_rt::sleep(delay).await;
        }
        if self.dns_check {
            self.wait_for_txt(published).await?;
        }
        Ok(())
    }

    /// `challenge-ready dns`: every record must be seen with its value at the resolvers, within
    /// `dns_timeout`. A lookup that fails counts as not seen yet.
    async fn wait_for_txt(&self, published: &Published) -> Result<(), Error> {
        let Some(txt) = self.txt.clone() else {
            return Err(Error::Failed("challenge-ready dns: no resolvers are configured for the lookup".into()));
        };
        let limit = deadline_after(self.dns_timeout)?;
        loop {
            let mut all_seen = true;
            for (record, value) in &published.records {
                let seen = match txt.0.lookup(record).await {
                    Ok(values) => values.iter().any(|v| v.as_slice() == value.as_bytes()),
                    Err(_) => false,
                };
                all_seen &= seen;
            }
            if all_seen {
                return Ok(());
            }
            if Instant::now() >= limit {
                return Err(Error::Failed(format!("the TXT records were not seen at the resolvers within {:?}", self.dns_timeout)));
            }
            uniproxy_rt::sleep(POLL_MIN).await;
        }
    }
}

/// Computes a future deadline without panicking on extreme durations.
fn deadline_after(duration: Duration) -> Result<Instant, Error> {
    Instant::now()
        .checked_add(duration)
        .ok_or_else(|| Error::Config("ACME deadline exceeds the representable clock range".into()))
}

/// The key of the certificate that is in use in `dir`, if it can be used again: one that the operator has put
/// there may be of RSA. (This program makes none.)
fn last_key(dir: &Path) -> Option<KeyPair> {
    const MOST: u64 = 64 * 1024;
    let pem = uniproxy_rt::file::read_whole(&pair_paths(dir).1, MOST).ok()?;
    KeyPair::from_pem(std::str::from_utf8(&pem).ok()?).ok()
}

/// How the names of an order are proved, and what it is for.
pub(super) struct How {
    pub(super) challenge: ChallengeType,
    /// Who writes the records of DNS-01.
    pub(super) provider: Option<Rc<Provider>>,
    pub(super) replaces: Option<String>,
}

/// Withdraws published tokens when dropped, on every path out of an order. The records that a provider has
/// written take a request each: [`clear`](Self::clear) removes them. What it does not come to is removed by the
/// next [`leftovers::sweep`].
pub(super) struct Published {
    pub(super) store: ChallengeStore,
    pub(super) tokens: Vec<String>,
    /// The certificate that is ordered.
    pub(super) cert: String,
    pub(super) dns: DnsChallenges,
    /// The records of this order in `dns`, where those of other orders are, too.
    pub(super) dns_ids: Vec<u64>,
    /// The TXT records of dns-01 as (name, value), for the lookup of `dns_check`.
    pub(super) records: Vec<(String, String)>,
    /// Open TLS-ALPN-01 challenges; they end when this is dropped.
    pub(super) alpn: Vec<uniproxy_tls::AlpnChallenge>,
    /// What a provider is to write: the domain and the value.
    pub(super) values: Vec<(String, String)>,
    pub(super) provider: Option<Rc<Provider>>,
    /// What it has written, or has begun to.
    pub(super) placed: Vec<leftovers::Noted>,
    pub(super) turn: Option<Turn>,
}

impl Published {
    /// Nothing yet, for the certificate `cert`.
    pub(super) fn of(client: &AcmeClient, cert: &str) -> Published {
        Published {
            store: client.challenges.clone(),
            tokens: Vec::new(),
            cert: cert.to_string(),
            dns: client.dns.clone(),
            dns_ids: Vec::new(),
            records: Vec::new(),
            alpn: Vec::new(),
            values: Vec::new(),
            provider: None,
            placed: Vec::new(),
            turn: None,
        }
    }

    /// Has `provider` write the records, and waits until the servers of the zone show them.
    async fn place(&mut self, provider: &Rc<Provider>, state_dir: &Path, patience: Duration) -> Result<(), Error> {
        self.provider = Some(provider.clone());
        let limit = deadline_after(patience)?;
        let mut domains: Vec<String> = Vec::new();
        for (domain, _) in &self.values {
            domains.push(domain.clone());
        }
        self.turn = Some(provider.turn(&domains, limit).await?);
        for (domain, value) in std::mem::take(&mut self.values) {
            let name = provider.place(&domain).await?.to_string();
            // Before it is written: what comes to nothing in between is found again.
            let noted = leftovers::note(state_dir, provider.label(), Record { name, value })?;
            self.placed.push(noted);
            let Some(noted) = self.placed.last() else { continue };
            provider.add(&domain, &noted.record, limit).await?;
        }
        let records: Vec<Record> = self.placed.iter().map(|n| n.record.clone()).collect();
        provider.net().wait_until_seen(&records, provider.server(), limit).await
    }

    /// Removes what a provider has written.
    pub(super) async fn clear(&mut self) {
        if let Some(provider) = &self.provider {
            leftovers::remove(provider, std::mem::take(&mut self.placed)).await;
        }
    }
}

impl Drop for Published {
    fn drop(&mut self) {
        for token in &self.tokens {
            self.store.remove(token);
        }
        for id in &self.dns_ids {
            self.dns.remove(*id);
        }
    }
}
