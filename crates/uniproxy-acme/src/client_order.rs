//! The order of a certificate: the challenges of its authorizations, the wait for the records of
//! dns-01, the finalization and the download. Runs on the client of `client.rs`.

use super::*;

impl AcmeClient {
    pub(super) async fn order_certificate(
        &mut self,
        names: &[String],
        published: &mut Published,
    ) -> Result<(Vec<u8>, String), Error> {
        let identifiers: Vec<Value> = names.iter().map(|n| json!({ "type": "dns", "value": n })).collect();
        let new_order = self.directory.new_order.clone();
        let mut payload = json!({ "identifiers": identifiers });
        if let Some(profile) = &self.profile {
            payload["profile"] = json!(profile);
        }
        let resp = self.signed_post(&new_order, Some(&payload), None).await?;
        let order_url = resp
            .header("location")
            .map(str::to_string)
            .ok_or_else(|| Error::Protocol("newOrder response has no Location".into()))?;
        let order = parse_order(&parse_json(&resp.body)?)?;

        // Publish every pending token first, then tell the CA to validate.
        let thumbprint = self.account.thumbprint();
        let wanted = match self.challenge {
            ChallengeType::Http01 => "http-01",
            ChallengeType::Dns01 => "dns-01",
            ChallengeType::TlsAlpn01 => "tls-alpn-01",
        };
        let mut answers = Vec::new();
        for authz_url in &order.authorizations {
            let authz = parse_authz(&self.fetch_json(authz_url).await?)?;
            // The CA's answer is not trusted: only an identifier we asked for (including whether
            // it is a wildcard) is ours to answer.
            if !crate::parse::authorization_was_requested(names, &authz) {
                return Err(Error::Protocol(format!("the CA sent an authorization for {}, which was not asked for", authz.identifier)));
            }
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
            match self.challenge {
                ChallengeType::Http01 => {
                    self.challenges.insert(&ch.token, &key_auth)?;
                    published.tokens.push(ch.token.clone());
                }
                ChallengeType::TlsAlpn01 => {
                    let (cert, key) = crate::tls_alpn::challenge_pair(&authz.identifier, &key_auth)?;
                    let guard = uniproxy_tls::open_alpn_challenge(&authz.identifier, &cert, &key)
                        .map_err(|e| Error::Crypto(format!("challenge certificate: {e}")))?;
                    published.alpn.push(guard);
                }
                ChallengeType::Dns01 => {
                    let identifier = if authz.wildcard { format!("*.{}", authz.identifier) } else { authz.identifier.clone() };
                    self.dns.insert(&identifier, &key_auth)?;
                    published.domains.push(authz.identifier.clone());
                    published.records.push((crate::dns01::record_name(&authz.identifier), crate::dns01::txt_value(&key_auth)));
                    let provider = self.provider_name.as_deref().map(|p| format!(" provider-name \"{p}\"")).unwrap_or_default();
                    let vars = self.vars.as_deref().map(|v| format!(" acme-vars \"{v}\"")).unwrap_or_default();
                    uniproxy_rt::note!(
                        "acme: {identifier}: create the TXT record _acme-challenge.{} with the value {} (when a name and its wildcard are both ordered, the second record is added beside the first, not instead of it){provider}{vars}",
                        authz.identifier,
                        crate::dns01::txt_value(&key_auth)
                    );
                }
            }
            answers.push((authz_url.clone(), ch.url.clone()));
        }
        // The wait for the operator and the delay have their own limits. The order's deadline
        // starts again after them, so a long wait does not use up the time the CA needs.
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
        let key = KeyPair::generate_for(self.key_curve.algorithm())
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

    /// The wait before a DNS-01 challenge is answered: the operator's signal, then the delay.
    async fn wait_for_records(&mut self, published: &Published) -> Result<(), Error> {
        if published.domains.is_empty() {
            return Ok(());
        }
        if self.dns_cli {
            let limit = deadline_after(self.dns_timeout)?;
            while !published.domains.iter().all(|d| self.dns.is_ready(d)) {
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

/// Withdraws published tokens when dropped, on every path out of an order.
pub(super) struct Published {
    pub(super) store: ChallengeStore,
    pub(super) tokens: Vec<String>,
    pub(super) dns: DnsChallenges,
    pub(super) domains: Vec<String>,
    /// The TXT records of dns-01 as (name, value), for the lookup of `dns_check`.
    pub(super) records: Vec<(String, String)>,
    /// Open TLS-ALPN-01 challenges; they end when this is dropped.
    pub(super) alpn: Vec<uniproxy_tls::AlpnChallenge>,
}

impl Drop for Published {
    fn drop(&mut self) {
        for token in &self.tokens {
            self.store.remove(token);
        }
        for domain in &self.domains {
            self.dns.remove(domain);
        }
    }
}
