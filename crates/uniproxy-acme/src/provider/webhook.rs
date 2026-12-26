//! A helper of the operator over HTTP, for whatever is not known here. The protocol is that of `httpreq` in lego,
//! so that the servers that people have for it do: `POST <url>/present` and `POST <url>/cleanup`, both with
//! `{"fqdn": "_acme-challenge.example.com.", "value": "<text of the record>"}`. Any 2xx says that it is done.

use std::time::Instant;

use base64::Engine;
use serde_json::json;
use uniproxy_tls::RootsChoice;

use super::api::Api;
use super::{Hidden, HookAuth};
use crate::dns_net::Record;
use crate::error::Error;
use crate::http::Url;

pub(super) struct Webhook {
    api: Api,
    url: Url,
    /// The header Authorization.
    authorization: Option<Hidden>,
}

impl Webhook {
    pub fn new(url: Url, auth: HookAuth, roots: RootsChoice) -> Result<Webhook, Error> {
        let (authorization, secret) = match auth {
            HookAuth::None => (None, None),
            HookAuth::Bearer(token) => (Some(Hidden(format!("Bearer {}", token.0))), Some(token)),
            HookAuth::Basic { user, password } => {
                let both = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{}", password.0));
                (Some(Hidden(format!("Basic {both}"))), Some(password))
            }
        };
        let secrets = secret.into_iter().chain(authorization.clone().map(|Hidden(a)| Hidden(a.split(' ').next_back().unwrap_or_default().to_owned())));
        Ok(Webhook { api: Api::new("webhook", roots, secrets.collect())?, url, authorization })
    }

    async fn call(&self, what: &str, record: &Record, limit: Instant) -> Result<(), Error> {
        let headers: Vec<(&str, &str)> = self.authorization.iter().map(|a| ("Authorization", a.0.as_str())).collect();
        let body = json!({ "fqdn": format!("{}.", record.name), "value": record.value });
        let resp = self.api.call("POST", &self.url.below(what), &headers, Some(&body), limit).await?;
        if (200..300).contains(&resp.status) { Ok(()) } else { Err(self.api.refusal(&resp)) }
    }

    pub async fn add(&self, record: &Record, limit: Instant) -> Result<(), Error> {
        self.call("/present", record, limit).await
    }

    pub async fn remove(&self, record: &Record, limit: Instant) -> Result<(), Error> {
        self.call("/cleanup", record, limit).await
    }
}
