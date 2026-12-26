//! The API of Cloudflare, with a token that may edit the records of the zones (and read which zones there are).

use std::cell::RefCell;
use std::collections::HashMap;
use std::time::Instant;

use serde_json::{Value, json};
use uniproxy_tls::RootsChoice;

use super::api::Api;
use super::{Hidden, TTL};
use crate::dns_net::Record;
use crate::error::Error;
use crate::http::{Response, Url, parse_own_url};

const API: &str = "https://api.cloudflare.com/client/v4";
/// "An identical record already exists."
const IDENTICAL: &[i64] = &[81057, 81058];
/// Zones that are remembered.
const MOST_ZONES: usize = 1000;

pub(super) struct Cloudflare {
    api: Api,
    base: Url,
    bearer: Hidden,
    zone_id: Option<String>,
    /// By name: the zones that are known.
    zones: RefCell<HashMap<String, String>>,
}

impl Cloudflare {
    pub fn new(token: Hidden, zone_id: Option<String>) -> Result<Cloudflare, Error> {
        Cloudflare::at(token, zone_id, API, RootsChoice::WebPki)
    }

    pub fn at(token: Hidden, zone_id: Option<String>, url: &str, roots: RootsChoice) -> Result<Cloudflare, Error> {
        if zone_id.as_deref().is_some_and(|id| !is_id(id)) {
            return Err(Error::Config("cloudflare: zone_id: 32 hexadecimal digits are expected".into()));
        }
        let bearer = Hidden(format!("Bearer {}", token.0));
        let api = Api::new("cloudflare", roots, vec![token])?;
        Ok(Cloudflare { api, base: parse_own_url(url)?, bearer, zone_id, zones: RefCell::default() })
    }

    async fn call(&self, method: &str, path: &str, body: Option<&Value>, limit: Instant) -> Result<Response, Error> {
        self.api.call(method, &self.base.below(path), &[("Authorization", &self.bearer.0)], body, limit).await
    }

    /// `result` of an answer that says that all went well.
    fn result(&self, resp: &Response) -> Result<Value, Error> {
        let v: Value = serde_json::from_slice(&resp.body).map_err(|_| self.api.refusal(resp))?;
        if !(200..300).contains(&resp.status) || v.get("success") != Some(&Value::Bool(true)) {
            return Err(self.refusal(resp, &v));
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }

    /// The first error that the answer names, in words.
    fn refusal(&self, resp: &Response, v: &Value) -> Error {
        match first_error(v) {
            Some((code, message)) => self.api.failed(&format!("HTTP {}: {message} ({code})", resp.status)),
            None => self.api.refusal(resp),
        }
    }

    /// The id of the zone that `name` is in: the longest one that the token knows.
    async fn zone(&self, name: &str, limit: Instant) -> Result<String, Error> {
        if let Some(id) = &self.zone_id {
            return Ok(id.clone());
        }
        // (A zone has two labels or more: nobody has a top-level domain there.)
        let above: Vec<&str> = std::iter::successors(Some(name), |n| n.split_once('.').map(|(_, up)| up)).filter(|n| n.contains('.')).collect();
        if let Some(id) = above.iter().find_map(|n| self.zones.borrow().get(*n).cloned()) {
            return Ok(id);
        }
        // `_acme-challenge` itself begins no zone, or hardly ever: it is asked for last.
        for zone in above.iter().skip(1).chain(above.first()) {
            let result = self.result(&self.call("GET", &format!("/zones?status=active&name={zone}"), None, limit).await?)?;
            let found = result.as_array().into_iter().flatten().find(|z| text(z, "name").is_some_and(|n| n.eq_ignore_ascii_case(zone)));
            let Some(id) = found.and_then(|z| text(z, "id")) else { continue };
            if !is_id(id) {
                return Err(self.api.failed("the id of a zone is none"));
            }
            let mut zones = self.zones.borrow_mut();
            if zones.len() >= MOST_ZONES {
                zones.clear();
            }
            zones.insert((*zone).to_owned(), id.to_owned());
            return Ok(id.to_owned());
        }
        Err(self.api.failed(&format!("the token sees no zone for {name} (it needs Zone:Read and DNS:Edit for it, or give zone_id)")))
    }

    /// The ids of the records that are `record`. The filter of the API is not relied on.
    async fn find(&self, zone: &str, record: &Record, limit: Instant) -> Result<Vec<String>, Error> {
        let path = format!("/zones/{zone}/dns_records?type=TXT&per_page=100&name={}&content.contains={}", record.name, record.value);
        let result = self.result(&self.call("GET", &path, None, limit).await?)?;
        let is_ours = |r: &&Value| {
            let content = text(r, "content").unwrap_or_default();
            // (A text comes in quotes, or without in older answers.)
            let content = content.strip_prefix('"').and_then(|c| c.strip_suffix('"')).unwrap_or(content);
            text(r, "type") == Some("TXT") && text(r, "name").is_some_and(|n| n.eq_ignore_ascii_case(&record.name)) && content == record.value
        };
        let ids = result.as_array().into_iter().flatten().filter(is_ours).filter_map(|r| text(r, "id")).filter(|id| is_id(id));
        Ok(ids.map(str::to_owned).collect())
    }

    pub async fn add(&self, record: &Record, limit: Instant) -> Result<(), Error> {
        let zone = self.zone(&record.name, limit).await?;
        let body = json!({ "type": "TXT", "name": record.name, "content": format!("\"{}\"", record.value), "ttl": TTL, "comment": "ACME dns-01, removed after the order" });
        let resp = self.call("POST", &format!("/zones/{zone}/dns_records"), Some(&body), limit).await?;
        match self.result(&resp) {
            Ok(_) => Ok(()),
            // The first attempt was done, but its answer was lost.
            Err(_) if serde_json::from_slice(&resp.body).ok().as_ref().and_then(first_error).is_some_and(|(code, _)| IDENTICAL.contains(&code)) => Ok(()),
            Err(e) => {
                // A zone that has been removed and made again has another id.
                self.zones.borrow_mut().clear();
                Err(e)
            }
        }
    }

    pub async fn remove(&self, record: &Record, limit: Instant) -> Result<(), Error> {
        let zone = self.zone(&record.name, limit).await?;
        for id in self.find(&zone, record, limit).await? {
            let resp = self.call("DELETE", &format!("/zones/{zone}/dns_records/{id}"), None, limit).await?;
            if resp.status != 404 {
                self.result(&resp)?;
            }
        }
        Ok(())
    }
}

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn first_error(v: &Value) -> Option<(i64, &str)> {
    let e = v.get("errors")?.as_array()?.first()?;
    Some((e.get("code")?.as_i64()?, text(e, "message").unwrap_or_default()))
}

/// An id becomes a part of the address of a request.
fn is_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}
