//! Requests to an API that has limits, is slow or is out of order for a while: they are repeated as long as
//! that makes sense, and what is told of a failure has no secret in it.

use std::rc::Rc;
use std::time::{Duration, Instant};

use serde_json::Value;
use uniproxy_tls::RootsChoice;

use super::Hidden;
use crate::error::Error;
use crate::http::{HttpClient, Response, Url};
use crate::parse::{backoff, retry_after_secs};

/// One request with its answer.
const REQUEST: Duration = Duration::from_secs(30);
/// Attempts after the first one.
const MAX_RETRIES: u32 = 4;
/// What of a message of the other side goes into ours.
const MOST_SAID: usize = 200;

#[derive(Clone)]
pub(super) struct Api {
    http: Rc<HttpClient>,
    /// For the messages.
    who: &'static str,
    secrets: Vec<Hidden>,
}

impl Api {
    pub fn new(who: &'static str, roots: RootsChoice, secrets: Vec<Hidden>) -> Result<Api, Error> {
        Ok(Api { http: Rc::new(HttpClient::new(roots, REQUEST)?), who, secrets })
    }

    /// The same, for requests with one more secret.
    pub fn with(&self, secret: &Hidden) -> Api {
        let mut api = self.clone();
        api.secrets.push(secret.clone());
        api
    }

    /// Sends a request until there is an answer that is not "later" (429) or "I am broken" (5xx), or `limit`
    /// comes. (Whatever goes there may come twice: a request may be done though its answer is lost.)
    pub async fn call(&self, method: &str, url: &Url, headers: &[(&str, &str)], body: Option<&Value>, limit: Instant) -> Result<Response, Error> {
        let bytes = body.map(|b| b.to_string().into_bytes());
        let mut headers = headers.to_vec();
        headers.push(("Accept", "application/json"));
        if bytes.is_some() {
            headers.push(("Content-Type", "application/json"));
        }
        let mut tries = 0;
        loop {
            let left = limit.saturating_duration_since(Instant::now());
            let sent = uniproxy_rt::timeout(left, self.http.request(method, url, &headers, bytes.as_deref())).await.unwrap_or(Err(Error::Timeout));
            let (wrong, after) = match sent {
                Ok(resp) if resp.status == 429 || resp.status >= 500 => {
                    let after = resp.header("retry-after").map(str::to_owned);
                    (self.refusal(&resp), after)
                }
                Ok(resp) => return Ok(resp),
                // Asking again does not make these better.
                Err(e @ (Error::Config(_) | Error::Protocol(_))) => return Err(self.failed(&e.to_string())),
                Err(e) => (self.failed(&e.to_string()), None),
            };
            let wait = backoff(tries, after.as_deref()).filter(|wait| tries < MAX_RETRIES && Instant::now() + *wait < limit);
            let Some(wait) = wait else {
                let later = after.as_deref().and_then(retry_after_secs).map(|s| format!(" (it asks to come back in {s} s)")).unwrap_or_default();
                return Err(Error::Failed(format!("{}{later}", self.said(wrong))));
            };
            tries += 1;
            uniproxy_rt::sleep(wait).await;
        }
    }

    fn said(&self, e: Error) -> String {
        match e {
            Error::Failed(m) => m,
            e => e.to_string(),
        }
    }

    pub fn failed(&self, why: &str) -> Error {
        Error::Failed(format!("{}: {}", self.who, self.clean(why)))
    }

    /// The error for an answer that is no success.
    pub fn refusal(&self, resp: &Response) -> Error {
        let text = String::from_utf8_lossy(&resp.body);
        self.failed(&format!("HTTP {}: {text}", resp.status))
    }

    /// `text` in one short line, without a secret: an API may repeat what it was sent.
    fn clean(&self, text: &str) -> String {
        let mut text = text.to_owned();
        for Hidden(secret) in &self.secrets {
            if !secret.is_empty() {
                text = text.replace(secret.as_str(), "***");
            }
        }
        let line: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
        match line.char_indices().nth(MOST_SAID) {
            Some((at, _)) => format!("{}...", &line[..at]),
            None => line,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_is_one_short_line_without_a_secret() {
        let api = Api::new("api", RootsChoice::WebPki, vec![Hidden::new("s3cret"), Hidden::new("")]).unwrap();
        let said = |status, body: &str| api.refusal(&Response { status, headers: Vec::new(), body: body.as_bytes().to_vec() }).to_string();
        assert_eq!(said(403, "no: s3cret\r\nx s3cret"), "ACME failure: api: HTTP 403: no: ***  x ***");
        // (However often it is repeated, no beginning of one is left at the end.)
        for n in 1..400 {
            let text = said(400, &"s3cret".repeat(n));
            assert!(!text.contains("s3"), "{n}: {text}");
        }
        assert!(said(400, &"я".repeat(5000)).chars().count() < 300);
        assert!(!format!("{:?}", Hidden::new("s3cret")).contains("s3cret"));
    }
}
