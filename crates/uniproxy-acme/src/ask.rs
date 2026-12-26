//! Whether a name may have a certificate: the operator's own service is asked, before a CA is. The protocol is that of
//! `ask` in Caddy: `GET <address>?domain=<name>`, and 200 says yes.

use std::time::Duration;

use uniproxy_tls::RootsChoice;

use crate::error::Error;
use crate::http::{HttpClient, Url, parse_own_url};

/// For one question.
const PATIENCE: Duration = Duration::from_secs(10);

/// What the service has said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Yes,
    No,
    /// It did not say either, and why. That is no "yes".
    Unknown(String),
}

/// The service that is asked. (Its address comes from the configuration, so it may be anywhere, also without TLS.)
pub struct Ask {
    http: HttpClient,
    url: Url,
}

impl Ask {
    /// # Errors
    ///
    /// [`Error::Config`] for an address that is none.
    pub fn new(url: &str, roots: RootsChoice) -> Result<Ask, Error> {
        Ok(Ask { url: parse_own_url(url)?, http: HttpClient::new(roots, PATIENCE)? })
    }

    /// Asks about `name`, a DNS name in lower case, which needs no escaping.
    pub async fn about(&self, name: &str) -> Answer {
        if let Err(e) = crate::parse::check_dns_name(name, false) {
            return Answer::Unknown(e.to_string());
        }
        match self.http.request("GET", &self.url.with_parameter("domain", name), &[], None).await {
            Ok(resp) if resp.status == 200 => Answer::Yes,
            Ok(resp) if resp.status == 429 || resp.status >= 500 => Answer::Unknown(format!("HTTP {}", resp.status)),
            // (Where a redirect leads is not looked at.)
            Ok(_) => Answer::No,
            Err(e) => Answer::Unknown(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn only_200_is_a_yes() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let answers = ["200 OK", "204 No Content", "302 Found\r\nLocation: /yes", "404 Not Found", "403 Forbidden", "500 Oops", "429 Later"];
        let served = std::thread::spawn(move || {
            answers.map(|status| {
                let (mut s, _) = listener.accept().unwrap();
                let mut head = [0; 4096];
                let n = s.read(&mut head).unwrap();
                s.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes()).unwrap();
                String::from_utf8_lossy(&head[..n]).lines().next().unwrap_or_default().to_owned()
            })
        });
        uniproxy_rt::block_on(async {
            let ask = Ask::new(&format!("http://{addr}/check?key=1"), RootsChoice::WebPki).unwrap();
            let mut said = Vec::new();
            for _ in answers {
                said.push(ask.about("shop.example.com").await);
            }
            let unknown = |status: &str| Answer::Unknown(format!("HTTP {status}"));
            assert_eq!(said, [Answer::Yes, Answer::No, Answer::No, Answer::No, Answer::No, unknown("500"), unknown("429")]);
            assert!(matches!(ask.about("a&b=c.example.com").await, Answer::Unknown(_)), "it would be another question");
            assert!(served.join().unwrap().iter().all(|line| line == "GET /check?key=1&domain=shop.example.com HTTP/1.1"));
            assert!(matches!(ask.about("shop.example.com").await, Answer::Unknown(_)), "nobody is there");
        });
    }
}
