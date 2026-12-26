//! acme-dns (<https://github.com/joohoi/acme-dns>): a small name server that has nothing but the records of
//! dns-01. `_acme-challenge.<domain>` is an alias (CNAME) of a name there, once and for all; an account writes to
//! its own name only.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use uniproxy_tls::RootsChoice;

use super::Hidden;
use super::api::Api;
use crate::dns_net::Record;
use crate::error::Error;
use crate::http::Url;

/// Values that a name there has at the same time: a third one takes the place of the first.
const ROOM: usize = 2;
const MOST_ACCOUNTS: usize = 100_000;

/// What `POST /register` has answered.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Account {
    user: String,
    password: Hidden,
    subdomain: String,
}

/// The accounts by domain, as the clients of acme-dns keep them in a file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Accounts(BTreeMap<String, Account>);

impl Accounts {
    /// `{"example.com": {"username": ..., "password": ..., "subdomain": ..., "fulldomain": ...}, ...}`. The domain `*`
    /// is for all that have none of their own. What is wrong is told without what is in it.
    pub fn parse(json: &[u8]) -> Result<Accounts, String> {
        let v: Value = serde_json::from_slice(json).map_err(|e| format!("not JSON: line {}, column {}", e.line(), e.column()))?;
        let all = v.as_object().ok_or("an object is expected: {\"example.com\": {\"username\", \"password\", \"subdomain\"}}")?;
        if all.is_empty() || all.len() > MOST_ACCOUNTS {
            return Err(format!("{} accounts: at least one is needed, and at most {MOST_ACCOUNTS}", all.len()));
        }
        let mut out = BTreeMap::new();
        for (domain, a) in all {
            let field = |key: &str| {
                let text = a.get(key).and_then(Value::as_str).filter(|t| !t.is_empty() && t.len() <= 256 && t.bytes().all(|b| b.is_ascii_graphic()));
                text.map(str::to_owned).ok_or_else(|| format!("{domain}: no {key}"))
            };
            let account = Account { user: field("username")?, password: Hidden::new(field("password")?), subdomain: field("subdomain")? };
            out.insert(domain.trim_start_matches("*.").to_ascii_lowercase(), account);
        }
        Ok(Accounts(out))
    }

    fn of(&self, domain: &str) -> Result<&Account, Error> {
        let account = self.0.get(domain).or_else(|| self.0.get("*"));
        account.ok_or_else(|| Error::Failed(format!("acme-dns: there is no account for {domain} in the file of the accounts")))
    }
}

pub(super) struct AcmeDns {
    api: Api,
    url: Url,
    accounts: Accounts,
    /// The names there that an order writes to now.
    taken: Rc<RefCell<BTreeSet<String>>>,
}

/// Names that an order has for itself, until this is dropped.
pub(super) struct Taken {
    all: Rc<RefCell<BTreeSet<String>>>,
    mine: Vec<String>,
}

impl Drop for Taken {
    fn drop(&mut self) {
        let mut all = self.all.borrow_mut();
        all.retain(|name| !self.mine.contains(name));
    }
}

impl AcmeDns {
    pub fn new(url: Url, accounts: Accounts, roots: RootsChoice) -> Result<AcmeDns, Error> {
        // (Every password: which one is repeated in an answer is not known.)
        let secrets = if accounts.0.len() > 100 { Vec::new() } else { accounts.0.values().map(|a| a.password.clone()).collect() };
        Ok(AcmeDns { api: Api::new("acme-dns", roots, secrets)?, url, accounts, taken: Rc::default() })
    }

    /// Waits until no other order writes to the names of `domains`: there is no room for its values too.
    pub async fn take(&self, domains: &[String], limit: Instant) -> Result<Taken, Error> {
        let mut values: HashMap<&str, usize> = HashMap::new();
        for d in domains {
            *values.entry(&self.accounts.of(d)?.subdomain).or_default() += 1;
        }
        if values.values().any(|n| *n > ROOM) {
            return Err(Error::Failed(format!("acme-dns keeps {ROOM} values under one name: a certificate with more names needs an account for each of them")));
        }
        loop {
            {
                let mut all = self.taken.borrow_mut();
                if values.keys().all(|v| !all.contains(*v)) {
                    let mine: Vec<String> = values.keys().map(|v| (*v).to_owned()).collect();
                    all.extend(mine.iter().cloned());
                    return Ok(Taken { all: self.taken.clone(), mine });
                }
            }
            if Instant::now() >= limit {
                return Err(Error::Failed("acme-dns: another order has used the same account all the time".into()));
            }
            uniproxy_rt::sleep(Duration::from_millis(200)).await;
        }
    }

    pub async fn add(&self, domain: &str, record: &Record, limit: Instant) -> Result<(), Error> {
        let Account { user, password, subdomain } = self.accounts.of(domain)?;
        let headers = [("X-Api-User", user.as_str()), ("X-Api-Key", password.0.as_str())];
        let body = json!({ "subdomain": subdomain, "txt": record.value });
        let resp = self.api.call("POST", &self.url.below("/update"), &headers, Some(&body), limit).await?;
        if (200..300).contains(&resp.status) { Ok(()) } else { Err(self.api.refusal(&resp)) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_accounts_are_read_and_a_mistake_does_not_show_them() {
        let a = Accounts::parse(br#"{"Example.com": {"username": "u", "password": "p4ss", "subdomain": "s", "fulldomain": "s.auth.test", "allowfrom": []}, "*": {"username": "v", "password": "w", "subdomain": "t"}}"#).unwrap();
        assert_eq!(a.of("example.com").unwrap().subdomain, "s");
        assert_eq!(a.of("other.test").unwrap().subdomain, "t");
        assert!(!format!("{a:?}").contains("p4ss"));
        for bad in ["", "[]", "{}", r#"{"a.test": 1}"#, r#"{"a.test": {"username": "u", "password": "p4ss"}}"#, r#"{"a.test": {"username": "u\r\n", "password": "p4ss", "subdomain": "s"}}"#, r#"{"a.test": "p4ss"#] {
            let e = Accounts::parse(bad.as_bytes()).unwrap_err();
            assert!(!e.contains("p4ss"), "{e}");
        }
    }
}
