//! Who writes the TXT records of dns-01: from the configuration, with the secrets that it names.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::path::Path;
use std::rc::Rc;

use uniproxy_acme::{Accounts, DnsNet, Hidden, HookAuth, Provider, ProviderConfig, RootsChoice, TsigAlg, TsigSecret};
use uniproxy_config::Config;
use uniproxy_config::model::{DnsProvider, SecretRef, TsigAlgorithm, WebhookAuth};

use super::files::Files;

/// What the records of a section's provider are remembered with.
pub(super) fn of_section(name: &str) -> String {
    format!("section:{name}")
}

/// And those of a site's own.
pub(super) fn of_site(host: &str) -> String {
    format!("site:{host}")
}

/// Every provider of the configuration, by its label. The secrets are read here: the process may have fewer rights
/// later.
pub(super) fn all(config: &Config, files: Files<'_>) -> Result<BTreeMap<String, ProviderConfig>, String> {
    let default = config.tls.acme_dns_provider.as_ref().map(|p| (of_section(super::acme::DEFAULT_SECTION), p, "tls.acme_dns_provider".to_owned()));
    let sections = config.acme.iter().filter_map(|a| Some((of_section(&a.name), a.section.dns_provider.as_ref()?, format!("acme.{}.dns_provider", a.name))));
    // (A site that is at several addresses has one certificate, by the first that says how.)
    let sites = config.sites.iter().filter_map(|s| Some((of_site(&s.host), s.dns_provider.as_ref()?, format!("site {}: tls.dns_provider", s.key()))));
    let mut out = BTreeMap::new();
    for (label, provider, place) in default.into_iter().chain(sections).chain(sites) {
        provider.variables().for_each(uniproxy_api::hide_variable);
        if let Entry::Vacant(free) = out.entry(label) {
            let ready = read(provider, files, &place)?;
            Provider::check(ready.clone()).map_err(|e| format!("{place}: {e}"))?;
            free.insert(ready);
        }
    }
    Ok(out)
}

fn read(provider: &DnsProvider, files: Files<'_>, place: &str) -> Result<ProviderConfig, String> {
    let secret = |s: &SecretRef| -> Result<String, String> {
        match s {
            SecretRef::Env { value, .. } => Ok(value.0.clone()),
            SecretRef::File(path) => {
                let text = String::from_utf8(files.read(path, place)?).map_err(|_| format!("{place}: {}: not a text", path.display()))?;
                let text = text.trim_end_matches(['\r', '\n']);
                if text.is_empty() { Err(format!("{place}: {}: the file is empty", path.display())) } else { Ok(text.to_owned()) }
            }
        }
    };
    let roots = |ca: &Option<std::path::PathBuf>| match ca {
        Some(path) => files.read(path, place).map(RootsChoice::CustomCaPem),
        None => Ok(RootsChoice::WebPki),
    };
    let wrong = |e: String| format!("{place}: {e}");
    Ok(match provider {
        DnsProvider::Cloudflare { token, zone_id } => ProviderConfig::Cloudflare { token: Hidden::new(secret(token)?), zone_id: zone_id.clone() },
        DnsProvider::Rfc2136 { server, key, secret: s, algorithm, zone } => ProviderConfig::Rfc2136 {
            server: *server,
            key: key.clone(),
            algorithm: match algorithm {
                TsigAlgorithm::HmacSha256 => TsigAlg::HmacSha256,
                TsigAlgorithm::HmacSha384 => TsigAlg::HmacSha384,
                TsigAlgorithm::HmacSha512 => TsigAlg::HmacSha512,
            },
            secret: TsigSecret::from_base64(&secret(s)?).map_err(wrong)?,
            zone: zone.clone(),
        },
        DnsProvider::AcmeDns { url, accounts, ca } => {
            ProviderConfig::AcmeDns { url: url.clone(), accounts: Accounts::parse(secret(accounts)?.as_bytes()).map_err(wrong)?, roots: roots(ca)? }
        }
        DnsProvider::Webhook { url, auth, ca } => {
            let auth = match auth {
                WebhookAuth::None => HookAuth::None,
                WebhookAuth::Token(token) => HookAuth::Bearer(Hidden::new(secret(token)?)),
                WebhookAuth::Password { user, password } => HookAuth::Basic { user: user.clone(), password: Hidden::new(secret(password)?) },
            };
            ProviderConfig::Webhook { url: url.clone(), auth, roots: roots(ca)? }
        }
    })
}

/// The providers on the thread that orders: every one is made once, for the orders share what it knows.
pub(super) struct Providers {
    configs: BTreeMap<String, ProviderConfig>,
    ready: RefCell<BTreeMap<String, Rc<Provider>>>,
    net: DnsNet,
}

impl Providers {
    /// `resolvers`: of `dns.servers`; without one those of the system are asked.
    pub fn new(configs: BTreeMap<String, ProviderConfig>, resolvers: Vec<std::net::SocketAddr>) -> Providers {
        Providers { configs, ready: RefCell::default(), net: DnsNet::new(resolvers) }
    }

    pub fn get(&self, label: &str) -> Option<Rc<Provider>> {
        if let Some(ready) = self.ready.borrow().get(label) {
            return Some(ready.clone());
        }
        // (It has passed `Provider::check` at the start.)
        let provider = Rc::new(Provider::new(label, self.configs.get(label)?.clone(), self.net.clone()).ok()?);
        self.ready.borrow_mut().insert(label.to_owned(), provider.clone());
        Some(provider)
    }

    /// Removes the records that orders which do not run any more have left behind, of the sections that keep their
    /// state in `storages`.
    pub async fn sweep(&self, storages: impl Iterator<Item = &Path>) {
        let all: Vec<Rc<Provider>> = self.configs.keys().filter_map(|l| self.get(l)).collect();
        let all: Vec<&Provider> = all.iter().map(Rc::as_ref).collect();
        for storage in storages {
            uniproxy_acme::sweep(storage, &all).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_secrets_are_read_at_the_start_and_shown_nowhere() {
        let dir = std::env::temp_dir().join(format!("uniproxy-providers-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("token"), "t0ken-of-a-file\n").unwrap();
        std::fs::write(dir.join("tsig"), "MDEyMzQ1Njc4OWFiY2RlZg==\n").unwrap();
        std::fs::write(dir.join("empty"), "\n").unwrap();
        let read = |of_section: &str, of_site: &str| {
            let text = format!(
                "tls: {{ acme_challenge: dns-01, acme_dns_provider: {of_section} }}\nsites:\n  a.example.com:\n    to: a:1\n    tls: {{ dns_provider: {of_site} }}\n"
            );
            all(&uniproxy_config::from_yaml(&text, "t.yaml").unwrap_or_else(|e| panic!("{e:?}")), Files::of(Some(&dir)))
        };
        let hook = "{ webhook: { url: \"https://a.test/\", token: \"file:token\" } }";
        let good = read("{ cloudflare: { token: \"file:token\" } }", hook).unwrap();
        assert_eq!(good.keys().collect::<Vec<_>>(), ["section:default", "site:a.example.com"]);
        assert!(!format!("{good:?}").contains("t0ken"), "{good:?}");
        let good = read("{ rfc2136: { server: 10.0.0.1, key: k, secret: \"file:tsig\" } }", hook).unwrap();
        assert!(!format!("{good:?}").contains("48, 49"), "{good:?}");
        for (bad, says) in [
            ("{ cloudflare: { token: \"file:none\" } }", "none"),
            ("{ cloudflare: { token: \"file:empty\" } }", "empty"),
            ("{ rfc2136: { server: 10.0.0.1, key: k, secret: \"file:token\" } }", "base64"),
            ("{ acme_dns: { url: \"https://a.test/\", accounts: \"file:token\" } }", "not JSON"),
        ] {
            let e = read(bad, hook).unwrap_err();
            assert!(e.starts_with("tls.acme_dns_provider: ") && e.contains(says) && !e.contains("t0ken"), "{e}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
