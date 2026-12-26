//! The TLS of the addresses of `listen.more`. Each has the certificates of its own sites and shows no
//! other: neither those of the sites at another address, nor those of `tls.certs` that no site here has
//! a use for. (A site `*` has a use for all of them.) `tls.crt_lists` are for `listen.https`.

use std::collections::HashSet;
use std::sync::Arc;

use uniproxy_config::Config;
use uniproxy_config::model::{MoreListen, Site, TlsMode};
use uniproxy_http::TlsConfigs;
use uniproxy_rt::note;
use uniproxy_tls::{ListenerCerts, ServedCerts, TlsParams};

use super::acme::{Auto, needs_http, proves_wildcards, publicly_certifiable};
use super::on_demand;
use super::files::Pair;
use super::{Files, Wanted, add, add_own, alpn, configs, with_gate};

fn sites_of<'a>(config: &'a Config, l: &'a MoreListen) -> impl Iterator<Item = &'a Site> + Clone {
    config.sites.iter().filter(|s| s.listener.as_ref() == Some(&l.name))
}

/// The certificates of `l`, the address with the number `on` (see [`Auto`]). Its sites have one each, or
/// will get it from an authority or from our own: those go to `wanted`. One that cannot get any is shown behind the default
/// certificate, and without that it is an error, for nobody would ever reach it.
pub(super) fn certs(config: &Config, l: &MoreListen, on: usize, all: &Arc<ServedCerts>, files: Files<'_>, wanted: &mut Wanted) -> Result<ListenerCerts, String> {
    let certs = all.listener();
    let strict = config.tls.strict_sni;
    let mut set = OfSet { certs: &certs, hosts: Vec::new(), found: HashSet::new() };
    set.hosts.extend(sites_of(config, l).filter(|s| matches!(s.tls, TlsMode::Auto { .. })).map(|s| s.host.clone()));
    if !set.hosts.is_empty() {
        const WHAT: &str = "tls.certs";
        for pair in files.set(&config.tls.certs, WHAT)? {
            set.take(&pair, WHAT)?;
        }
    }
    if let Some(entry) = &config.tls.default_cert {
        const WHAT: &str = "tls.default_cert";
        let pair = files.one(entry, WHAT)?;
        set.take(&pair, WHAT)?;
        if !strict {
            add(&certs, &pair, &[], WHAT)?;
            certs.set_default(&pair.name);
        }
    }
    let found = set.found;
    wanted.own.extend(sites_of(config, l).filter(|s| matches!(s.tls, TlsMode::Internal)).map(|s| (s.host.clone(), on)));
    let has_default = !strict && (config.tls.default_cert.is_some() || sites_of(config, l).any(|s| s.host == "*" && matches!(s.tls, TlsMode::Manual { .. })));
    // Whatever name a client asks for is the business of `*`, and so is one that asks for none.
    add_own(&certs, sites_of(config, l), files, |pair, hosts| {
        if !strict && hosts.iter().any(|h| h == "*") {
            certs.set_default(&pair.name);
        }
    })?;
    for site in sites_of(config, l).filter(|s| !found.contains(&s.host)) {
        let TlsMode::Auto { section } = &site.tls else { continue };
        let why = if site.host == "*" {
            "у \"*\" нет имени, на которое его выдать"
        } else if site.host.starts_with("*.") && site.dns_provider.is_none() && !proves_wildcards(config, section) {
            "на шаблон его выдают только по acme_challenge: dns-01"
        } else if !publicly_certifiable(&site.host) {
            "на такое имя его не выдаст ни один публичный центр"
        } else if config.listen.http.is_none() && needs_http(config, site, section) {
            "ACME спрашивает через listen.http, а он выключен"
        } else {
            wanted.auto.push(Auto::of(site, section, on));
            continue;
        };
        if has_default {
            note!("warning: сайт {}: нет сертификата на это имя, а {why}: клиенты увидят сертификат по умолчанию", site.key());
            continue;
        }
        return Err(format!("сайт {}: нет сертификата: в tls.certs его нет, а {why}. Задайте сайту tls: {{cert, key}}", site.key()));
    }
    Ok(certs)
}

/// What the sites without a certificate of their own take from the common set.
struct OfSet<'a> {
    certs: &'a ListenerCerts,
    hosts: Vec<String>,
    /// Those that a certificate is for.
    found: HashSet<String>,
}

impl OfSet<'_> {
    fn take(&mut self, pair: &Pair, what: &str) -> Result<(), String> {
        // Asked aside, for what is added is shown.
        let others: HashSet<String> = add(&Arc::<ServedCerts>::default().listener(), pair, &self.hosts, what)?.into_iter().collect();
        let mut here = self.hosts.iter().filter(|host| *host == "*" || !others.contains(*host)).cloned().peekable();
        if here.peek().is_none() {
            return Ok(());
        }
        self.found.extend(here);
        add(self.certs, pair, &[], what).map(drop)
    }
}

/// The configurations of `l`, for its certificates.
pub(super) fn tls(
    config: &Config,
    l: &MoreListen,
    certs: &ListenerCerts,
    shared: Option<&Arc<on_demand::Shared>>,
    params: &TlsParams,
    all: &Arc<ServedCerts>,
    files: Files<'_>,
) -> Result<TlsConfigs, String> {
    let gate = shared.and_then(|s| on_demand::Gate::of(s, sites_of(config, l), certs, None));
    let params = TlsParams { tickets_at: Some(Arc::from(l.name.as_str())), early_data: l.opts.early_data, ..params.clone() };
    let tls = configs(sites_of(config, l), certs, with_gate(&gate, certs.resolver()), &alpn(config, &l.opts), &params, all, files)?;
    Ok(match gate {
        Some(gate) => tls.with_gate(gate),
        None => tls,
    })
}
