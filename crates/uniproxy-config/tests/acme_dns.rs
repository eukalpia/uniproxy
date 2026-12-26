//! `dns_provider` of a section and of a site, `tls.on_demand`, and addresses in `crt_store`.

use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::{Config, DnsProvider, OnDemand, Secret, SecretRef, TlsMode, TsigAlgorithm, WebhookAuth};

/// A variable that is there in every test of cargo.
const VAR: &str = "CARGO_PKG_NAME";

fn load(src: &str) -> Config {
    from_yaml(src, "config.yaml").unwrap_or_else(|list| panic!("{src}\n{}", list.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n")))
}

fn errors(src: &str) -> String {
    match from_yaml(src, "config.yaml") {
        Ok(_) => panic!("expected errors for:\n{src}"),
        Err(list) => list.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n"),
    }
}

fn with_provider(provider: &str) -> String {
    format!("tls:\n  acme_challenge: dns-01\n  acme_dns_provider: {provider}\nsites:\n  \"*.example.com\":\n    to: a:1\n")
}

fn env() -> SecretRef {
    SecretRef::Env { name: VAR.into(), value: Secret(std::env::var(VAR).unwrap()) }
}

#[test]
fn every_provider_is_read() {
    let of = |text: &str| load(&with_provider(text)).tls.default_acme().dns_provider.unwrap();
    assert_eq!(of(&format!("{{ cloudflare: {{ token: \"env:{VAR}\" }} }}")), DnsProvider::Cloudflare { token: env(), zone_id: None });
    assert_eq!(
        of("{ rfc2136: { server: 10.0.0.53, key: Uniproxy., secret: \"file:tsig.key\", algorithm: hmac-sha512, zone: example.com } }"),
        DnsProvider::Rfc2136 {
            server: "10.0.0.53:53".parse().unwrap(),
            key: "uniproxy".into(),
            secret: SecretRef::File("tsig.key".into()),
            algorithm: TsigAlgorithm::HmacSha512,
            zone: Some("example.com".into())
        }
    );
    assert_eq!(
        of("{ acme_dns: { url: \"https://auth.example.org\", accounts: \"file:accounts.json\", ca: ca.pem } }"),
        DnsProvider::AcmeDns { url: "https://auth.example.org".into(), accounts: SecretRef::File("accounts.json".into()), ca: Some("ca.pem".into()) }
    );
    let hook = |more: &str| match of(&format!("{{ webhook: {{ url: \"http://127.0.0.1:8080/dns\"{more} }} }}")) {
        DnsProvider::Webhook { auth, .. } => auth,
        other => panic!("{other:?}"),
    };
    assert_eq!(hook(""), WebhookAuth::None);
    assert_eq!(hook(&format!(", token: \"env:{VAR}\"")), WebhookAuth::Token(env()));
    assert_eq!(hook(&format!(", user: me, password: \"env:{VAR}\"")), WebhookAuth::Password { user: "me".into(), password: env() });
    let provider = of(&format!("{{ cloudflare: {{ token: \"env:{VAR}\" }} }}"));
    assert_eq!(provider.variables().collect::<Vec<_>>(), [VAR]);
    assert!(!format!("{provider:?}").contains(&std::env::var(VAR).unwrap()), "{provider:?}");
}

#[test]
fn a_provider_that_cannot_work_is_told_at_its_place() {
    for (provider, says) in [
        ("{}", "ровно один"),
        ("{ cloudflare: { token: \"file:a\" }, webhook: { url: \"https://a.test\" } }", "ровно один"),
        ("{ route53: {} }", "route53"),
        ("{ cloudflare: {} }", "token"),
        ("{ cloudflare: { token: s3cret-in-the-open } }", "env:ИМЯ"),
        ("{ cloudflare: { token: \"env:NO_SUCH_VARIABLE_HERE\" } }", "NO_SUCH_VARIABLE_HERE не задана"),
        ("{ cloudflare: { token: \"file:\" } }", "нужен путь"),
        ("{ cloudflare: { token: \"file:a\", zone_id: \"../x\" } }", "zone_id"),
        ("{ rfc2136: { server: ns.example.com, key: k, secret: \"file:a\" } }", "адрес IP"),
        ("{ rfc2136: { server: 10.0.0.1, key: \"a b\", secret: \"file:a\" } }", "имя DNS"),
        ("{ rfc2136: { server: 10.0.0.1, key: k, secret: \"file:a\", algorithm: hmac-md5 } }", "hmac-md5"),
        ("{ webhook: { url: \"http://hook.example.com/\" } }", "нужен https://"),
        ("{ webhook: { url: \"https://me:pass@hook.example.com/\" } }", "без имени и пароля"),
        ("{ webhook: { url: \"https://a.test\", user: me } }", "вместе с password"),
        ("{ webhook: { url: \"https://a.test\", token: \"file:a\", user: me, password: \"file:b\" } }", "вместе с password"),
        ("{ acme_dns: { url: \"https://a.test\" } }", "accounts"),
    ] {
        let e = errors(&with_provider(provider));
        assert!(e.contains(says) && e.contains("config.yaml:3:"), "{provider}: {e}");
        assert!(!e.contains("s3cret") && !e.contains("me:pass"), "{e}");
    }
}

#[test]
fn a_provider_needs_dns_01_and_does_the_work_of_the_operator() {
    const HOOK: &str = "acme_dns_provider: { webhook: { url: \"https://a.test\" } }";
    let site = "sites:\n  a.example.com:\n    to: a:1\n";
    assert!(errors(&format!("tls: {{ {HOOK} }}\n{site}")).contains("без acme_challenge: dns-01"));
    assert!(errors(&format!("tls: {{ acme_challenge: dns-01, acme_dns_cli: true, {HOOK} }}\n{site}")).contains("acme_dns_cli"));
    assert!(errors(&format!("tls: {{ acme_challenge: dns-01 }}\n{site}")).contains("acme_dns_provider"));
    load(&format!("tls: {{ acme_challenge: dns-01, acme_dns_delay: 5s, {HOOK} }}\n{site}"));
}

#[test]
fn a_site_may_have_a_provider_of_its_own() {
    let c = load(
        "listen: { http: off }\nacme:\n  other: { ca: \"https://ca.test/dir\" }\nsites:\n  \"*.example.com\":\n    to: a:1\n    tls: { acme: other, dns_provider: { webhook: { url: \"https://a.test\" } } }\n  b.example.com:\n    to: a:1\n    tls: { dns_provider: { webhook: { url: \"https://b.test\" } } }\n",
    );
    assert_eq!(c.sites[0].tls, TlsMode::Auto { section: "other".into() });
    assert_eq!(c.sites[1].tls, TlsMode::Auto { section: "default".into() });
    let url = |i: usize| match &c.sites[i].dns_provider {
        Some(DnsProvider::Webhook { url, .. }) => url.clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!((url(0), url(1)), ("https://a.test".into(), "https://b.test".into()));
    let e = errors("sites:\n  a.example.com:\n    to: a:1\n    tls: { cert: a.pem, key: a.key, dns_provider: { webhook: { url: \"https://a.test\" } } }\n");
    assert!(e.contains("cert"), "{e}");
}

#[test]
fn certificates_on_demand_need_somebody_to_ask() {
    let c = load(
        "tls:\n  on_demand: { ask: \"http://panel:5555/check\", at_once: 2, per_hour: 10, names: 50, wait: 5s, refused: 10s, unused: 48h }\nacme:\n  le: { ca: \"https://ca.test/dir\" }\nsites:\n  \"*\":\n    to: a:1\n    tls: on_demand\n  \"*.shops.example.com\":\n    to: a:1\n    tls: { acme: le, on_demand: true }\n",
    );
    let wanted = OnDemand {
        ask: "http://panel:5555/check".into(),
        at_once: 2,
        per_hour: 10,
        names: 50,
        wait: Duration::from_secs(5),
        refused: Duration::from_secs(10),
        unused: Duration::from_secs(48 * 3600),
    };
    assert_eq!(c.tls.on_demand, Some(wanted));
    assert_eq!(c.sites[0].tls, TlsMode::OnDemand { section: "default".into() });
    assert_eq!(c.sites[1].tls, TlsMode::OnDemand { section: "le".into() });

    let site = "sites:\n  \"*\":\n    to: a:1\n    tls: on_demand\n";
    let e = errors(site);
    assert!(e.contains("ask") && e.contains("config.yaml:2:"), "{e}");
    for (block, says) in [
        ("{}", "нужен ask"),
        ("{ at_once: 3 }", "нужен ask"),
        ("{ ask: panel }", "нужен адрес"),
        ("{ ask: \"http://a.test/\", at_once: 0 }", "at_once: от 1 до 100"),
        ("{ ask: \"http://a.test/\", names: 9999999 }", "names"),
        ("{ ask: \"http://a.test/\", wait: 1h }", "wait: от 1s до 600s"),
        ("{ ask: \"http://a.test/\", unused: 1m }", "unused: от 24h"),
        ("{ ask: \"http://a.test/\", burst: 1 }", "burst"),
    ] {
        let e = errors(&format!("tls:\n  on_demand: {block}\n{site}"));
        assert!(e.contains(says) && e.contains("config.yaml:2:"), "{block}: {e}");
    }
    let of_section = "tls: { on_demand: { ask: \"http://a.test/\" } }\nsites:\n  \"*\":\n    to: a:1\n    tls: { acme: nope, on_demand: true }\n";
    assert!(errors(of_section).contains("нет секции acme.nope"));
    // The authority asks over HTTP, and nobody answers there.
    assert!(errors(&format!("listen: {{ http: off }}\ntls: {{ on_demand: {{ ask: \"http://a.test/\" }} }}\n{site}")).contains("listen.http выключен"));
}

#[test]
fn addresses_need_a_section_that_can_prove_them() {
    let store = |tls: &str| format!("tls: {{ {tls}crt_store: [{{ acme: default, ips: [192.0.2.1, \"2001:DB8::1\"] }}] }}\nsites:\n  a.example.com:\n    to: a:1\n");
    let c = load(&store("acme_profile: shortlived, "));
    assert_eq!(c.tls.crt_store[0].cert_name(), "192.0.2.1");
    assert_eq!(c.tls.crt_store[0].ips[1].to_string(), "2001:db8::1");
    load(&store("acme_ca: \"https://ca.test/dir\", "));
    assert!(errors(&store("")).contains("shortlived"));
    let e = errors(&store("acme_ca: \"https://ca.test/dir\", acme_challenge: dns-01, acme_dns_delay: 5s, "));
    assert!(e.contains("адреса так не проверить"), "{e}");
}

#[test]
fn the_key_of_the_last_certificate_may_be_kept() {
    let c = load("tls: { acme_reuse_key: true }\nacme:\n  other: { ca: \"https://ca.test/dir\", reuse_key: true }\nsites:\n  a.example.com:\n    to: a:1\n");
    assert!(c.tls.default_acme().reuse_key && c.acme[0].section.reuse_key);
    assert!(!load("sites:\n  a.example.com:\n    to: a:1\n").tls.acme_reuse_key);
}
