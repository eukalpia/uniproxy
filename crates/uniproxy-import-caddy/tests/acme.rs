//! Certificates of an authority: the providers of DNS, secrets, sites on demand, accounts, and addresses.

use std::collections::HashMap;
use std::io;
use std::path::Path;

use uniproxy_config::model::{AcmeChallengeType, AcmeSection, Config, DnsProvider, HttpMode, SecretRef, TlsMode, TsigAlgorithm, WebhookAuth};
use uniproxy_import_caddy::{Conversion, Place, Severity, convert};

use crate::support::*;

/// What stands for a secret in these tests: it is never to be seen again.
const SECRET: &str = "s3cr3t-VaLuE";

/// A variable that is set wherever the tests run: UniProxy wants to see it when it reads `env:`.
const SET: &str = "PATH";

fn asks(tls: &str) -> String {
    format!("*.a.test {{\n\ttls {{\n{tls}\n\t}}\n\trespond a\n}}\n")
}

fn account<'a>(cfg: &'a Config, name: &str) -> &'a AcmeSection {
    &cfg.acme.iter().find(|a| a.name == name).unwrap_or_else(|| panic!("no section {name}")).section
}

/// The provider of the only site, which has a section of its own.
fn provider(src: &str) -> DnsProvider {
    let (cfg, ..) = ok(src);
    assert!(matches!(&cfg.sites[0].tls, TlsMode::Auto { section } if section == "acme_1"));
    let section = account(&cfg, "acme_1");
    assert_eq!(section.challenge, AcmeChallengeType::Dns01);
    section.dns_provider.clone().unwrap()
}

fn file(secret: &SecretRef) -> String {
    match secret {
        SecretRef::File(path) => path.display().to_string(),
        SecretRef::Env { .. } => panic!("a variable, and not a file"),
    }
}

/// All that anybody gets to see of an import.
fn seen(c: &Conversion) -> String {
    let mut out = c.yaml.clone().unwrap_or_default();
    c.diagnostics.iter().for_each(|d| out.push_str(&format!("\n{}: {}", d.line, d.message)));
    out
}

#[test]
fn a_wildcard_is_proved_by_a_record() {
    let src = asks(&format!("\t\tdns cloudflare {SECRET}"));
    let DnsProvider::Cloudflare { token, zone_id: None } = provider(&src) else { panic!() };
    assert_eq!(file(&token), "cloudflare.token");
    // Where it is to be put is said with the line of the Caddyfile.
    warned(&src, 3, "cloudflare.token");
    assert!(!seen(&conv(&src)).contains(SECRET));
}

#[test]
fn a_provider_for_all_sites() {
    let src = format!("{{\n\temail a@a.test\n\tacme_dns cloudflare {{env.{SET}}}\n}}\n*.a.test {{\n\trespond a\n}}\nb.test {{\n\trespond b\n}}\n");
    let (cfg, _, text) = ok(&src);
    assert!(cfg.sites.iter().all(|s| matches!(&s.tls, TlsMode::Auto { section } if section == "default")), "{text}");
    let tls = cfg.tls.clone();
    assert_eq!(tls.acme_challenge, AcmeChallengeType::Dns01);
    assert!(matches!(&tls.acme_dns_provider, Some(DnsProvider::Cloudflare { token: SecretRef::Env { name, .. }, .. }) if name == SET), "{text}");
    // `dns` is for those that name none, in whatever order they stand.
    for ask in [format!("{{\n\tacme_dns\n\tdns cloudflare {{env.{SET}}}\n}}\n*.a.test {{\n\trespond a\n}}\n"), format!("{{\n\tdns cloudflare {{env.{SET}}}\n}}\n{}", asks("\t\tdns"))] {
        assert!(yaml(&ask).contains(&format!("{{cloudflare: {{token: \"env:{SET}\"}}}}")));
    }
    refused(&asks("\t\tdns"), 3, "какой провайдер");
    refused("{\n\tdns\n\tacme_dns\n}\n*.a.test {\n\trespond a\n}\n", 3, "какой провайдер");
    warned("{\n\tdns cloudflare x\n}\na.test {\n\trespond a\n}\n", 2, "никто не берёт");
}

/// The variable is of the machine where UniProxy runs, and not of the one where it is imported.
#[test]
fn a_variable_need_not_be_set_here() {
    for word in ["{env.UNIPROXY_NOT_SET}", "{$UNIPROXY_NOT_SET}"] {
        let c = conv(&asks(&format!("\t\tdns cloudflare {word}")));
        let text = c.yaml.as_deref().unwrap_or_else(|| panic!("{word}: {:#?}", c.diagnostics));
        assert!(text.contains("token: \"env:UNIPROXY_NOT_SET\"") && !text.contains("uniproxy-import.env"), "{text}");
        assert!(c.diagnostics.iter().any(|d| d.line == 3 && d.message.contains("UNIPROXY_NOT_SET")), "{:#?}", c.diagnostics);
    }
    let DnsProvider::Cloudflare { token, .. } = provider(&asks("\t\tdns cloudflare {file./run/secrets/cf}")) else { panic!() };
    assert_eq!(file(&token), "/run/secrets/cf");
}

struct Set(HashMap<&'static str, &'static str>);

impl Place for Set {
    fn env(&self, name: &str) -> Option<String> {
        self.0.get(name).map(|v| (*v).to_owned())
    }

    fn read(&self, path: &Path) -> io::Result<String> {
        match path.to_str() {
            Some("/etc/caddy/acmedns.json") => Ok(format!("{{\"a.test\": {{\"username\": \"u\", \"password\": \"{SECRET}\", \"subdomain\": \"s\", \"server_url\": \"https:\\/\\/dns.test/\"}}}}")),
            Some("/two.json") => Ok("{\"a\": {\"server_url\": \"https://a\"}, \"b\": {\"server_url\": \"https://b\"}}".into()),
            _ => Err(io::ErrorKind::NotFound.into()),
        }
    }

    fn list(&self, _: &Path) -> io::Result<Vec<String>> {
        Err(io::ErrorKind::NotFound.into())
    }
}

fn set() -> Set {
    Set(HashMap::from([("TOKEN", SECRET), ("HOST", "app"), ("DNS", "10.0.0.53")]))
}

/// `{$NAME}` puts the value into the file before anybody reads it. Of a secret only the name goes on.
#[test]
fn the_value_of_a_variable_is_not_copied_where_a_secret_stands() {
    let through = "(cf) {\n\ttls {\n\t\tdns cloudflare {args[0]}\n\t}\n}\n*.a.test {\n\timport cf {$TOKEN}\n\trespond a\n}\n".to_owned();
    for src in [asks("\t\tdns cloudflare {$TOKEN}"), asks("\t\tdns cloudflare \"{$TOKEN}\""), asks("\t\tdns cloudflare {\n\t\t\tapi_token {$TOKEN}\n\t\t}"), through, "{\n\tacme_dns cloudflare {$TOKEN}\n}\n*.a.test {\n\trespond a\n}\n".into()] {
        let c = convert(&src, "Caddyfile", &set());
        let all = seen(&c);
        assert!(c.yaml.is_some() && all.contains("token: \"env:TOKEN\"") && !all.contains(SECRET), "{all}\n{src}");
        assert!(!all.contains("записано в YAML как есть"), "{all}");
    }
    // (A field of this name is no provider.)
    assert!(seen(&convert(":80 {\n\theader {\n\t\tdns {$HOST}\n\t}\n\trespond a\n}\n", "Caddyfile", &set())).contains("записано в YAML как есть"));
    // Next to it a value is copied as everywhere, and told of.
    let c = convert(&asks(&format!("\t\tdns rfc2136 {{\n\t\t\tserver {{$DNS}}\n\t\t\tkey_name k\n\t\t\tkey {SECRET}\n\t\t}}")), "Caddyfile", &set());
    let all = seen(&c);
    assert!(all.contains("server: \"10.0.0.53\"") && all.contains("{$DNS}"), "{all}");
    // A variable that nobody has set is still an error wherever its value is needed.
    for (src, line) in [(asks("\t\tdns rfc2136 {\n\t\t\tserver {$NOT}\n\t\t\tkey_name k\n\t\t\tkey k\n\t\t}"), 4), ("(s) {\n\trespond {args[0]}\n}\n:80 {\n\timport s {$NOT}\n}\n".into(), 5), (":80 {\n\trespond \"a {$NOT}\"\n}\n".into(), 2), (":80 {\n\theader {\n\t\tdns {$NOT}\n\t}\n\trespond a\n}\n".into(), 3), ("http://dns {\n\trespond {$NOT}\n}\n".into(), 2)] {
        refused(&src, line, "переменная NOT не задана");
        assert_eq!(conv(&src).diagnostics.iter().filter(|d| d.severity == Severity::Error).count(), 1, "{src}");
    }
}

/// However wrong it is written: a message has the line, and not what stands there.
#[test]
fn no_secret_is_ever_told() {
    let s = SECRET;
    let lines = [
        format!("dns {s}"),
        format!("dns cloudflare {s} {s}"),
        format!("dns cloudflare a{s}{{env.X}}"),
        format!("dns cloudflare {{\n\t\t\t{s}\n\t\t}}"),
        format!("dns cloudflare {{\n\t\t\tapi_token {s} {s}\n\t\t}}"),
        format!("dns cloudflare {{\n\t\t\tapi_token {s}\n\t\t\tzone_token {s}2\n\t\t}}"),
        format!("dns cloudflare {{\n\t\t\ttoken {s}\n\t\t}}"),
        format!("dns route53 {{\n\t\t\tsecret_access_key {s}\n\t\t}}"),
        format!("dns rfc2136 {{\n\t\t\tkey {s}\n\t\t}}"),
        format!("dns rfc2136 {{\n\t\t\tserver ns.a.test\n\t\t\tkey_name k\n\t\t\tkey {s}\n\t\t}}"),
        format!("dns rfc2136 {{\n\t\t\tserver 10.0.0.1\n\t\t\tkey_name \"k k\"\n\t\t\tkey {s}\n\t\t}}"),
        format!("dns acmedns {{\n\t\t\tusername {s}\n\t\t\tpassword {s}\n\t\t\tsubdomain {s}\n\t\t}}"),
        format!("dns acmedns {{\n\t\t\tusername {s}\n\t\t\tpassword {s}\n\t\t\tsubdomain {s}\n\t\t\tserver_url http://dns.test\n\t\t}}"),
        format!("dns acmeproxy {{\n\t\t\tendpoint http://dns.test\n\t\t\tusername u\n\t\t\tpassword {s}\n\t\t}}"),
        format!("dns acmeproxy {{\n\t\t\tendpoint https://dns.test\n\t\t\tpassword {s}\n\t\t}}"),
        format!("eab {s}"),
        format!("eab id {s} {s}"),
        format!("eab {s} {s}2"),
        format!("issuer zerossl {s}"),
        format!("issuer acme {{\n\t\t\teab {s}\n\t\t}}"),
        format!("issuer acme {{\n\t\t\tdns cloudflare {s}\n\t\t\tdns {s}\n\t\t}}"),
    ];
    for line in lines {
        let all = seen(&conv(&asks(&format!("\t\t{line}"))));
        assert!(!all.is_empty() && !all.contains(s), "{all}\n{line}");
    }
    for global in [format!("acme_dns {s}"), format!("dns cloudflare {s}"), format!("acme_eab {{\n\t\tkey_id {s}\n\t}}"), format!("acme_eab {{\n\t\tkey_id {s}\n\t\tmac_key {s}\n\t}}"), format!("cert_issuer zerossl {s}")] {
        let all = seen(&conv(&format!("{{\n\t{global}\n}}\na.test {{\n\trespond a\n}}\n")));
        assert!(!all.is_empty() && !all.contains(s), "{all}\n{global}");
    }
}

#[test]
fn other_providers() {
    let src = asks(&format!("\t\tdns rfc2136 {{\n\t\t\tkey_name acme.key.\n\t\t\tkey_alg hmac-sha512.\n\t\t\tkey \"{SECRET}\"\n\t\t\tserver 10.0.0.53:5353\n\t\t}}"));
    let DnsProvider::Rfc2136 { server, key, secret, algorithm, zone: None } = provider(&src) else { panic!() };
    assert_eq!((server.to_string().as_str(), key.as_str(), file(&secret).as_str(), algorithm), ("10.0.0.53:5353", "acme.key", "tsig.secret", TsigAlgorithm::HmacSha512));
    refused(&src.replace("sha512.", "md5"), 5, "key_alg");
    refused(&src.replace("10.0.0.53:5353", "ns.a.test"), 7, "IP-адрес");

    let src = asks(&format!("\t\tdns acmedns {{\n\t\t\tusername u\n\t\t\tpassword {SECRET}\n\t\t\tsubdomain s\n\t\t\tserver_url https://dns.test/\n\t\t}}"));
    let DnsProvider::AcmeDns { url, accounts, ca: None } = provider(&src) else { panic!() };
    assert_eq!((url.as_str(), file(&accounts).as_str()), ("https://dns.test", "acme-dns.json"));
    warned(&src, 3, "\"username\"");

    let in_block = convert(&asks("\t\tdns acmedns {\n\t\t\tconfig_file_path /etc/caddy/acmedns.json\n\t\t}"), "Caddyfile", &set());
    let c = convert(&asks("\t\tdns acmedns /etc/caddy/acmedns.json"), "Caddyfile", &set());
    assert_eq!(in_block.yaml, c.yaml);
    let all = seen(&c);
    assert!(all.contains("{acme_dns: {url: \"https://dns.test\", accounts: \"file:/etc/caddy/acmedns.json\"}}") && !all.contains(SECRET), "{all}");
    for path in ["/two.json", "/none.json"] {
        let c = convert(&asks(&format!("\t\tdns acmedns {path}")), "Caddyfile", &set());
        assert!(c.yaml.is_none() && c.diagnostics.iter().any(|d| d.line == 3 && d.message.contains(path)), "{:#?}", c.diagnostics);
    }

    // The address stands in the line, as the manual of the module has it, or in the block.
    for (line, first) in [("https://proxy.test/ ", ""), ("", "endpoint https://proxy.test/\n\t\t\t")] {
        let src = asks(&format!("\t\tdns acmeproxy {line}{{\n\t\t\t{first}username bob\n\t\t\tpassword {SECRET}\n\t\t}}"));
        let DnsProvider::Webhook { url, auth: WebhookAuth::Password { user, password }, .. } = provider(&src) else { panic!() };
        assert_eq!((url.as_str(), user.as_str(), file(&password).as_str()), ("https://proxy.test", "bob", "webhook.password"));
    }

    refused(&asks("\t\tdns route53 {\n\t\t\tregion x\n\t\t}"), 3, "httpreq");
}

#[test]
fn every_secret_has_its_file() {
    let site = |name: &str, token: &str| format!("*.{name}.test {{\n\ttls {{\n\t\tdns cloudflare {token}\n\t}}\n\trespond a\n}}\n");
    let (cfg, said, text) = ok(&[site("a", "one"), site("b", "two"), site("c", "one")].concat());
    let names: Vec<String> = cfg.acme.iter().map(|a| if let Some(DnsProvider::Cloudflare { token, .. }) = &a.section.dns_provider { file(token) } else { String::new() }).collect();
    assert_eq!(names, ["cloudflare.token", "cloudflare-2.token"], "{text}");
    let sections: Vec<&TlsMode> = cfg.sites.iter().map(|s| &s.tls).collect();
    assert!(sections[0] == sections[2] && sections[0] != sections[1]);
    assert_eq!(said.iter().map(|d| d.line).collect::<Vec<_>>(), [3, 9], "{said:#?}");
}

#[test]
fn how_long_a_record_is_waited_for() {
    let (cfg, _, text) = ok(&asks("\t\tdns cloudflare x\n\t\tpropagation_delay 30s\n\t\tpropagation_timeout 5m\n\t\tdns_challenge_override_domain b.test"));
    let section = account(&cfg, "acme_1");
    assert_eq!((section.dns_delay.map(|d| d.as_secs()), section.dns_timeout.map(|d| d.as_secs())), (Some(30), Some(300)), "{text}");
    for (line, what) in [("resolvers 1.1.1.1", "dns.servers"), ("propagation_timeout -1", "на серверах зоны"), ("dns_ttl 1m", "dns_ttl")] {
        warned(&asks(&format!("\t\tdns cloudflare x\n\t\t{line}")), 4, what);
    }
    refused(&asks("\t\tdns cloudflare x\n\t\tpropagation_delay soon"), 4, "propagation_delay");
    // Nothing is to wait for without a record.
    warned("a.test {\n\ttls {\n\t\tpropagation_delay 30s\n\t}\n\trespond a\n}\n", 2, "без dns");
    // A site takes the common provider and has its own times.
    let (cfg, ..) = ok("{\n\tacme_dns cloudflare x\n}\n*.a.test {\n\ttls {\n\t\tpropagation_delay 1m\n\t}\n\trespond a\n}\n");
    assert!(account(&cfg, "acme_1").dns_provider.is_some() && account(&cfg, "acme_1").dns_delay.is_some());
}

#[test]
fn certificates_on_demand_and_who_is_asked() {
    let of = |global: &str, tls: &str| format!("{{\n\ton_demand_tls {{\n\t\t{global}\n\t}}\n}}\nhttps:// {{\n\ttls {tls}{{\n\t\ton_demand\n\t}}\n\trespond a\n}}\n");
    for global in ["ask http://127.0.0.1:5555/check", "permission http http://127.0.0.1:5555/check", "permission http {\n\t\t\tendpoint http://127.0.0.1:5555/check\n\t\t}"] {
        let (cfg, _, text) = ok(&of(global, ""));
        assert_eq!(cfg.tls.on_demand.as_ref().unwrap().ask, "http://127.0.0.1:5555/check");
        assert_eq!((cfg.sites[0].host.as_str(), cfg.sites[0].http), ("*", HttpMode::Redirect), "{text}");
        assert!(matches!(&cfg.sites[0].tls, TlsMode::OnDemand { section } if section == "default"), "{text}");
        assert!(text.contains("  http: \":80\"\n  https: \":443\"\n"), "{text}");
    }
    let (cfg, ..) = ok(&of("ask http://127.0.0.1:5555/check", "me@a.test "));
    assert!(matches!(&cfg.sites[0].tls, TlsMode::OnDemand { section } if section == "acme_1"));
    warned(&of("ask http://127.0.0.1:5555/check", ""), 3, "только ответ 200");
    warned(&of("ask http://a/\n\t\tburst 5", ""), 4, "per_hour");
}

/// Anybody can point a name here: without a question there is no order.
#[test]
fn nobody_gets_a_certificate_on_demand_without_a_question() {
    let site = "https:// {\n\ttls {\n\t\ton_demand\n\t}\n\trespond a\n}\n";
    refused(site, 3, "ask");
    refused(&format!("{{\n\ton_demand_tls {{\n\t\tburst 5\n\t}}\n}}\n{site}"), 8, "ask");
    refused(&format!("{{\n\ton_demand_tls {{\n\t\tpermission other x\n\t}}\n}}\n{site}"), 3, "permission");
    refused(&format!("{{\n\ton_demand_tls {{\n\t\task {{env.ASK}}\n\t}}\n}}\n{site}"), 3, "подстановки");
    let asked = "{\n\ton_demand_tls {\n\t\task http://a/\n\t}\n}\n";
    refused(&format!("{asked}{}", site.replace("on_demand", "on_demand\n\t\tissuer internal")), 6, "только на имена");
    refused(&format!("{asked}{}", site.replace("https://", "8.8.8.8")), 6, "а не на адреса");
}

#[test]
fn accounts_of_an_authority() {
    let (cfg, said, text) = ok("a.test {\n\ttls {\n\t\tissuer acme https://ca.test/dir {\n\t\t\temail a@a.test\n\t\t\tprofile tlsserver\n\t\t\tdisable_http_challenge\n\t\t}\n\t\tkey_type p384\n\t\treuse_private_keys\n\t}\n\trespond a\n}\nb.test {\n\trespond b\n}\n");
    let own = account(&cfg, "acme_1");
    assert_eq!((own.email.as_deref(), own.profile.as_deref(), own.challenge, own.reuse_key), (Some("a@a.test"), Some("tlsserver"), AcmeChallengeType::TlsAlpn01, true), "{text}");
    assert!(text.contains("ca: \"https://ca.test/dir\"") && text.contains("key_curve: P-384") && said.is_empty(), "{text}\n{said:#?}");
    // What one site says is not said for the others.
    assert!(matches!(&cfg.sites[1].tls, TlsMode::Auto { section } if section == "default"));
    assert_eq!(cfg.tls.acme_challenge, AcmeChallengeType::Http01);
    warned("a.test {\n\ttls {\n\t\tca https://ca.test/dir\n\t\tca_root /root.pem\n\t}\n\trespond a\n}\n", 4, "UNIPROXY_ACME_CA_ROOT");
    warned("{\n\tacme_ca_root /root.pem\n}\na.test {\n\trespond a\n}\n", 2, "UNIPROXY_ACME_CA_ROOT");
    assert!(yaml("{\n\tcert_issuer acme https://ca.test/dir {\n\t\temail a@a.test\n\t}\n}\na.test {\n\trespond a\n}\n").contains("  acme_ca: \"https://ca.test/dir\"\n  acme_email: \"a@a.test\"\n"));
}

#[test]
fn of_several_authorities_the_first_is_taken() {
    let of = |all: &str| format!("a.test {{\n\ttls {{\n{all}\n\t}}\n\trespond a\n}}\n");
    let src = of("\t\tissuer acme https://one.test/dir\n\t\tissuer acme https://two.test/dir");
    warned(&src, 4, "в строке 3");
    assert!(yaml(&src).contains("one.test") && !yaml(&src).contains("two.test"));
    assert_eq!(ok(&of("\t\tissuer internal\n\t\tissuer acme")).0.sites[0].tls, TlsMode::Internal);
    // One that UniProxy cannot ask is told of, and the next one is taken, unless that is our own.
    warned(&of("\t\tissuer zerossl key\n\t\tissuer acme"), 3, "в строке 4");
    refused(&of("\t\tissuer zerossl key"), 3, "ZeroSSL");
    refused(&of("\t\tissuer zerossl key\n\t\tissuer internal"), 3, "ZeroSSL");
    // A site that names an authority does not have the common `local_certs`.
    let (cfg, ..) = ok("{\n\tlocal_certs\n}\na.test {\n\ttls {\n\t\tissuer acme\n\t}\n\trespond a\n}\nb.test {\n\trespond b\n}\n");
    assert!(matches!(cfg.sites[0].tls, TlsMode::Auto { .. }) && cfg.sites[1].tls == TlsMode::Internal);
}

#[test]
fn keys_that_bind_an_account() {
    let src = format!("a.test {{\n\ttls {{\n\t\teab kid-1 {SECRET}\n\t}}\n\trespond a\n}}\n");
    let (cfg, _, text) = ok(&src);
    let eab = account(&cfg, "acme_1").eab.clone().unwrap();
    assert_eq!((eab.key_id_file.to_str(), eab.mac_key_file.to_str()), (Some("eab.key_id"), Some("eab.mac_key")));
    assert!(!text.contains("kid-1") && !text.contains(SECRET), "{text}");
    warned(&src, 3, "eab.mac_key");
    let text = yaml("{\n\tacme_eab {\n\t\tkey_id {file./run/kid}\n\t\tmac_key {env.MAC}\n\t}\n}\na.test {\n\trespond a\n}\n");
    assert!(text.contains("  acme_eab: {key_id_file: \"/run/kid\", mac_key_file: \"eab.mac_key\"}\n") && text.contains("переменной MAC"), "{text}");
    refused("{\n\tacme_eab {\n\t\tkey_id a\n\t}\n}\na.test {\n\trespond a\n}\n", 2, "mac_key");
}

#[test]
fn an_address_has_a_certificate_next_to_a_site_with_a_name() {
    let src = "a.test {\n\trespond a\n}\n8.8.8.8 {\n\trespond b\n}\n";
    let (cfg, _, text) = ok(src);
    let [entry] = cfg.tls.crt_store.as_slice() else { panic!("{text}") };
    assert_eq!((entry.section.as_str(), entry.ips.as_slice()), ("acme_1", ["8.8.8.8".parse().unwrap()].as_slice()));
    assert_eq!(account(&cfg, "acme_1").profile.as_deref(), Some("shortlived"));
    warned(src, 4, "tls.crt_store");
    // UniProxy sends nobody to HTTPS there by itself.
    assert_eq!(text.matches("redirect location https://%[req.hdr(host),host_only]%[pathq] code 308 if !{ ssl_fc }").count(), 1, "{text}");
    // It is proved over HTTP, whatever the names have.
    let (cfg, _, text) = ok(&format!("{{\n\tacme_dns cloudflare x\n}}\n{src}"));
    assert_eq!((account(&cfg, "acme_1").challenge, cfg.tls.acme_challenge), (AcmeChallengeType::Http01, AcmeChallengeType::Dns01), "{text}");
    // Another authority has its own rules, and the account is the common one.
    let (cfg, ..) = ok(&format!("{{\n\tacme_ca https://ca.test/dir\n}}\n{src}"));
    assert_eq!((cfg.tls.crt_store[0].section.as_str(), cfg.acme.len()), ("default", 0));
    // A block for both has the rule for the address alone.
    let text = yaml("a.test, 8.8.8.8 {\n\trespond a\n}\n");
    assert_eq!(text.matches("ssl_fc").count(), 1, "{text}");
}

#[test]
fn an_address_that_would_have_no_certificate_is_an_error() {
    let name = "a.test {\n\trespond a\n}\n";
    refused("8.8.8.8 {\n\trespond b\n}\n", 1, "рядом с сайтом");
    refused(&format!("{name}8.8.8.8:8443 {{\n\trespond b\n}}\n"), 4, "на главном порту");
    for address in ["10.0.0.1", "127.0.0.1", "192.168.1.1", "100.64.0.1", "169.254.1.1"] {
        refused(&format!("{name}{address} {{\n\trespond b\n}}\n"), 4, "публичный центр");
    }
    refused(&format!("{name}8.8.8.8 {{\n\ttls internal\n\trespond b\n}}\n"), 4, "только на имена");
    refused(&format!("{name}8.8.8.8 {{\n\ttls {{\n\t\tclient_auth {{\n\t\t\ttrust_pool file /ca.pem\n\t\t}}\n\t}}\n\trespond b\n}}\n"), 4, "client_auth");
    ok("8.8.8.8 {\n\ttls /c.pem /c.key\n\trespond b\n}\n");
    ok("http://8.8.8.8 {\n\trespond b\n}\n");
}

/// Nobody can ask at port 80 where there is none.
#[test]
fn without_http_names_are_proved_in_the_handshake() {
    let global = "{\n\tauto_https disable_redirects\n}\n";
    let (cfg, ..) = ok(&format!("{global}a.test {{\n\trespond a\n}}\nb.test {{\n\ttls me@b.test\n\trespond b\n}}\n"));
    assert_eq!((cfg.tls.acme_challenge, account(&cfg, "acme_1").challenge), (AcmeChallengeType::TlsAlpn01, AcmeChallengeType::TlsAlpn01));
    let (cfg, ..) = ok(&format!("{}a.test {{\n\trespond a\n}}\n", global.replace("}\n", "\tacme_dns cloudflare x\n}\n")));
    assert_eq!(cfg.tls.acme_challenge, AcmeChallengeType::Dns01);
}

#[test]
fn a_site_for_all_names_sends_clients_to_https_too() {
    let (cfg, _, text) = ok("https:// {\n\ttls /c.pem /c.key\n\trespond a\n}\n");
    assert_eq!(cfg.sites[0].http, HttpMode::Redirect);
    assert!(text.contains("  http: \":80\"\n"), "{text}");
    assert!(!conv("a.test {\n\trespond a\n}\n").diagnostics.iter().any(|d| d.severity == Severity::Error));
}
