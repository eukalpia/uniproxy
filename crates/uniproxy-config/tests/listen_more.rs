//! `listen.more`: HTTP and HTTPS addresses besides the main ones, and the sites on them.

use uniproxy_config::from_yaml;
use uniproxy_config::model::{Address, Config, HttpMode, TlsMode};

fn load(src: &str) -> Result<Config, String> {
    from_yaml(src, "t.yaml").map_err(|errors| errors.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n"))
}

fn refused(src: &str, expected: &[&str]) {
    let e = load(src).err().unwrap_or_else(|| panic!("it loads:\n{src}"));
    for part in expected {
        assert!(e.contains(part), "{part:?} is not in the errors of\n{src}\n{e}");
    }
}

const TO: &str = "{ to: \"10.0.0.1:80\" }";

fn with(listen: &str, sites: &[&str]) -> String {
    let sites: String = sites.iter().map(|key| format!("  \"{key}\": {TO}\n")).collect();
    format!("listen:\n{listen}sites:\n{sites}")
}

const INTERNAL: &str = "  more:\n    internal: { address: \"10.0.0.5:8080\", max_connections: 50, max_connections_per_second: 7, proxy_protocol: accept }\n    stats: \"127.0.0.1:8404\"\n";

#[test]
fn each_address_has_its_name_its_options_and_its_sites() {
    let c = load(&with(INTERNAL, &["a.test", "A.test@internal", "*@stats"])).unwrap();
    let [internal, stats] = c.listen.more.as_slice() else { panic!("{:?}", c.listen.more) };
    assert_eq!((internal.name.as_str(), internal.address.to_string(), internal.tls), ("internal", "10.0.0.5:8080".into(), false));
    assert_eq!((internal.opts.max_connections, internal.opts.max_connections_per_second), (Some(50), Some(7)));
    assert!(internal.opts.proxy_protocol.is_on());
    assert_eq!((stats.address.to_string(), stats.opts.names.id), ("127.0.0.1:8404".into(), 1));
    let sites: Vec<_> = c.sites.iter().map(|s| (s.key().into_owned(), s.host.as_str(), s.listener.as_deref())).collect();
    assert_eq!(
        sites,
        [("a.test".into(), "a.test", None), ("a.test@internal".into(), "a.test", Some("internal")), ("*@stats".into(), "*", Some("stats"))]
    );
    assert_eq!(c.listen.of_site(&c.sites[1]).map(|l| l.name.as_str()), Some("internal"));
    assert_eq!((c.listen.of_site(&c.sites[0]), c.sites[1].http, &c.sites[1].tls), (None, HttpMode::Serve, &TlsMode::Off));
    // The main addresses are as ever.
    assert_eq!((&c.listen.http, &c.listen.https), (&Some(Address::Any { port: 80 }), &Some(Address::Any { port: 443 })));
    assert_eq!(c.sites[0].tls, TlsMode::Auto { section: "default".into() });
}

#[test]
fn without_a_site_of_their_own_the_default_ports_stay_closed() {
    let c = load(&with(INTERNAL, &["*@internal", "*@stats"])).unwrap();
    assert_eq!((c.listen.http, c.listen.https), (None, None));
    // One of the others may even have such a port.
    assert!(load(&with("  more: { web: \":80\" }\n", &["*@web"])).is_ok());
    refused(&with("  more: { web: \":80\" }\n", &["*@web", "a.test"]), &["порт 80 уже занят"]);
    // One that is written is opened.
    let c = load(&with(&format!("  http: \":8000\"\n{INTERNAL}"), &["*@internal", "*@stats"])).unwrap();
    assert_eq!(c.listen.http, Some(Address::Any { port: 8000 }));
}

#[test]
fn an_address_and_its_sites_need_each_other() {
    refused(&with(INTERNAL, &["a.test", "*@internal"]), &["t.yaml:4:5", "listen.more.stats", "\"*@stats\""]);
    refused(&with(INTERNAL, &["*@stats", "a.test@internl", "*@internal"]), &["t.yaml:7:3", "нет адреса listen.more.internl", "\"@internal\""]);
    refused(&with(INTERNAL, &["*@stats", "a.test@office", "*@internal"]), &["есть: internal, stats"]);
    refused(&format!("sites:\n  \"a.test@office\": {TO}\n"), &["t.yaml:2:3", "listen: { more: { office:"]);
    refused(&with(INTERNAL, &["*@stats", "*@internal", "a.test@https"]), &["@https", "без @"]);
    refused(&with(INTERNAL, &["*@stats", "*@internal", "a.test@"]), &["неверное имя адреса"]);
    refused(&with(INTERNAL, &["*@stats", "*@internal", "a.test@stats@internal"]), &["неверное имя адреса"]);
    refused(&with(INTERNAL, &["*@stats", "*@internal", "A.test@internal", "a.test@internal"]), &["\"a.test@internal\" уже объявлен"]);
}

#[test]
fn names_are_plain_and_not_those_of_the_main_addresses() {
    for name in ["http", "https"] {
        refused(&with(&format!("  more: {{ {name}: \":81\" }}\n"), &["a.test"]), &["t.yaml:2:11", "занято"]);
    }
    refused(&with("  more: { \"a b\": \":81\" }\n", &["a.test"]), &["неверное имя"]);
    refused(&with("  more: { x: { address: \":81\", adress: 1 } }\n", &["*@x"]), &["неизвестный ключ", "address"]);
    // One mistake is told of once: nothing is said of the sites of an address that was not read.
    let e = load(&with("  more: { x: { address: \"example.org:81\" } }\n", &["*@x"])).unwrap_err();
    assert_eq!(e.lines().filter(|l| l.contains("t.yaml:")).count(), 1, "{e}");
}

#[test]
fn a_site_and_its_address_agree_about_tls() {
    let listen = |tls: &str| format!("listen:\n  http: \":80\"\n  more:\n    x: {{ address: \":8443\"{tls} }}\nsites:\n");
    let site = |listen: String, keys: &str| format!("{listen}  \"a.test@x\": {{ to: \"10.0.0.1:80\"{keys} }}\n");
    let (plain, tls) = (listen(""), listen(", tls: true"));
    let c = load(&site(tls.clone(), "")).unwrap();
    assert_eq!((c.listen.more[0].tls, &c.sites[0].tls), (true, &TlsMode::Auto { section: "default".into() }));
    assert!(load(&site(tls.clone(), ", tls: { cert: c.pem, key: k.pem }, client_auth: { ca: ca.pem }")).is_ok());
    assert_eq!(load(&site(plain.clone(), ", tls: off, http: serve")).unwrap().sites[0].tls, TlsMode::Off);
    refused(&site(tls.clone(), ", tls: off"), &["t.yaml:6:", "принимает только TLS"]);
    refused(&site(plain.clone(), ", tls: { cert: c.pem, key: k.pem }"), &["t.yaml:6:", "без него", "tls: true"]);
    refused(&site(plain.clone(), ", client_auth: { ca: ca.pem }"), &["без него"]);
    refused(&site(plain, ", http: redirect"), &["главных адресах"]);
    // Nobody answers the authority on an address that is not open.
    let closed = tls.replace("  http: \":80\"\n", "");
    refused(&site(closed.clone(), ""), &["listen.http", "не открыт"]);
    assert!(load(&site(closed.clone(), ", tls: { cert: c.pem, key: k.pem }")).is_ok());
    assert!(load(&format!("tls: {{ certs: [c.pem] }}\n{}", site(closed, ""))).is_ok());
}

#[test]
fn rules_before_the_first_request_are_those_of_the_address() {
    let src = "listen:\n  tcp_request: [\"connection reject if { src 192.0.2.1 }\"]\n  more:\n    x:\n      address: \":81\"\n      acls: { office: \"src 10.0.0.0/8\" }\n      tcp_request: [\"connection reject unless office\"]\n    y: \":82\"\n\
               sites:\n  a.test: { to: \"10.0.0.1:80\" }\n  \"a.test@x\": { to: \"10.0.0.1:80\" }\n  \"a.test@y\": { to: \"10.0.0.1:80\" }\n";
    let c = load(src).unwrap();
    let of = |i: usize| {
        let (rules, acls) = c.listen.rules_before(&c.sites[i]);
        (rules.iter().map(|r| r.text.clone()).collect::<Vec<_>>(), acls.len())
    };
    assert_eq!(of(0), (vec!["connection reject if { src 192.0.2.1 }".into()], 0));
    assert_eq!(of(1), (vec!["connection reject unless office".into()], 1));
    assert_eq!(of(2), (vec![], 0));
}

/// What guards a page of statistics on one address is nothing on another one.
#[test]
fn a_page_of_statistics_is_guarded_by_the_rules_of_its_own_address() {
    let src = |main: &str, own: &str| {
        format!(
            "listen:\n  tcp_request: [{main}]\n  more:\n    s: {{ address: \":8404\", tcp_request: [{own}] }}\nsites:\n  \"*@s\":\n    routes:\n      - stats: {{ uri: / }}\n"
        )
    };
    let rule = "\"connection reject unless { src 10.0.0.0/8 }\"";
    assert!(load(&src("", rule)).is_ok());
    refused(&src(rule, ""), &["открыта всем"]);
}

#[test]
fn a_listener_of_sites_may_have_several_addresses() {
    let c = load(&with("  http: [\":80\", \"127.0.0.1:8080\"]\n  https: { address: [\"10.0.0.1:443\", \"[::1]:443\"], backlog: 99 }\n  more:\n    x: { address: [\":81\", \"unix:/run/x.sock\"] }\n", &["a.test", "*@x"])).unwrap();
    let text = |all: Vec<&Address>| all.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(" ");
    let l = &c.listen;
    assert_eq!(text(l.http_opts.all(l.http.as_ref().unwrap()).collect()), ":80 127.0.0.1:8080");
    assert_eq!((text(l.https_opts.all(l.https.as_ref().unwrap()).collect()), l.https_opts.backlog), ("10.0.0.1:443 [::1]:443".into(), Some(99)));
    assert_eq!(text(l.more[0].opts.all(&l.more[0].address).collect()), ":81 unix:/run/x.sock");

    let http = |list: &str| with(&format!("  http: {list}\n"), &["a.test"]);
    refused(&http("[]"), &["от 1 до 64"]);
    refused(&http("[\":81\", \"127.0.0.1:81\"]"), &["t.yaml:2:17", "уже занят"]);
    refused(&http("{ address: [\":81\", \"unix:/run/x.sock\"], mode: 600 }"), &["у сокета :81 нет параметра mode"]);
    refused(&http("[\":81\", \":443\"]"), &["порт 443 уже занят"]);
    refused(&with("  admin: [\"127.0.0.1:1\", \"127.0.0.1:2\"]\n", &["a.test"]), &["только у слушателей сайтов"]);
    refused("tcp:\n  - { listen: [\":1\", \":2\"], to: \"10.0.0.1:1\" }\n", &["только у слушателей сайтов"]);
}

/// A machine for many customers has many addresses.
#[test]
fn there_is_room_for_many_addresses() {
    let list = |n: usize| (0..n).map(|i| format!("\"10.0.0.{i}:80\"")).collect::<Vec<_>>().join(", ");
    assert!(load(&with(&format!("  http: [{}]\n", list(64)), &["a.test"])).is_ok());
    refused(&with(&format!("  http: [{}]\n", list(65)), &["a.test"]), &["от 1 до 64"]);
    let more: String = (0..500).map(|i| format!("    c{i}: \":{}\"\n", 10_000 + i)).collect();
    let keys: Vec<String> = (0..500).map(|i| format!("a.test@c{i}")).collect();
    let c = load(&with(&format!("  more:\n{more}"), &keys.iter().map(String::as_str).collect::<Vec<_>>())).unwrap();
    assert_eq!((c.listen.more.len(), c.sites.len()), (500, 500));
}

#[test]
fn no_two_listeners_have_one_port() {
    let more = "  more: { x: \":81\", y: { address: [\":82\", \"127.0.0.1:81\"] } }\n";
    refused(&with(more, &["*@x", "*@y"]), &["t.yaml:2:21", "порт 81 уже занят"]);
    let tcp = |port: u16| format!("{}tcp:\n  - {{ listen: \":{port}\", to: \"10.0.0.1:1\" }}\n", with("  more: { x: \":81\" }\n", &["*@x"]));
    refused(&tcp(81), &["порт 81 уже занят"]);
    // (No site is on the default ports.)
    assert!(load(&tcp(80)).is_ok());
    refused(&with("  admin: \":81\"\n  more: { x: \":81\" }\n", &["*@x"]), &["порт 81 уже занят"]);
}

/// A certificate that two sites of one name share is one certificate; two authorities for it are not.
#[test]
fn one_name_on_two_addresses_has_one_section() {
    let src = |section: &str| {
        format!("acme: {{ other: {{ email: a@example.org }} }}\nlisten:\n  more: {{ x: {{ address: \":8443\", tls: true }} }}\nsites:\n  a.example.org: {TO}\n  \"a.example.org@x\": {{ to: \"10.0.0.1:80\"{section} }}\n")
    };
    assert!(load(&src("")).is_ok());
    refused(&src(", tls: { acme: other }"), &["t.yaml:6:3", "имя a.example.org уже выдаётся"]);
    refused(&src(", tls: { acme: nobody }"), &["t.yaml:6:3", "a.example.org@x: нет секции acme.nobody"]);
}

#[test]
fn a_guid_is_one_for_all_listeners() {
    let more = "  http: { address: \":80\", guid_prefix: web }\n  more:\n    x: { address: \":81\", id: 7, name: in, guid_prefix: web }\n";
    refused(&with(more, &["a.test", "*@x"]), &["guid \"web-0\" уже занят"]);
    let c = load(&with(&more.replace("in, guid_prefix: web", "in, guid_prefix: own"), &["a.test", "*@x"])).unwrap();
    let names = &c.listen.more[0].opts.names;
    assert_eq!((names.id, names.name.as_deref(), names.guid.as_ref().map(|g| g.value.as_str())), (7, Some("in"), Some("own-0")));
}

#[test]
fn a_certificate_that_is_not_asked_for_over_http_needs_no_port_for_it() {
    let text = |tls: &str, of_site: &str| {
        format!("tls: {{ {tls} }}\nacme:\n  web: {{ ca: \"https://ca.test/dir\" }}\nlisten:\n  http: off\n  https: off\n  more: {{ out: {{ address: \":8443\", tls: true }} }}\nsites:\n  a.com@out: {{ to: \"10.0.0.1:80\"{of_site} }}\n")
    };
    load(&text("acme_challenge: tls-alpn-01", "")).unwrap();
    for (tls, of_site) in [("acme_challenge: http-01", ""), ("acme_challenge: tls-alpn-01", ", tls: { acme: web }")] {
        refused(&text(tls, of_site), &["автоматический сертификат выдаётся через listen.http, а он не открыт"]);
    }
}
