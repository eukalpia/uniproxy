//! `tls: internal` of sites.

use uniproxy_config::from_yaml;
use uniproxy_config::model::TlsMode;

#[test]
fn a_site_may_have_a_certificate_of_our_own() {
    for host in ["app.internal", "localhost", "\"*.nas.lan\"", "example.com"] {
        let c = from_yaml(&format!("sites:\n  {host}: {{ to: 1.2.3.4:80, tls: internal }}\n"), "t.yaml").unwrap_or_else(|e| panic!("{host}: {e:?}"));
        assert_eq!(c.sites[0].tls, TlsMode::Internal);
    }
    // Nobody is asked over HTTP for it.
    assert!(from_yaml("listen: { http: off }\nsites:\n  app.internal: { to: 1.2.3.4:80, tls: internal }\n", "t.yaml").is_ok());
}

#[test]
fn it_needs_a_name_and_a_listener() {
    for (yaml, message) in [
        ("sites:\n  \"*\": { to: 1.2.3.4:80, tls: internal }\n", "на имя"),
        ("sites:\n  \"*.lan\": { to: 1.2.3.4:80, tls: internal }\n", "два имени"),
        ("sites:\n  10.0.0.1: { to: 1.2.3.4:80, tls: internal }\n", "на имя"),
        ("listen: { https: off }\nsites:\n  a.lan: { to: 1.2.3.4:80, tls: internal }\n", "listen.https выключен"),
        ("sites:\n  a.lan: { to: 1.2.3.4:80, tls: local }\n", "internal"),
        ("listen: { admin: { address: \":1\", tls: internal } }\nsites:\n  a.lan: { to: 1.2.3.4:80 }\n", "cert и key"),
    ] {
        let errors = from_yaml(yaml, "t.yaml").unwrap_err();
        assert!(errors.iter().any(|e| e.to_string().contains(message)), "{yaml}: {errors:?}");
    }
}
