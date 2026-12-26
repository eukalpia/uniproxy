//! `cookie:` of a server of a route: no key is the derived id, `cookie: off` (plain) is no cookie,
//! and any other text, quoted or not, is the value the server is named by.

use uniproxy_config::from_yaml;
use uniproxy_config::model::*;

fn cookies(servers: &str) -> Vec<ServerCookie> {
    let src = format!("sites:\n  a.test:\n    to:\n{servers}    cookie: {{ name: SRV }}\n");
    let c = from_yaml(&src, "config.yaml").unwrap_or_else(|e| panic!("{e:?}"));
    let Action::Proxy(p) = &c.sites[0].routes[0].action else { panic!("not a proxy") };
    p.backends.iter().map(|b| b.cookie.clone()).collect()
}

#[test]
fn a_server_without_the_key_has_the_derived_id() {
    assert_eq!(cookies("      - addr: 10.0.0.1:80\n"), vec![ServerCookie::Derived]);
}

#[test]
fn servers_that_a_name_finds_may_have_no_cookie() {
    let got = cookies("      - addr: _http._tcp.app\n        cookie: off\n      - addr: app:80\n        replicas: 3\n        cookie: off\n");
    assert_eq!(got, vec![ServerCookie::Off, ServerCookie::Off]);
}

#[test]
fn plain_off_is_no_cookie_and_quoted_off_is_a_name() {
    let got = cookies("      - addr: 10.0.0.1:80\n        cookie: off\n      - addr: 10.0.0.2:80\n        cookie: \"off\"\n      - addr: 10.0.0.3:80\n        cookie: s3\n");
    assert_eq!(got, vec![ServerCookie::Off, ServerCookie::Named("off".into()), ServerCookie::Named("s3".into())]);
}
