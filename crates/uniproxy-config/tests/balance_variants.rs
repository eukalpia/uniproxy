//! `balance` variants: `random draws N`, `uri` with `len`, `depth`, `whole`, `path-only`,
//! `url_param:<name>`, `hdr(<name>) use_domain_only`.

use uniproxy_config::value::parse_balance;
use uniproxy_config::model::{Balance, UriOpts};

#[test]
fn random_with_draws_is_power_of_n_choices() {
    assert_eq!(parse_balance("random draws 3").unwrap(), Balance::RandomDraws(3));
    assert_eq!(parse_balance("random").unwrap(), Balance::Random, "plain random stays weighted");
    assert!(parse_balance("random draws 0").is_err());
    assert!(parse_balance("random draws 99").is_err());
}

#[test]
fn uri_modifiers_are_read() {
    assert_eq!(parse_balance("uri").unwrap(), Balance::Uri(UriOpts::default()));
    assert_eq!(
        parse_balance("uri len 32 depth 2 whole path-only").unwrap(),
        Balance::Uri(UriOpts { len: Some(32), depth: Some(2), whole: true, path_only: true })
    );
    assert!(parse_balance("uri len 0").is_err());
    assert!(parse_balance("uri bogus").is_err());
}

#[test]
fn url_param_and_hdr_domain_are_read() {
    assert_eq!(parse_balance("url_param:user").unwrap(), Balance::UrlParam("user".into()));
    assert_eq!(parse_balance("hdr(X-Tenant) use_domain_only").unwrap(), Balance::HeaderDomain("x-tenant".into()));
    assert_eq!(parse_balance("hdr(X-Tenant)").unwrap(), Balance::Header("x-tenant".into()));
}

#[test]
fn rdp_cookie_is_the_tcp_balance_named_by_its_cookie() {
    assert_eq!(parse_balance("rdp-cookie").unwrap(), Balance::RdpCookie("mstshash".into()));
    assert_eq!(parse_balance("rdp-cookie(msts)").unwrap(), Balance::RdpCookie("msts".into()));
    assert!(parse_balance("rdp-cookie()").is_err());
}
