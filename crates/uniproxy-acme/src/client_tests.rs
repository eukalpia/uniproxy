use super::*;
use crate::parse::*;

#[test]
fn names_are_lowercased_and_checked() {
    assert_eq!(
        validate_names(&["Example.COM", "www.example.com"], false).unwrap(),
        ["example.com", "www.example.com"]
    );
    for bad in [
        vec![],
        vec!["localhost"],
        vec!["*.example.com"],
        vec!["exa*mple.com"],
        vec!["-bad.example.com"],
        vec!["bad-.example.com"],
        vec!["under_score.example.com"],
        vec!["double..dot.com"],
        vec!["192.0.2"],
        vec!["192.0.2.1.5"],
        vec!["2001:DB8::1", "2001:db8:0::1"],
        vec!["example.com", "EXAMPLE.com"],
        vec![""],
        vec!["a.b"].into_iter().chain(std::iter::repeat_n("x.com", 100)).collect::<Vec<_>>(),
    ] {
        assert!(validate_names(&bad, false).is_err(), "accepted {bad:?}");
    }
    assert_eq!(validate_names(&["192.0.2.1", "2001:DB8:0::1", "A.test"], false).unwrap(), ["192.0.2.1", "2001:db8::1", "a.test"]);
    assert!(validate_names(&["192.0.2.1"], true).is_err(), "no record of the DNS proves an address");
    let long = format!("{}.com", "a".repeat(64));
    assert!(validate_names(&[long.as_str()], false).is_err());
}

#[test]
fn retry_after_takes_seconds_only() {
    assert_eq!(retry_after_secs("7"), Some(7));
    assert_eq!(retry_after_secs(" 120 "), Some(120));
    assert_eq!(retry_after_secs("Wed, 21 Oct 2015 07:28:00 GMT"), None);
    assert_eq!(retry_after_secs("-1"), None);
    assert_eq!(retry_after_secs(""), None);
}

#[test]
fn backoff_doubles_and_honors_retry_after() {
    assert_eq!(backoff(0, None), Some(Duration::from_secs(1)));
    assert_eq!(backoff(1, None), Some(Duration::from_secs(2)));
    assert_eq!(backoff(3, None), Some(Duration::from_secs(8)));
    assert_eq!(backoff(9, None), Some(Duration::from_secs(60)));
    assert_eq!(backoff(0, Some("17")), Some(Duration::from_secs(17)));
    assert_eq!(backoff(0, Some("0")), Some(Duration::from_secs(1)));
    assert_eq!(backoff(0, Some("301")), None);
    assert_eq!(backoff(0, Some("Wed, 21 Oct 2015 07:28:00 GMT")), Some(Duration::from_secs(1)));
}

#[test]
fn poll_wait_is_never_a_tight_loop() {
    let delay = Duration::from_millis(500);
    assert_eq!(poll_wait(Some("0"), delay), Duration::from_secs(1));
    assert_eq!(poll_wait(Some("9"), delay), Duration::from_secs(9));
    assert_eq!(poll_wait(Some("Wed, 21 Oct 2015 07:28:00 GMT"), delay), delay);
    assert_eq!(poll_wait(None, delay), delay);
}

#[test]
fn problem_documents_are_recognised() {
    let body = br#"{"type":"urn:ietf:params:acme:error:badNonce","detail":"stale","status":400}"#;
    let p = parse_problem(400, body).unwrap();
    assert!(p.is_bad_nonce());
    assert!(!p.is_rate_limited());
    assert_eq!(p.detail, "stale");
    assert!(parse_problem(500, b"<html>").is_none());
}

#[test]
fn order_and_authz_objects_parse() {
    let order = json!({
        "status": "pending",
        "authorizations": ["https://ca/authz/1"],
        "finalize": "https://ca/order/1/finalize"
    });
    let o = parse_order(&order).unwrap();
    assert_eq!(o.status, "pending");
    assert_eq!(o.authorizations, ["https://ca/authz/1"]);
    assert!(o.certificate.is_none());

    let authz = json!({
        "status": "pending",
        "identifier": { "type": "dns", "value": "example.com" },
        "challenges": [
            { "type": "tls-alpn-01", "url": "u1", "token": "t1", "status": "pending" },
            { "type": "http-01", "url": "u2", "token": "t2", "status": "pending" }
        ]
    });
    let a = parse_authz(&authz).unwrap();
    let http = a.challenges.iter().find(|c| c.kind == "http-01").unwrap();
    assert_eq!((http.url.as_str(), http.token.as_str()), ("u2", "t2"));
}

#[test]
fn parse_order_rejects_excessive_authorizations() {
    let urls: Vec<String> = (0..205).map(|i| format!("https://ca/authz/{i}")).collect();
    let order = json!({
        "status": "pending",
        "authorizations": urls,
        "finalize": "https://ca/order/1/finalize"
    });
    assert!(parse_order(&order).is_err(), "an order with >200 authorizations must be refused");
}

#[test]
fn check_chain_rejects_expired_intermediate_and_corrupt_tail() {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use time::{Duration as TimeDuration, OffsetDateTime};

    let now = OffsetDateTime::now_utc();
    // Expired intermediate CA.
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.not_before = now - TimeDuration::days(60);
    ca_params.not_after = now - TimeDuration::days(1);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    // Valid leaf signed by the expired intermediate.
    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf_params = CertificateParams::new(vec!["example.com".to_string()]).unwrap();
    leaf_params.not_before = now - TimeDuration::hours(1);
    leaf_params.not_after = now + TimeDuration::days(90);
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

    let mut expired_chain = leaf_cert.pem();
    expired_chain.push_str(&ca_cert.pem());
    let names = vec!["example.com".to_string()];
    assert!(
        check_chain(expired_chain.as_bytes(), &names, leaf_key.public_key_raw()).is_err(),
        "an expired intermediate in the chain must be rejected"
    );

    let mut corrupt_tail = leaf_cert.pem();
    corrupt_tail.push_str("-----BEGIN CERTIFICATE-----\nnot-valid-base64!!!\n-----END CERTIFICATE-----\n");
    assert!(
        check_chain(corrupt_tail.as_bytes(), &names, leaf_key.public_key_raw()).is_err(),
        "corrupt trailing PEM in the chain must be rejected"
    );
}

#[test]
fn authorization_wildcard_flag_must_match_requested_names() {
    let exact_authz = Authz {
        identifier: "example.com".into(),
        wildcard: false,
        status: "pending".into(),
        challenges: Vec::new(),
    };
    let wild_authz = Authz {
        identifier: "example.com".into(),
        wildcard: true,
        status: "pending".into(),
        challenges: Vec::new(),
    };
    let exact_only = vec!["example.com".to_string()];
    let wild_only = vec!["*.example.com".to_string()];
    let both = vec!["example.com".to_string(), "*.example.com".to_string()];

    let asked = |names: &[String], authz| requested_name(names, authz);
    assert_eq!(asked(&exact_only, &exact_authz).as_deref(), Some("example.com"));
    assert_eq!(asked(&exact_only, &wild_authz), None);
    assert_eq!(asked(&wild_only, &wild_authz).as_deref(), Some("*.example.com"));
    assert_eq!(asked(&wild_only, &exact_authz).as_deref(), Some("*.example.com"), "a CA that does not say it");
    assert_eq!(asked(&both, &exact_authz).as_deref(), Some("example.com"));
    assert_eq!(asked(&both, &wild_authz).as_deref(), Some("*.example.com"));
    assert_eq!(asked(&["other.com".to_string()], &exact_authz), None);
}
