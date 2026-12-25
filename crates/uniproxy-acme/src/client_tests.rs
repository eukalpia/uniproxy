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
        vec!["192.0.2.1"],
        vec!["example.com", "EXAMPLE.com"],
        vec![""],
        vec!["a.b"].into_iter().chain(std::iter::repeat_n("x.com", 100)).collect::<Vec<_>>(),
    ] {
        assert!(validate_names(&bad, false).is_err(), "accepted {bad:?}");
    }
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
