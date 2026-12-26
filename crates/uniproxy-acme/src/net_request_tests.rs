//! What an order asks for: the names in the request for the certificate, IP addresses, the certificate that is
//! replaced, the key of the last one; and what the CA says of the time to renew.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use uniproxy_rt::block_on;
use uniproxy_tls::RootsChoice;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::FromDer;

use crate::ari::{RenewalInfo, certificate_id};
use crate::client::Request;
use crate::net_order_tests::{new_client_cfg, order_script, part};
use crate::net_tests::{Script, account_created, acme_ca, problem, raw, serve, state_dir};

/// A key of RSA with 2048 bits, PKCS#8, made for this test and used nowhere else.
const RSA_KEY: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCiiANcvyl5+QewZmIhq+JniyDNpCmpVs5bZRNPfjoCl14pZWJY9EH9gCY68j\
     mvOk9Q/2PX2kdfPbxI4raNymLELXQltnSpUXpBcMRERK7D06/56n1aKyDMX5KiHh2tXBxgTdOR1qTnoUyfsEP7ekQAVufgB99B1VXQeQL/YCJM\
     bpPX/Mj8gUSlRTXBO1pkj2ZQXxqgCBwaiaUAHV4eOIRZezwUsYiK3ZY903dYm7xkYfu5ie3vd9v+2JPNvKrmzAQDbMCEAmKLd3cRONPanTX7r/\
     8ZaKV6sIdwGO25T3VxeZZDQMCZVyXg7GKU3A9AJHPJvTbBVRH2CEPPeQWp3Kp/AgMBAAECggEAN29uviaRbgHLZpY1KEjpCuoAQUOZ1iE+dxvN\
     b1KdVJ7uRe5HkhGVpHIeGALgO+0GepjxJAFWUJzM6IszOr9p2oGqWOaXedzJdyKQPryyYyaDohkhsix9nleGuvbMpoGBSDOjUt3EFyED8n97YH\
     2+TeNWaSomMt0hzN5JcHMIn8qYSluA8TJ0dkBR5t4P7OMj1tKk+Y408QhBqeO7/SZHYCHV+GucxqWnYfbTDPBIMgB9jYmGgld6TI1uyq84jix1\
     YAoswEKZhqBrdn9sa8udHyLn2S7GU2oijcI01scydlDkd/tCyUN5Umva9+nyAvoWT7aZleF22/jw9p9HAv+1QQKBgQDNHtlshZcDR+Y/PBdkX3\
     byJ8EralwUu+B10M/LB6Bj7fX8nC9TYOnqC/ZIYGtIUOzN0TkznRYlS6pci5+uVACZOMK0cYK1wuXHWgONkuN6n9u/CBtQP97oFv8BU7s+2jGU\
     ZZXKjSrQr0fHClFl514kKr5/Use0/2FJjW3WUO0hYQKBgQDK2L/qMaI73AE+nK/7nu0V+/33f8G8uv1OocdXCylW8O3vW1rmbJzN53csy9RcjJ\
     KVUA1XFicRqudDVuNauIIC2oURsMUIyoRDTmgaI6wdnQo3EJipjZfMcxn2X0eUxXFRvN7jzxrcYbIyhgHlOMxAag/kWtpoY1/EGoeKnxj33wKB\
     gDazRF4pXfU1BlTUrJRK1QiMy3nNelLZK2mfztog5YfgnJnJ+ODuVlLg78OrWtDFK/FTG0MFYDN/8yWM4n91zVcPCPVf0/Cu0eIQwiPOCTXZTZ\
     urCMWk0sfn4gczkhqXy2L8mC6U6NcP9z9AJCbdxYA1memQZMuC0ynvOlxN5n7hAoGBAI2Gjtf6S0PSavfhYJOBPc9x4q707xobqLJdA3TCr9Qe\
     AxRWO+S68OhkT2zsxbzQw1Dz6mrRZO7Zu8Lq83OPef49skw2djJ9AazoHo/mRabfs4nZxXm+9aNKx1ly/sFYxIiP6z8sd4Q9kZPYlaf1aeSjW3\
     UqwmnEs8Nh8yGPgV8nAoGAUQX6bRcK89xU6wnqbNLwb3ZjGf3HnroA7vywEAuKOPJ65DcYJ3jCQUyPJg2JA3jHwcz35MXdbhkYMgLiGwL6eWEW\
     Axcl8Qk3mmpz7Mmy5rl1ndSQtoaDg+OrFX9LIokDq1v0r9iPmTU2ONisjb3teiNknnknWgGZzueoZxS0sks=";

/// The request for the certificate that the client has sent, DER.
fn csr_of(state: &Script) -> Vec<u8> {
    let seen = state.seen.borrow();
    let (_, fin) = seen.iter().rev().find(|(p, _)| p == "/order/1/finalize").expect("finalize was sent");
    URL_SAFE_NO_PAD.decode(part(fin, "payload")["csr"].as_str().unwrap()).unwrap()
}

/// The common name is one more name for a CA, which refuses a request that has others than the order.
#[test]
fn the_request_has_the_names_of_the_order_and_no_others() {
    block_on(async {
        let (addr, ca, state) = acme_ca(order_script(true));
        let dir = state_dir("csr-names");
        let mut client = new_client_cfg(addr, &ca, &dir, |_| {}).await.expect("account");
        let _ = client.issue(&["a.example.com"]).await.expect_err("the certificate download is refused");
        let der = csr_of(&state);
        let (_, csr) = X509CertificationRequest::from_der(&der).unwrap();
        assert_eq!(csr.certification_request_info.subject.iter().count(), 0, "{}", csr.certification_request_info.subject);
        let names: Vec<String> = csr
            .requested_extensions()
            .unwrap()
            .filter_map(|e| match e {
                ParsedExtension::SubjectAlternativeName(san) => Some(san.general_names.iter().map(|n| format!("{n:?}")).collect::<Vec<_>>()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(names, [format!("{:?}", GeneralName::DNSName("a.example.com"))]);
        let _ = std::fs::remove_dir_all(&dir);
    });
}

/// RFC 8738.
#[test]
fn an_address_is_ordered_as_one_and_proved_over_http() {
    block_on(async {
        let ok = |body: serde_json::Value| raw("200 OK", &[("Replay-Nonce", "n")], body.to_string().as_bytes());
        let order = |status: &str| json!({ "status": status, "authorizations": ["BASE/authz/1", "BASE/authz/2"], "finalize": "BASE/order/1/finalize", "certificate": "BASE/cert/1" });
        let authz = |status: &str, ip: &str, token: &str| {
            json!({ "status": status, "identifier": { "type": "ip", "value": ip }, "challenges": [{ "type": "http-01", "url": format!("BASE/chall/{token}"), "token": token, "status": "pending" }] })
        };
        let (addr, ca, state) = acme_ca(vec![
            account_created(),
            raw("201 Created", &[("Location", "BASE/order/1"), ("Replay-Nonce", "n")], order("pending").to_string().as_bytes()),
            ok(authz("pending", "192.0.2.1", "t1")),
            // Another way to write the address that was asked for.
            ok(authz("pending", "2001:DB8:0:0::1", "t2")),
            ok(json!({})),
            ok(json!({})),
            ok(authz("valid", "192.0.2.1", "t1")),
            ok(authz("valid", "2001:db8::1", "t2")),
            ok(order("ready")),
            ok(order("processing")),
            ok(order("valid")),
            raw("404 Not Found", &[("Replay-Nonce", "n")], b""),
        ]);
        let dir = state_dir("ips");
        let mut client = new_client_cfg(addr, &ca, &dir, |c| c.profile = Some("shortlived".into())).await.expect("account");
        let e = client.issue_named("addresses", &["192.0.2.1", "2001:db8::1"]).await.unwrap_err();
        assert!(matches!(e, crate::Error::Status { status: 404, .. }), "{e}");
        let payload = part(&state.seen.borrow()[1].1, "payload");
        assert_eq!(payload["identifiers"], json!([{ "type": "ip", "value": "192.0.2.1" }, { "type": "ip", "value": "2001:db8::1" }]));
        let der = csr_of(&state);
        let ip = |bytes: &[u8]| [&[0x87, bytes.len() as u8], bytes].concat();
        for address in [ip(&[192, 0, 2, 1]), ip(&"2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets())] {
            assert!(der.windows(address.len()).any(|w| w == address), "the request has the address as an address");
        }
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn an_address_is_not_a_name_that_looks_like_one() {
    block_on(async {
        for (kind, value) in [("dns", "192.0.2.1"), ("ip", "a.example.com"), ("ip", "192.0.2.2"), ("mail", "192.0.2.1")] {
            let (addr, ca, _) = acme_ca(vec![
                account_created(),
                raw("201 Created", &[("Location", "BASE/order/1"), ("Replay-Nonce", "n")], json!({ "status": "pending", "authorizations": ["BASE/authz/1"], "finalize": "BASE/f" }).to_string().as_bytes()),
                raw("200 OK", &[("Replay-Nonce", "n")], json!({ "status": "pending", "identifier": { "type": kind, "value": value }, "challenges": [] }).to_string().as_bytes()),
            ]);
            let dir = state_dir("ip-names");
            let mut client = new_client_cfg(addr, &ca, &dir, |_| {}).await.expect("account");
            let e = client.issue(&["192.0.2.1"]).await.unwrap_err();
            assert!(matches!(e, crate::Error::Protocol(_)), "{kind} {value}: {e}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    });
}

#[test]
fn the_ca_hears_which_certificate_is_replaced_and_may_not_want_to() {
    block_on(async {
        for refused in [false, true] {
            let mut script = order_script(true);
            if refused {
                script.insert(1, raw("409 Conflict", &[("Replay-Nonce", "n")], &problem("alreadyReplaced")));
            }
            let (addr, ca, state) = acme_ca(script);
            let dir = state_dir("replaces");
            let mut client = new_client_cfg(addr, &ca, &dir, |_| {}).await.expect("account");
            let wanted = Request { cert: "a".into(), names: vec!["a.example.com".into()], provider: None, replaces: Some("aki.serial".into()) };
            let e = client.order(wanted).await.unwrap_err();
            assert!(matches!(e, crate::Error::Status { status: 404, .. }), "{e}");
            let seen = state.seen.borrow();
            let orders: Vec<_> = seen.iter().filter(|(p, _)| p == "/order").map(|(_, jws)| part(jws, "payload").get("replaces").cloned()).collect();
            assert_eq!(orders, if refused { vec![Some(json!("aki.serial")), None] } else { vec![Some(json!("aki.serial"))] });
            let _ = std::fs::remove_dir_all(&dir);
        }
    });
}

/// HAProxy `reuse-key on`. A key of RSA that the operator has made is used as well.
#[test]
fn the_key_of_the_last_certificate_is_used_again_when_that_is_asked_for() {
    block_on(async {
        let ec = rcgen::KeyPair::generate().unwrap();
        let rsa = format!("-----BEGIN PRIVATE KEY-----\n{RSA_KEY}\n-----END PRIVATE KEY-----\n");
        for (last, reuse, same) in [(ec.serialize_pem(), true, true), (ec.serialize_pem(), false, false), (rsa, true, true), ("broken".into(), true, false), (String::new(), true, false)] {
            let (addr, ca, state) = acme_ca(order_script(true));
            let dir = state_dir("reuse");
            let of_cert = dir.join("a.example.com");
            std::fs::create_dir_all(&of_cert).unwrap();
            std::fs::write(of_cert.join("key.pem"), &last).unwrap();
            let mut client = new_client_cfg(addr, &ca, &dir, |c| c.reuse_key = reuse).await.expect("account");
            let _ = client.issue(&["a.example.com"]).await.expect_err("the certificate download is refused");
            let der = csr_of(&state);
            let (_, csr) = X509CertificationRequest::from_der(&der).unwrap();
            let public = csr.certification_request_info.subject_pki.subject_public_key.data.to_vec();
            let was = rcgen::KeyPair::from_pem(&last).map(|k| rcgen::PublicKeyData::der_bytes(&k).to_vec()).unwrap_or_default();
            assert_eq!(public == was, same, "reuse {reuse}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    });
}

#[test]
fn a_ca_says_when_to_renew_or_does_not_know_that() {
    block_on(async {
        let asked = Rc::new(RefCell::new(Vec::new()));
        let seen = asked.clone();
        let (addr, ca) = serve(&["localhost"], move |req| {
            seen.borrow_mut().push(req.target.clone());
            let base = format!("https://{}", req.header("host").unwrap());
            match req.target.as_str() {
                "/new" => raw("200 OK", &[], json!({ "renewalInfo": format!("{base}/ari") }).to_string().as_bytes()),
                "/old" => raw("200 OK", &[], b"{}"),
                "/bad" => raw("200 OK", &[], json!({ "renewalInfo": "http://elsewhere.test/" }).to_string().as_bytes()),
                "/ari/unknown" => raw("404 Not Found", &[], &problem("malformed")),
                _ => raw("200 OK", &[("Retry-After", "3600")], json!({ "suggestedWindow": { "start": "2025-01-02T04:00:00Z", "end": "2025-01-03T04:00:00Z" } }).to_string().as_bytes()),
            }
        });
        let at = |path: &str| format!("https://localhost:{}{path}", addr.port());
        let of = |path: &str| {
            let (url, roots) = (at(path), RootsChoice::CustomCaPem(ca.clone().into_bytes()));
            async move { RenewalInfo::of(&url, roots, Duration::from_secs(5)).await }
        };
        assert!(of("/old").await.unwrap().is_none());
        assert!(of("/bad").await.is_err(), "only https, as for all that a CA names");
        let info = of("/new").await.unwrap().expect("it has it");
        let id = certificate_id(crate::ari::tests::example().as_bytes()).unwrap();
        let window = info.ask(&id).await.unwrap();
        assert_eq!((window.start, window.ask_again), (1_735_790_400, Duration::from_secs(3600)));
        assert_eq!(asked.borrow().last().unwrap(), "/ari/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE");
        assert!(info.ask("unknown").await.is_err());
    });
}
