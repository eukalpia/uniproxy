use super::*;
use std::cell::Cell;
use std::rc::Rc;
use uniproxy_tls::ServedCerts;
use uniproxy_tls::on_demand::{Gate as _, take_late};

const SCHEMES: &[SignatureScheme] = &[SignatureScheme::ECDSA_NISTP256_SHA256];

const SITES: &str = "tls: { on_demand: { ask: \"http://127.0.0.1:1/\", wait: 1s } }\nsites:\n  \"*\": { to: x:1, tls: on_demand }\n  \"*.off.example.com\": { to: x:1, tls: off }\n  own.example.com: { to: x:1 }\n  a.off.example.com: { to: x:1, tls: on_demand }\n";

struct Setup {
    gate: Arc<Gate>,
    shared: Arc<Shared>,
    certs: ListenerCerts,
    _heard: rt::Receiver<()>,
}

fn setup() -> Setup {
    let config = uniproxy_config::from_yaml(SITES, "t.yaml").unwrap();
    let (shared, heard) = shared(&config).unwrap();
    let certs = Arc::<ServedCerts>::default().listener();
    let gate = Gate::of(&shared, config.sites.iter(), &certs, None).unwrap();
    Setup { gate, shared, certs, _heard: heard }
}

fn pair(name: &str) -> (Vec<u8>, Vec<u8>) {
    let signed = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    (signed.cert.pem().into_bytes(), signed.signing_key.serialize_pem().into_bytes())
}

fn kept(name: &str, expires: i64) -> Kept {
    let (cert, key) = pair(name);
    Kept::new(CertStore::from_pem(&cert, &key).unwrap(), &[&cert[..], &cert].concat(), expires, 0, 0)
}

fn ip(text: &str) -> Option<IpAddr> {
    Some(text.parse().unwrap())
}

#[test]
fn nobody_has_a_gate_without_a_site_on_demand() {
    let config = uniproxy_config::from_yaml("tls: { on_demand: { ask: \"http://a.test/\" } }\nsites:\n  a.example.com: { to: x:1 }\n", "t.yaml").unwrap();
    assert!(shared(&config).is_none());
    let s = setup();
    assert!(Gate::of(&s.shared, config.sites.iter(), &s.certs, None).is_none(), "a listener without one has nothing to look at");
}

#[test]
fn only_a_real_name_of_such_a_site_gets_into_the_line() {
    let s = setup();
    let (cert, key) = pair("there.example.com");
    s.certs.add("there", &cert, &key, &[]).unwrap();
    s.certs.publish();
    for name in [
        "there.example.com", // it has a certificate
        "own.example.com",   // of another kind
        "b.off.example.com",
        "localhost",
        "a.local",
        "10.0.0.1",
        "under_score.example.com",
        "-a.example.com",
        "*.example.com",
        "a..example.com",
        "a.example.com.",
        &format!("{}.example.com", "a".repeat(64)),
        "",
    ] {
        assert!(s.gate.wait_for(name, None).is_none(), "{name}");
    }
    assert!(s.shared.next().is_none());
    for name in ["shop.example.org", "A.Off.example.com"] {
        assert!(s.gate.wait_for(name, None).is_some(), "{name}");
        assert_eq!(s.shared.next().unwrap().name, name.to_ascii_lowercase());
    }
}

#[test]
fn all_that_ask_for_one_name_wait_for_one_order() {
    let s = setup();
    rt::block_on(async {
        let went_on = Rc::new(Cell::new(0));
        for i in 0..500 {
            let wait = s.gate.wait_for(if i % 2 == 0 { "a.example.org" } else { "A.example.org" }, ip("192.0.2.1")).expect("it waits");
            let went_on = went_on.clone();
            rt::spawn(async move {
                wait.await;
                went_on.set(went_on.get() + 1);
            });
        }
        rt::sleep(Duration::from_millis(20)).await;
        assert_eq!(s.shared.next().unwrap().name, "a.example.org");
        assert!(s.shared.next().is_none(), "one place in the line");
        assert_eq!(went_on.get(), 0);
        // From another thread, as it is.
        let shared = s.shared.clone();
        std::thread::spawn(move || {
            shared.keep("a.example.org", kept("a.example.org", i64::MAX));
            shared.done("a.example.org");
        });
        let began = Instant::now();
        while went_on.get() < 500 {
            assert!(began.elapsed() < Duration::from_millis(900), "they wait for the time to be up: {}", went_on.get());
            rt::sleep(Duration::from_millis(5)).await;
        }
        assert!(s.gate.wait_for("a.example.org", None).is_none(), "it is there");
        assert!(s.shared.kept("a.example.org").unwrap().last_used() > 0);
        // One that does not come: the time is limited.
        let began = Instant::now();
        s.gate.wait_for("b.example.org", None).unwrap().await;
        assert!((900..3000).contains(&(began.elapsed().as_millis() as u64)));
        assert!(s.shared.is_under_way("b.example.org"), "the order goes on");
    });
}

#[test]
fn a_refusal_is_remembered_for_its_time_and_no_more_than_so_many() {
    let s = setup();
    assert!(s.shared.want("a.example.org", 0, None).is_some());
    s.shared.next();
    s.shared.refuse("a.example.org", Duration::from_millis(50));
    s.shared.done("a.example.org");
    assert!(s.shared.want("a.example.org", 0, None).is_none());
    std::thread::sleep(Duration::from_millis(60));
    assert!(s.shared.want("a.example.org", 0, None).is_some());

    for i in 0..2 * REMEMBERED {
        s.shared.refuse(&format!("n{i}.example.org"), Duration::from_secs(600));
    }
    let line = s.shared.line();
    assert_eq!((line.refused.all.len(), line.refused.order.len()), (REMEMBERED, REMEMBERED));
    drop(line);
    assert!(s.shared.want(&format!("n{}.example.org", 2 * REMEMBERED - 1), 0, None).is_none());
    // One name again and again does not fill the memory either.
    for _ in 0..2 * REMEMBERED {
        s.shared.refuse("same.example.org", Duration::from_secs(600));
    }
    assert!(s.shared.line().refused.order.len() <= REMEMBERED);
    assert!(s.shared.want("same.example.org", 0, None).is_none());
}

#[test]
fn a_failed_order_rests_longer_each_time() {
    let s = setup();
    let mut pauses = Vec::new();
    for _ in 0..3 {
        s.shared.failed("a.example.org", |n| {
            pauses.push(n);
            Duration::from_secs(600)
        });
    }
    assert_eq!(pauses, [0, 1, 2]);
    assert!(s.shared.rests("a.example.org") && s.shared.want("a.example.org", 0, None).is_none());
    s.shared.succeeded("a.example.org");
    assert!(!s.shared.rests("a.example.org"));
}

/// Whoever tries names fills his own share of the line and not that of others. And one that has a whole company or a
/// crawler behind his address gets all his names, for the line moves.
#[test]
fn one_address_does_not_fill_the_line() {
    let s = setup();
    let ask = |i: usize, from: &str| s.gate.wait_for(&format!("n{i}.example.org"), ip(from)).is_some();
    let taken = (0..LINE).filter(|i| ask(*i, "192.0.2.1")).count();
    assert_eq!(taken, OF_ONE_ADDRESS);
    assert!(ask(5000, "192.0.2.2") && ask(5001, "2001:db8:0:1::1"));
    // (One customer has a whole network of IPv6.)
    let taken = (6000..6000 + LINE).filter(|i| ask(*i, &format!("2001:db8:0:2::{i:x}"))).count();
    assert_eq!(taken, OF_ONE_ADDRESS);
    while s.shared.next().is_some() {}
    assert!(s.shared.line().of_address.is_empty());

    for i in 10_000..13_000 {
        assert!(ask(i, "192.0.2.1"), "{i}");
        let wanted = s.shared.next().unwrap();
        s.shared.done(&wanted.name);
    }

    // Many addresses together fill it, and it has an end.
    let taken = (0..2 * LINE).filter(|i| ask(20_000 + i, &format!("10.0.{}.{}", i / 250, i % 250))).count();
    assert_eq!(taken, LINE);
}

#[test]
fn what_is_under_way_has_an_end_too() {
    let s = setup();
    let mut taken = 0;
    for i in 0..UNDER_WAY + 100 {
        taken += usize::from(s.shared.want(&format!("n{i}.example.org"), 0, None).is_some());
        s.shared.next();
    }
    assert_eq!(taken, UNDER_WAY);
    s.shared.done("n0.example.org");
    assert!(s.shared.want("another.example.org", 0, None).is_some());
}

#[test]
fn a_certificate_on_demand_is_shown_for_its_name_and_after_those_of_the_configuration() {
    let s = setup();
    let base = s.certs.clone();
    let resolver = Resolver::over(s.gate.clone(), base.resolver());
    let shown = |name: Option<&str>| resolver.choose(name, SCHEMES).map(|c| c.cert[0].to_vec());
    let der = |name: &str| s.shared.kept(name).unwrap().certs.choose(None, SCHEMES).unwrap().cert[0].to_vec();
    assert_eq!(shown(Some("own.example.com")), None);
    assert!(take_late().is_none());

    // HTTP/3 comes here without having waited.
    assert_eq!(shown(Some("a.example.org")), None);
    let late = take_late().expect("it is on its way");
    assert!(!late.is_over());
    s.shared.next();
    s.shared.keep("a.example.org", kept("a.example.org", i64::MAX));
    s.shared.done("a.example.org");
    assert!(late.is_over());
    assert_eq!(shown(Some("A.example.org")), Some(der("a.example.org")));

    // What has ended is not shown.
    s.shared.keep("b.example.org", kept("b.example.org", now_secs() - 1));
    assert_eq!(shown(Some("b.example.org")), None);
    assert!(take_late().is_some());

    // One of the configuration for the same name goes first, and so does its default one for clients without a name.
    let (cert, key) = pair("a.example.org");
    base.add("file", &cert, &key, &[]).unwrap();
    base.set_default("file");
    base.publish();
    let file = base.resolver().choose(Some("a.example.org"), SCHEMES).unwrap().cert[0].to_vec();
    assert_eq!((shown(Some("a.example.org")), shown(None)), (Some(file.clone()), Some(file.clone())));
    // A name that is refused gets the default certificate, one that is on its way does not.
    s.shared.refuse("c.example.org", Duration::from_secs(60));
    assert_eq!((shown(Some("c.example.org")), shown(Some("d.example.org"))), (Some(file), None));
}
