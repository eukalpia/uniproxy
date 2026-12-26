//! Cookie persistence: HAProxy's date-encoded cookie values, `Cookie` parsing, `Set-Cookie`
//! output and choosing the server a cookie names.

use std::net::SocketAddr;
use std::sync::Arc;

use proptest::prelude::*;
use uniproxy_core::cookie::{self, Attrs, Persist};
use uniproxy_core::stick::rules::Named;
use uniproxy_core::lb::{AdminState, Algo, Meant, Picker, Pool, ServerSpec};

fn addr(i: u16) -> SocketAddr {
    SocketAddr::from(([10, 0, 0, 1], 8000 + i))
}

/// Three servers with ids `s0`, `s1`, `s2`; all up.
fn pool3() -> Arc<Pool> {
    let specs = (0..3)
        .map(|i| ServerSpec { cookie: Some(format!("s{i}")), ..ServerSpec::new(addr(i)) })
        .collect();
    Pool::with_limits(specs, Algo::RoundRobin)
}

// ---- date encoding (HAProxy s30tob64 / b64tos30) -------------------------------------

#[test]
fn s30_encoding_matches_haproxy_vectors() {
    assert_eq!(&cookie::s30_to_b64(0), b"AAAAA");
    assert_eq!(&cookie::s30_to_b64(1), b"AAAAB");
    assert_eq!(&cookie::s30_to_b64((1 << 30) - 1), b"/////");
    // 1_000_000_000 s + 3 s, in 4-second units, as HAProxy stores the last-seen date.
    assert_eq!(&cookie::s30_to_b64((1_000_000_000 + 3) >> 2), b"O5rKA");
}

#[test]
fn s30_decoding_round_trips_and_rejects_bad_input() {
    for v in [0u32, 1, 63, 64, 250_000_000, (1 << 30) - 1] {
        assert_eq!(cookie::b64_to_s30(&cookie::s30_to_b64(v)), Some(v));
    }
    assert_eq!(cookie::b64_to_s30(b"O5rK"), None, "too short");
    assert_eq!(cookie::b64_to_s30(b"O5r!A"), None, "character outside the alphabet");
    assert_eq!(cookie::b64_to_s30(b"O5rKA-"), Some(250_000_000), "only the first five chars count");
}

// ---- request cookie parsing -----------------------------------------------------------

#[test]
fn find_cookie_picks_the_named_cookie_exactly() {
    assert_eq!(cookie::find_cookie(b"a=1; SRV=s1; b=2", b"SRV"), Some(&b"s1"[..]));
    assert_eq!(cookie::find_cookie(b"SRVX=9; SRV=s2", b"SRV"), Some(&b"s2"[..]), "no prefix match");
    assert_eq!(cookie::find_cookie(b"srv=s1", b"SRV"), None, "names are case-sensitive");
    assert_eq!(cookie::find_cookie(b"SRV=a=b", b"SRV"), Some(&b"a=b"[..]), "value keeps '='");
    assert_eq!(cookie::find_cookie(b"novalue; x=1", b"novalue"), None, "no '=' is no cookie");
    assert_eq!(cookie::find_cookie(b"", b"SRV"), None);
}

#[test]
fn strip_cookie_removes_only_that_cookie() {
    assert_eq!(cookie::strip_cookie(b"a=1; SRV=s1; b=2", b"SRV").as_deref(), Some(&b"a=1; b=2"[..]));
    assert_eq!(cookie::strip_cookie(b"SRV=s1", b"SRV"), None, "nothing left: drop the header");
    assert_eq!(cookie::strip_cookie(b"a=1", b"SRV").as_deref(), Some(&b"a=1"[..]), "absent: unchanged");
}

// ---- cookie value: server id and date fields ------------------------------------------

#[test]
fn parse_value_reads_server_and_dates() {
    let p = cookie::parse_value(b"s1|O5rKA|O5rKA");
    assert_eq!(p, Persist { server: b"s1", last: Some(1_000_000_000), first: Some(1_000_000_000) });
    let p = cookie::parse_value(b"s1");
    assert_eq!(p, Persist { server: b"s1", last: None, first: None });
    let p = cookie::parse_value(b"s1|bad!!");
    assert_eq!(p.last, None, "a malformed date is ignored, the server id stays");
    assert_eq!(p.server, b"s1");
}

#[test]
fn expired_checks_idle_and_life_limits_like_haproxy() {
    let now = 1_000_000_000u32;
    let p = |last: Option<u32>, first: Option<u32>| Persist { server: b"s1", last, first };
    // maxidle 30 minutes.
    assert!(!cookie::expired(now, &p(Some(now - 60), None), Some(1800), None));
    assert!(cookie::expired(now, &p(Some(now - 3600), None), Some(1800), None));
    // maxlife 8 hours counts from the first visit, not the last.
    assert!(cookie::expired(now, &p(Some(now), Some(now - 9 * 3600)), None, Some(8 * 3600)));
    assert!(!cookie::expired(now, &p(Some(now), Some(now - 3600)), None, Some(8 * 3600)));
    // A date more than a day in the future is treated as broken and expires the cookie.
    assert!(cookie::expired(now, &p(Some(now + 2 * 86400), None), Some(1800), None));
    // Without limits nothing expires.
    assert!(!cookie::expired(now, &p(Some(now - 10 * 86400), None), None, None));
}

// ---- Set-Cookie output, byte for byte -------------------------------------------------

fn none() -> Attrs<'static> {
    Attrs { domains: &[], extra: &[], httponly: false, secure: false, maxidle: false, maxlife: false }
}

#[test]
fn set_cookie_insert_matches_haproxy_example() {
    // `cookie SRV insert indirect nocache` with `server s1 ... cookie s1`.
    assert_eq!(cookie::set_cookie("SRV", "s1", 1_000_000_000, None, &none()), "SRV=s1; path=/");
}

#[test]
fn set_cookie_attributes_follow_haproxy_order() {
    let a = Attrs { domains: &[".example.com".to_string()], extra: &[], httponly: true, secure: true, maxidle: false, maxlife: false };
    assert_eq!(
        cookie::set_cookie("SRV", "s1", 1_000_000_000, None, &a),
        "SRV=s1; path=/; domain=.example.com; HttpOnly; Secure"
    );
}

#[test]
fn several_domains_and_attrs_come_after_the_flags() {
    let domains = [".a.test".to_string(), ".b.test".to_string()];
    let extra = ["SameSite=Lax".to_string()];
    let a = Attrs { domains: &domains, extra: &extra, httponly: true, secure: true, maxidle: false, maxlife: false };
    assert_eq!(
        cookie::set_cookie("SRV", "s1", 1_000_000_000, None, &a),
        "SRV=s1; path=/; domain=.a.test; domain=.b.test; HttpOnly; Secure; SameSite=Lax"
    );
}

#[test]
fn set_cookie_with_maxidle_carries_last_seen_date() {
    let a = Attrs { maxidle: true, ..none() };
    assert_eq!(cookie::set_cookie("SRV", "s1", 1_000_000_000, None, &a), "SRV=s1|O5rKA; path=/");
}

#[test]
fn set_cookie_with_maxlife_keeps_the_first_visit_date() {
    let a = Attrs { maxlife: true, maxidle: true, ..none() };
    // Existing first date (1e9 s) is kept while the last-seen date moves to `now`.
    let later = 1_000_000_000 + 3600;
    let first = Some(1_000_000_000);
    assert_eq!(cookie::set_cookie("SRV", "s1", later, first, &a), "SRV=s1|O5rYE|O5rKA; path=/");
    // A new visit with no first date records `now` as the first date too.
    assert_eq!(cookie::set_cookie("SRV", "s1", 1_000_000_000, None, &a), "SRV=s1|O5rKA|O5rKA; path=/");
}

#[test]
fn set_cookie_round_trips_through_parse_value() {
    let a = Attrs { maxidle: true, maxlife: true, ..none() };
    let line = cookie::set_cookie("SRV", "s2", 1_234_567_890, None, &a);
    let value = line.split(';').next().unwrap().split_once('=').unwrap().1;
    let p = cookie::parse_value(value.as_bytes());
    assert_eq!(p.server, b"s2");
    // Dates are kept in 4-second units, so the decoded value is rounded down to a multiple of 4.
    assert_eq!(p.last, Some((1_234_567_890 + 3) >> 2 << 2));
    assert_eq!(p.first, p.last);
}

// ---- server ids -----------------------------------------------------------------------

#[test]
fn default_server_id_is_stable_and_depends_on_the_address_and_key() {
    let a = cookie::default_id(addr(1), None);
    assert_eq!(a, cookie::default_id(addr(1), None), "same address, same id");
    assert_ne!(a, cookie::default_id(addr(2), None), "different address, different id");
    assert!(a.bytes().all(|b| b.is_ascii_hexdigit()), "safe as a cookie value: {a}");
    let keyed = cookie::default_id(addr(1), Some(b"secret"));
    assert_ne!(a, keyed, "dynamic_cookie_key changes the id");
    assert_eq!(keyed, cookie::default_id(addr(1), Some(b"secret")));
}

// ---- choosing the server a cookie names -----------------------------------------------

/// The index of the server whose cookie value is `id`.
fn of(picker: &Picker, id: &str, avoid: &[u64], forced: bool) -> Option<usize> {
    picker.find(Meant::Cookie(id.as_bytes()), avoid, forced).map(|s| s.index())
}

#[test]
fn a_cookie_names_a_server() {
    let picker = pool3().picker(0);
    assert_eq!(of(&picker, "s2", &[], false), Some(2));
    assert_eq!(of(&picker, "nope", &[], false), None, "unknown id");
    assert_eq!(of(&picker, "", &[], false), None, "empty id never matches");
}

#[test]
fn a_cookie_is_ignored_for_a_server_that_is_down_or_in_maintenance_but_not_draining() {
    let pool = pool3();
    let picker = pool.picker(0);
    let s = &pool.servers()[1];
    s.set_up(false);
    assert_eq!(of(&picker, "s1", &[], false), None, "down");
    assert_eq!(of(&picker, "s1", &[], true), Some(1), "option persist sends even to a server that is down");
    s.set_up(true);
    s.set_admin_state(AdminState::Maint);
    assert_eq!(of(&picker, "s1", &[], false), None, "maintenance");
    s.set_admin_state(AdminState::Drain);
    assert_eq!(of(&picker, "s1", &[], false), Some(1), "draining servers keep their clients");
    s.set_admin_state(AdminState::Ready);
    assert_eq!(of(&picker, "s1", &[s.number()], false), None, "avoided by a retry");
    s.set_weight(0);
    assert_eq!(of(&picker, "s1", &[], false), Some(1), "so do those with weight 0");
}

/// HAProxy, `weight`: "A value of 0 means the server will not participate in load-balancing but
/// will still accept persistent connections."
#[test]
fn a_server_with_weight_0_serves_only_its_own_clients() {
    for algo in [Algo::RoundRobin, Algo::LeastConn, Algo::Random] {
        let specs = (0..2).map(|i| ServerSpec { weight: i, cookie: Some(format!("s{i}")), ..ServerSpec::new(addr(i)) }).collect();
        let pool = Pool::with_limits(specs, algo);
        let picker = pool.picker(0);
        for _ in 0..10 {
            assert_eq!(picker.pick(std::net::IpAddr::from([10, 0, 0, 1]), &[]).map(|l| l.index()), Some(1));
        }
        let first = pool.servers()[0].clone();
        for meant in [Meant::Cookie(b"s0"), Meant::Stick(Named { id: first.stick_id(), by_address: false }), Meant::Number(first.number())] {
            assert_eq!(picker.find(meant, &[], false).map(|s| s.index()), Some(0), "{meant:?}");
        }
        assert!(picker.pick_again(first.number(), &[]).is_none(), "prefer-last-server is still the balancer's choice");
    }
}

proptest! {
    /// Arbitrary client bytes never panic the parsers, and stripping keeps the rest of the header.
    #[test]
    fn cookie_parsing_never_panics(header in prop::collection::vec(any::<u8>(), 0..512), name in "[A-Za-z0-9_-]{0,12}") {
        let _ = cookie::find_cookie(&header, name.as_bytes());
        let _ = cookie::strip_cookie(&header, name.as_bytes());
        let p = cookie::parse_value(&header);
        let _ = cookie::expired(1_000_000_000, &p, Some(1800), Some(3600));
    }

    /// A hostile cookie never selects a server that is down, in maintenance or avoided.
    #[test]
    fn hostile_cookie_never_selects_an_unusable_server(
        value in prop::collection::vec(any::<u8>(), 0..64),
        down in prop::collection::vec(any::<bool>(), 3),
        avoid in prop::collection::vec(0usize..3, 0..3),
        drain in 0usize..3,
    ) {
        let pool = pool3();
        let picker = pool.picker(0);
        let s = pool.servers();
        for (i, &d) in down.iter().enumerate() {
            s[i].set_up(!d);
        }
        s[drain].set_admin_state(AdminState::Maint);
        // Name the server by its id, or by a hostile value taken from the cookie bytes.
        let mut ids: Vec<Vec<u8>> = vec![b"s0".to_vec(), b"s1".to_vec(), b"s2".to_vec()];
        ids.push(value.clone());
        let numbers: Vec<u64> = avoid.iter().map(|&i| s[i].number()).collect();
        for id in ids {
            if let Some(i) = picker.find(Meant::Cookie(&id), &numbers, false).map(|s| s.index()) {
                prop_assert!(!down[i], "picked a down server {i}");
                prop_assert_ne!(i, drain, "picked a server in maintenance");
                prop_assert!(!avoid.contains(&i), "picked an avoided server");
            }
        }
    }
}

// ---- prefix and rewrite modes -----------------------------------------------------------

#[test]
fn prefix_mode_reads_the_server_and_strips_it() {
    assert_eq!(cookie::prefix_server(b"JSESSIONID=s1~abc; a=1", b"JSESSIONID"), Some(&b"s1"[..]));
    assert_eq!(cookie::prefix_server(b"JSESSIONID=abc", b"JSESSIONID"), None, "no prefix");
    let stripped = cookie::map_cookie_values(b"a=1; JSESSIONID=s1~abc", b"JSESSIONID", |v| {
        v.iter().position(|&b| b == b'~').map(|i| v[i + 1..].to_vec())
    });
    assert_eq!(stripped.as_deref(), Some(&b"a=1; JSESSIONID=abc"[..]));
    assert_eq!(
        cookie::map_cookie_values(b"a=1", b"JSESSIONID", |_| Some(b"x".to_vec())),
        None,
        "absent cookie: nothing changed"
    );
}

#[test]
fn set_cookie_rewrites_keep_attributes() {
    assert_eq!(
        cookie::rewrite_set_cookie(b"SRV=orig; path=/; HttpOnly", b"SRV", |_| b"s2".to_vec()).as_deref(),
        Some(&b"SRV=s2; path=/; HttpOnly"[..])
    );
    assert_eq!(
        cookie::rewrite_set_cookie(b"JSESSIONID=abc; path=/", b"JSESSIONID", |v| [b"s1~".as_slice(), v].concat())
            .as_deref(),
        Some(&b"JSESSIONID=s1~abc; path=/"[..])
    );
    assert_eq!(cookie::rewrite_set_cookie(b"OTHER=1", b"SRV", |_| b"x".to_vec()), None);
    assert_eq!(cookie::set_cookie_name(b" SRV = 1"), b"SRV");
}

proptest! {
    /// Arbitrary bytes never panic the new rewriters.
    #[test]
    fn rewriters_never_panic(header in prop::collection::vec(any::<u8>(), 0..256), line in prop::collection::vec(any::<u8>(), 0..256)) {
        let _ = cookie::prefix_server(&header, b"SRV");
        let _ = cookie::map_cookie_values(&header, b"SRV", |v| Some(v.to_vec()));
        let _ = cookie::rewrite_set_cookie(&line, b"SRV", |v| v.to_vec());
        let _ = cookie::set_cookie_name(&line);
    }
}
