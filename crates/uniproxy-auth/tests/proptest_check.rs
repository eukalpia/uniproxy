//! `check` must never panic, whatever bytes arrive in the Authorization header.

use proptest::prelude::*;
use uniproxy_auth::Userlist;

fn lists() -> Userlist {
    let hash = bcrypt::hash("pw", 4).unwrap();
    let line = format!("user tiger password {hash}");
    let plain = "user scott insecure-password 'elgato'";
    Userlist::parse([line.as_str(), plain]).unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn check_never_panics_on_arbitrary_bytes(header in prop::collection::vec(any::<u8>(), 0..8192)) {
        let list = lists();
        let _ = list.check(Some(&header));
    }

    #[test]
    fn check_never_panics_on_basic_prefixed_bytes(
        scheme in prop::sample::select(vec!["Basic ", "basic ", "BASIC  ", "Basic\t", "Basic "]),
        body in prop::collection::vec(any::<u8>(), 0..6000),
    ) {
        let mut header = scheme.as_bytes().to_vec();
        header.extend_from_slice(&body);
        let list = lists();
        let _ = list.check(Some(&header));
    }

    #[test]
    fn check_never_panics_on_base64_alphabet_bodies(body in "[A-Za-z0-9+/=]{0,6000}") {
        let list = lists();
        let header = format!("Basic {body}");
        let _ = list.check(Some(header.as_bytes()));
        let _ = list.check(None);
    }
}
