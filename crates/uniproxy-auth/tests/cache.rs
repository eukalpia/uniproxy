//! The per-userlist verification cache: bounded, success-only, invalidated by replacement.

use uniproxy_auth::{Options, Userlist};

fn basic(creds: &str) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = creds.as_bytes();
    let mut out = String::from("Basic ");
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// bcrypt at the lowest allowed cost keeps these tests fast.
fn hash_for(password: &str) -> String {
    bcrypt::hash(password, 4).unwrap()
}

fn list(users: &[(&str, &str)], capacity: usize) -> Userlist {
    let lines: Vec<String> = users
        .iter()
        .map(|(u, h)| format!("user {u} password {h}"))
        .collect();
    let opts = Options {
        cache_capacity: capacity,
        ..Options::default()
    };
    Userlist::parse_with(lines.iter().map(String::as_str), &opts).unwrap()
}

#[test]
fn successful_verification_is_cached() {
    let l = list(&[("tiger", &hash_for("tiger-pw"))], 1024);
    assert_eq!(l.cache_len(), 0);
    assert_eq!(
        l.check(Some(basic("tiger:tiger-pw").as_bytes())),
        Some("tiger")
    );
    assert_eq!(l.cache_len(), 1);
    // Hit: same answer, no new entry.
    assert_eq!(
        l.check(Some(basic("tiger:tiger-pw").as_bytes())),
        Some("tiger")
    );
    assert_eq!(l.cache_len(), 1);
}

#[test]
fn failures_are_never_cached() {
    let l = list(&[("tiger", &hash_for("tiger-pw"))], 1024);
    for wrong in ["tiger:nope", "tiger:", "tiger:tiger-pw2"] {
        assert_eq!(l.check(Some(basic(wrong).as_bytes())), None);
    }
    assert_eq!(l.cache_len(), 0);
}

#[test]
fn cache_key_covers_the_full_pair_so_a_wrong_password_misses() {
    let l = list(&[("tiger", &hash_for("tiger-pw"))], 1024);
    assert_eq!(
        l.check(Some(basic("tiger:tiger-pw").as_bytes())),
        Some("tiger")
    );
    // Same user, different password: must not be answered from the good pair's entry.
    assert_eq!(l.check(Some(basic("tiger:tiger-px").as_bytes())), None);
    assert_eq!(l.cache_len(), 1);
}

#[test]
fn cache_is_bounded_by_capacity() {
    let users: Vec<(String, String)> = (0..5)
        .map(|i| (format!("u{i}"), hash_for(&format!("pw{i}"))))
        .collect();
    let refs: Vec<(&str, &str)> = users
        .iter()
        .map(|(u, h)| (u.as_str(), h.as_str()))
        .collect();
    let l = list(&refs, 2);
    for i in 0..5 {
        let user = format!("u{i}");
        assert_eq!(
            l.check(Some(basic(&format!("{user}:pw{i}")).as_bytes())),
            Some(user.as_str())
        );
        assert!(l.cache_len() <= 2, "cache holds {}", l.cache_len());
    }
    assert_eq!(l.cache_len(), 2);
}

#[test]
fn capacity_zero_disables_the_cache_but_not_correctness() {
    let l = list(&[("tiger", &hash_for("tiger-pw"))], 0);
    assert_eq!(
        l.check(Some(basic("tiger:tiger-pw").as_bytes())),
        Some("tiger")
    );
    assert_eq!(l.check(Some(basic("tiger:bad").as_bytes())), None);
    assert_eq!(l.cache_len(), 0);
}

#[test]
fn changed_userlist_starts_with_an_empty_cache_and_new_secrets() {
    let old = list(&[("tiger", &hash_for("old-pw"))], 1024);
    assert_eq!(
        old.check(Some(basic("tiger:old-pw").as_bytes())),
        Some("tiger")
    );
    assert_eq!(old.cache_len(), 1);

    // Reload with a new password: the new list has its own (empty) cache, and the old
    // credential is rejected.
    let new = list(&[("tiger", &hash_for("new-pw"))], 1024);
    assert_eq!(new.cache_len(), 0);
    assert_eq!(new.check(Some(basic("tiger:old-pw").as_bytes())), None);
    assert_eq!(
        new.check(Some(basic("tiger:new-pw").as_bytes())),
        Some("tiger")
    );

    // The old list keeps its own cache until its owner drops it.
    assert_eq!(old.cache_len(), 1);
}

#[test]
fn clear_cache_empties_it() {
    let l = list(&[("tiger", &hash_for("tiger-pw"))], 1024);
    l.check(Some(basic("tiger:tiger-pw").as_bytes()));
    assert_eq!(l.cache_len(), 1);
    l.clear_cache();
    assert_eq!(l.cache_len(), 0);
    assert_eq!(
        l.check(Some(basic("tiger:tiger-pw").as_bytes())),
        Some("tiger")
    );
}

#[test]
fn plaintext_users_do_not_use_the_cache() {
    let l = Userlist::parse(["user scott insecure-password 'elgato'"]).unwrap();
    assert_eq!(
        l.check(Some(basic("scott:elgato").as_bytes())),
        Some("scott")
    );
    assert_eq!(l.cache_len(), 0);
}

/// Without a hash in the list no login takes longer than another, so none of them has to wait for its turn.
#[test]
fn a_list_in_the_clear_decides_every_login_at_once() {
    let l = Userlist::parse(["user scott insecure-password elgato"]).unwrap();
    let at_once = |who: &str| l.check_cached(Some(basic(who).as_bytes()));
    assert_eq!(at_once("scott:elgato"), Some(Some("scott")));
    for who in ["scott:wrong", "nobody:wrong", "nobody:elgato", "nobody:", "\u{e9}:x"] {
        assert_eq!(at_once(who), Some(None), "{who}");
    }
    assert_eq!(l.check_cached(Some(b"Basic /zo=")), Some(None), "a name that is no text");
}

/// With one they all wait: who is known does not show.
#[test]
fn a_list_with_a_hash_decides_no_wrong_login_at_once() {
    let hash = hash_for("tiger-pw");
    let l = Userlist::parse(["user scott insecure-password elgato", &format!("user tiger password {hash}")]).unwrap();
    for who in ["scott:wrong", "tiger:wrong", "nobody:wrong"] {
        assert_eq!(l.check_cached(Some(basic(who).as_bytes())), None, "{who}");
    }
}
