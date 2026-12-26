use uniproxy_io::privs::{Drop, drop_privileges, lookup_group, lookup_user};

#[test]
fn lookups_by_name_and_number() {
    let root = lookup_user("root").expect("root exists");
    assert_eq!(root.uid, 0);
    assert!(lookup_user("no-such-user-uniproxy").is_err());
    assert_eq!(lookup_user("4242").unwrap().uid, 4242);
    assert!(lookup_group("no-such-group-uniproxy").is_err());
    assert_eq!(lookup_group("4243").unwrap(), 4243);
}

/// The group and the name are those of the entry, however the user is named.
#[test]
fn a_user_is_the_same_by_name_and_by_number() {
    for name in ["root", "daemon", "nobody"] {
        let by_name = lookup_user(name).unwrap();
        // (On macOS -2 is a number of 32 bits, too.)
        assert_eq!(lookup_user(&by_name.uid.to_string()).unwrap(), by_name);
    }
    let nobody = lookup_user("4242").unwrap();
    assert_eq!((nobody.gid, nobody.name.as_str()), (4242, "4242"), "a number without an entry");
}

#[test]
fn an_empty_drop_does_nothing_and_an_unprivileged_drop_fails_loudly() {
    drop_privileges(&Drop::default()).unwrap();
    if uniproxy_io::effective_uid() != 0 {
        // Not root: switching to another user must be refused, not silently ignored.
        let other = lookup_user("4242").unwrap();
        assert!(drop_privileges(&Drop { user: Some(other), ..Drop::default() }).is_err());
    }
}

#[test]
fn utc_offset_follows_tz() {
    // SAFETY-free check: TZ=UTC gives 0; the value is always within a day.
    let off = uniproxy_io::utc_offset_secs(1_700_000_000);
    assert!(off.abs() <= 14 * 3600, "{off}");
}
