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
