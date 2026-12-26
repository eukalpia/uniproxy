use uniproxy_addr::{Addr, BadUnixAddr, Kind, MOST, UnixAddr};

#[test]
fn what_is_written_can_be_read_again() {
    for s in ["10.0.0.1:80", "[::1]:443", "unix:/run/php/php8.3-fpm.sock", "abns:app", "abnsz:app"] {
        assert_eq!(s.parse::<Addr>().unwrap().to_string(), s);
    }
    assert!("10.0.0.1".parse::<Addr>().is_err());
}

#[test]
fn an_address_is_either_ip_or_unix() {
    let ip: Addr = "127.0.0.1:80".parse().unwrap();
    assert_eq!((ip.port(), ip.unix(), ip.is_local()), (Some(80), None, true));
    assert!("[::ffff:127.0.0.1]:80".parse::<Addr>().unwrap().is_local());
    assert!(!"[::ffff:10.0.0.1]:80".parse::<Addr>().unwrap().is_local());
    assert!(!"10.0.0.1:80".parse::<Addr>().unwrap().is_local());
    let unix: Addr = "unix:/a".parse().unwrap();
    assert_eq!((unix.inet(), unix.ip(), unix.port(), unix.is_local()), (None, None, None, true));
    assert_eq!(unix.unix().unwrap().path().unwrap().to_str(), Some("/a"));
    assert_eq!("abns:a".parse::<Addr>().unwrap().unix().unwrap().path(), None);
}

#[test]
fn the_same_name_is_the_same_address() {
    let new = |kind, name: &str| UnixAddr::new(kind, name).unwrap();
    assert_eq!(new(Kind::File, "/x/y"), new(Kind::File, &String::from("/x/y")));
    assert_ne!(new(Kind::Abstract, "/x/y"), new(Kind::File, "/x/y"));
    assert_eq!(UnixAddr::known(Kind::File, "/x/y"), Some(new(Kind::File, "/x/y")));
    assert_eq!(UnixAddr::known(Kind::File, "/never/heard/of"), None);
}

#[test]
fn names_that_cannot_be_used_are_refused() {
    let bad = |s: &str| UnixAddr::parse(s).unwrap().unwrap_err();
    assert_eq!(bad("unix:"), BadUnixAddr::Empty);
    assert_eq!(bad("unix:run/a"), BadUnixAddr::Relative);
    assert_eq!(bad("unix:/a b"), BadUnixAddr::Character(' '));
    assert_eq!(bad("abns:a\n"), BadUnixAddr::Character('\n'));
    let long = |n: usize| UnixAddr::parse(&format!("unix:/{}", "x".repeat(n - 1))).unwrap();
    assert!(long(MOST).is_ok());
    assert_eq!(long(MOST + 1), Err(BadUnixAddr::TooLong));
    assert!(UnixAddr::parse("app:80").is_none());
}
