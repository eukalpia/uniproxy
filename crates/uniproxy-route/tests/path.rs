use uniproxy_route::{is_suspicious_path, plain_path};

#[test]
fn suspicious_paths_table() {
    let cases: &[&[u8]] = &[
        b"/a/../b",
        b"/..",
        b"/../etc/passwd",
        b"/a/%2e%2e/b",
        b"/a/%2E%2E/b",
        b"/a/%2e/b",
        b"/a%2fb",
        b"/a%2Fb",
        b"/a\\b",
        b"/a/./b",
        b"/./",
        b"/%00",
        b"/a\x00b",
        b"/a%5cb",
        b"/a/..;/admin",
        b"/a/.;/b",
        b"/%c0%af",
        b"/%C1%9C",
        b"/%c0%ae%c0%ae/x",
        b"/%c1%a1dmin",
        b"/\xc0\xafx",
        b"/%c0%80",
        b"/%e0%80%afx",
        b"/%f0%80%80%af",
        b"/a/..%3b/admin",
        b"/a/..;x=1/admin",
        b"/a//..",
        b"/a#b",
        b"./a",
        b"/%u002e%u002e/x",
        b"/a\r\nb",
        b"/a\x01b",
        b"/a\x7fb",
        b"/%f8%80%80%80%af",
        b"/%fc%80%80%80%80%af",
    ];
    for c in cases {
        assert!(is_suspicious_path(c), "должен быть подозрительным: {:?}", String::from_utf8_lossy(c));
    }
}

#[test]
fn normal_paths_are_not_suspicious() {
    let cases: &[&[u8]] = &[
        b"/",
        b"/a",
        b"/a/b/c.txt",
        b"/v1/users/42",
        b"/a/...",
        b"/a..b/c",
        b"/a/b/",
        b"/a//b",
        b"/%20space",
        b"/a%2",
        b"/50%off",
        // The letters of other encodings: in Windows-1251 this is a name.
        b"/%C0%EB%E5%EA%F1",
        b"/%C1%E0%E7%E0",
        b"/%e2%80%93",
        b"/a%23b",
        b"/;x",
        b"*",
        b"",
    ];
    for c in cases {
        assert!(!is_suspicious_path(c), "не должен быть подозрительным: {:?}", String::from_utf8_lossy(c));
    }
}

#[test]
fn a_path_has_one_spelling() {
    for (path, plain) in [
        ("/", "/"),
        ("/a/b.c", "/a/b.c"),
        ("//admin", "/admin"),
        ("/a///b//", "/a/b/"),
        ("/%61dmin", "/admin"),
        ("/%41%2D%5f%7E%30", "/A-_~0"),
        ("/admin;x=1/y;z", "/admin/y"),
        ("/;x/admin", "/admin"),
        ("/a%3bb/c", "/a/c"),
        ("/a%20b%c3%a9", "/a%20b%C3%A9"),
        ("/путь", "/%D0%BF%D1%83%D1%82%D1%8C"),
        ("/a%2bb+c", "/a%2Bb+c"),
        ("/50%off%", "/50%25off%25"),
        ("/%d%42", "/%25dB"),
        ("/%4%31", "/%2541"),
        ("/%2561", "/%2561"),
        ("/.well-known/x", "/.well-known/x"),
        ("*", "*"),
        ("", ""),
    ] {
        let got = plain_path(path.as_bytes()).unwrap();
        assert_eq!(String::from_utf8_lossy(&got), plain, "{path}");
        assert_eq!(plain_path(&got).unwrap(), got, "{path}: the spelling of a spelling");
    }
}
