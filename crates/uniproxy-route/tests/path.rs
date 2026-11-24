use uniproxy_route::is_suspicious_path;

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
        b"*",
        b"",
    ];
    for c in cases {
        assert!(!is_suspicious_path(c), "не должен быть подозрительным: {:?}", String::from_utf8_lossy(c));
    }
}
