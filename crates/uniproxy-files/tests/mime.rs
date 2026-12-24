//! Content types by extension.

use uniproxy_files::content_type;

#[test]
fn common_web_types() {
    let cases = [
        ("index.html", "text/html; charset=utf-8"),
        ("app.css", "text/css; charset=utf-8"),
        ("app.js", "text/javascript; charset=utf-8"),
        ("app.mjs", "text/javascript; charset=utf-8"),
        ("data.json", "application/json"),
        ("app.wasm", "application/wasm"),
        ("logo.svg", "image/svg+xml"),
        ("a.png", "image/png"),
        ("a.jpg", "image/jpeg"),
        ("a.webp", "image/webp"),
        ("a.avif", "image/avif"),
        ("a.ico", "image/x-icon"),
        ("f.woff2", "font/woff2"),
        ("f.ttf", "font/ttf"),
        ("v.mp4", "video/mp4"),
        ("v.webm", "video/webm"),
        ("a.ogg", "audio/ogg"),
        ("doc.pdf", "application/pdf"),
        ("feed.xml", "application/xml"),
        ("README.txt", "text/plain; charset=utf-8"),
        ("notes.md", "text/markdown; charset=utf-8"),
        ("site.webmanifest", "application/manifest+json"),
        ("a.zip", "application/zip"),
        ("a.gz", "application/gzip"),
    ];
    for (file, want) in cases {
        assert_eq!(content_type(file.as_bytes()), Some(want), "{file}");
    }
}

#[test]
fn case_of_the_extension_does_not_matter_and_the_directory_does_not() {
    assert_eq!(content_type(b"INDEX.HTML"), Some("text/html; charset=utf-8"));
    assert_eq!(content_type(b"Logo.PnG"), Some("image/png"));
    assert_eq!(content_type(b"dir.png/readme"), None);
    assert_eq!(content_type(b"dir.png/readme.md"), Some("text/markdown; charset=utf-8"));
}

#[test]
fn unknown_and_missing_extensions_are_none() {
    for file in [&b""[..], b"README", b"a.", b"a.unknownext", b"a.tar.unknown", b"x.webmanifes"] {
        assert_eq!(content_type(file), None, "{}", String::from_utf8_lossy(file));
    }
    // Longer than any extension in the table: decided without looking at the table.
    assert_eq!(content_type(b"a.abcdefghijklmnopqrstuvwxyz"), None);
}

#[test]
fn javascript_is_text_javascript() {
    assert_eq!(content_type(b"x.js"), Some("text/javascript; charset=utf-8"));
}
