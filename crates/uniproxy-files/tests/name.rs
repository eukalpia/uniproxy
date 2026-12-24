//! The path rules, case by case. The table is the design's section "Which file a path names".

use uniproxy_files::{Named, Options, name};

/// How a result is written in the table: `F file dir`, `E path` or `N`.
fn show(named: &Named<'_>) -> String {
    match named {
        Named::File { file, dir } => format!("F {} {}", String::from_utf8_lossy(file), dir),
        Named::Elsewhere(p) => format!("E {}", String::from_utf8_lossy(p)),
        Named::NotFound => "N".to_owned(),
    }
}

fn check(cases: &[(&[u8], &str)], options: Options) {
    for (path, want) in cases {
        let got = show(&name(path, options));
        assert_eq!(got, *want, "path {}", String::from_utf8_lossy(path));
    }
}

const DEFAULT: Options = Options { hidden: false };
const HIDDEN: Options = Options { hidden: true };

#[test]
fn canonical_paths_are_served_as_they_are() {
    check(
        &[
            (b"/", "F  true"),
            (b"/index.html", "F index.html false"),
            (b"/a/b/", "F a/b true"),
            (b"/a/b", "F a/b false"),
            // What may stand for itself does, and the rest is escaped.
            (b"/a,b;c=d&e+(f)!$'*:@~", "F a,b;c=d&e+(f)!$'*:@~ false"),
            (b"/%20", "F   false"),
            (b"/%C3%A9", "F \u{e9} false"),
            (b"/a%5B1%5D%22", "F a[1]\" false"),
            // "%25" is the escape of '%': "%252e" names "%2e".
            (b"/%252e", "F %2e false"),
            (b"/%2F%2fx", "N"),
        ],
        DEFAULT,
    );
}

#[test]
fn other_spellings_and_dot_segments_redirect_to_the_canonical_form() {
    check(
        &[
            (b"/%7e", "E /~"),
            (b"/a%2Bb", "E /a+b"),
            (b"/%2c", "E /,"),
            (b"/%c3%A9", "E /%C3%A9"),
            (b"/caf\xc3\xa9/", "E /caf%C3%A9/"),
            (b"/a[1]\"", "E /a%5B1%5D%22"),
            (b"/a b", "E /a%20b"),
            (b"/a%41", "E /aA"),
            (b"/%41%2e%2e/b", "E /A../b"),
            (b"/a/%2e/b", "E /a/b"),
            (b"/a/./b", "E /a/b"),
            (b"/a/../b", "E /b"),
            (b"/a/b/..", "E /a/"),
            (b"/a/b/.", "E /a/b/"),
            (b"/%2e", "E /"),
            (b"//", "E /"),
            (b"//x", "E /x"),
            (b"/a//b", "E /a/b"),
            (b"/a/../.well-known", "E /.well-known"),
        ],
        DEFAULT,
    );
}

#[test]
fn malformed_escapes_are_not_found() {
    check(
        &[
            (b"%", "N"),
            (b"/%", "N"),
            (b"/%4", "N"),
            (b"/%zz", "N"),
            (b"/a%2", "N"),
            (b"/a/%/b", "N"),
            (b"relative", "N"),
            (b"", "N"),
        ],
        DEFAULT,
    );
}

#[test]
fn separators_controls_and_backslashes_are_not_found_raw_or_escaped() {
    check(
        &[
            (b"/%2f", "N"),
            (b"/a%2Fb", "N"),
            (b"/a%5cb", "N"),
            (b"/a%5Cb", "N"),
            (b"/a\\b", "N"),
            (b"/%00", "N"),
            (b"/a\x00", "N"),
            (b"/%1f", "N"),
            (b"/a\x1f", "N"),
            (b"/%7f", "N"),
            (b"/a\x7f", "N"),
        ],
        DEFAULT,
    );
}

#[test]
fn decoding_happens_once() {
    // "%252e" decodes to "%2e", a file name; a second decoding would make it a dot segment.
    check(&[(b"/%252e%252e", "F %2e%2e false"), (b"/%25", "F % false")], DEFAULT);
}

#[test]
fn above_the_root_is_not_found() {
    check(
        &[
            (b"/..", "N"),
            (b"/../x", "N"),
            (b"/a/../../x", "N"),
            (b"/%2e%2e/x", "N"),
            (b"/a/../..", "N"),
        ],
        DEFAULT,
    );
}

#[test]
fn hidden_names_are_judged_after_decoding_and_resolving() {
    check(
        &[
            (b"/.git", "N"),
            (b"/a/.env", "N"),
            (b"/%2egit", "N"),
            (b"/a/.git/../b", "E /a/b"),
            (b"/x/.well-known", "N"),
            (b"/.well-known/.git", "N"),
            (b"/.well-known/../.git", "N"),
            (b"/.well-known/acme", "F .well-known/acme false"),
            (b"/.well-known", "F .well-known false"),
            // Resolved first: ".git" is removed by the "..", so nothing is hidden.
            (b"/.git/..", "E /"),
            (b"/a/../.git/../x", "E /x"),
        ],
        DEFAULT,
    );
}

#[test]
fn hidden_option_serves_dot_names_but_not_above_the_root() {
    check(
        &[
            (b"/.git", "F .git false"),
            (b"/a/.env", "F a/.env false"),
            (b"/%2egit", "E /.git"),
            (b"/a/../.git", "E /.git"),
            (b"/..", "N"),
        ],
        HIDDEN,
    );
}
