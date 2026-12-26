//! Whatever the file: no panic, and nothing that UniProxy does not take itself.

use proptest::prelude::*;
use uniproxy_import_caddy::{OWN_BUG, Severity};

use crate::support::{conv, starts};

fn sound(src: &str) {
    let c = conv(src);
    let has_errors = c.diagnostics.iter().any(|d| d.severity == Severity::Error);
    assert_eq!(c.yaml.is_none(), has_errors, "{src}\n{:?}", c.diagnostics);
    let own = c.diagnostics.iter().find(|d| d.message.starts_with(OWN_BUG));
    assert!(own.is_none(), "{own:?}\n{src}");
    if let Some(yaml) = c.yaml {
        let cfg = uniproxy_config::from_yaml(&yaml, "uniproxy.yaml").unwrap_or_else(|e| panic!("{e:?}\n{yaml}"));
        starts(&cfg, &yaml);
    }
}

#[test]
fn the_same_file_gives_the_same_configuration() {
    let src = "a.test, b.test {\n\t@x path /a /b*\n\thandle @x {\n\t\theader X-A 1\n\t\treverse_proxy a:1 b:2\n\t}\n\trespond b\n}\n";
    assert_eq!(conv(src), conv(src));
}

/// Words of the language, so that blocks and matchers come about.
const WORDS: &[&str] = &[
    "handle", "handle_path", "route", "reverse_proxy", "respond", "redir", "rewrite", "uri", "strip_prefix", "header", "request_header", "file_server", "root", "try_files", "encode", "basic_auth", "forward_auth", "handle_errors", "log", "tls", "map", "vars", "error", "abort", "import",
    "@m", "@n", "path", "method", "not", "header_regexp", "path_regexp", "query", "expression", "host", "remote_ip", "file", "*", "/", "/a/*", "/a*", "/b", "*.x", "GET", "a:1", "https://b", "{path}", "{host}", "{re.m.1}", "{uri}", "{err.status_code}", "404", "200", "internal", "{", "}", "}\n", "{\n", "\n", "\n\t",
    "a.test", ":80", "http://a.test", "(s)", "s", "{args[0]}", "{block}", "\"a b\"", "`{method} == 'GET'`", "`{\"a\":1}`", ">X-A", "-X-B", "?X-C", "+X-D", "Location", "if", "unless", "a=1", "a=*", "$1", "^(a)(b)?", "10MB", "5s", "header_up", "handle_response", "status", "2xx", "match", "health_uri", "/srv", "php_fastcgi", "unix//x", "}}", "%", "\\", "#",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1500))]

    #[test]
    fn any_text(src in "[ -~\n\t]{0,300}") {
        sound(&src);
    }

    #[test]
    fn any_words(words in proptest::collection::vec(proptest::sample::select(WORDS), 0..60)) {
        sound(&words.join(" "));
        sound(&format!(":80 {{\n{}\n}}\n", words.join(" ")));
    }

    /// Lines that are whole, in an order of chance.
    #[test]
    fn any_lines(lines in proptest::collection::vec((proptest::sample::select(WORDS), proptest::collection::vec(proptest::sample::select(WORDS), 0..4)), 0..12)) {
        let mut src = String::from(":80 {\n");
        let mut open = 0;
        for (name, words) in &lines {
            let words: Vec<&str> = words.iter().copied().filter(|w| !w.contains(['\n']) && *w != "{" && *w != "}").collect();
            if name.contains(['{', '}', '\n']) {
                continue;
            }
            let opens = name.starts_with("handle") || *name == "route";
            src.push_str(&format!("{name} {}{}\n", words.join(" "), if opens { " {" } else { "" }));
            open += usize::from(opens);
        }
        src.push_str(&"}\n".repeat(open + 1));
        sound(&src);
    }
}
