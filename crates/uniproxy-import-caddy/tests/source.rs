//! The language: imports, snippets, arguments, the environment, and what is written wrong.

use std::collections::HashMap;
use std::io;
use std::path::Path;

use uniproxy_import_caddy::{Conversion, Place, Severity, convert};

use crate::support::*;

/// Files and variables that a test names.
#[derive(Default)]
struct Few {
    env: HashMap<&'static str, &'static str>,
    files: Vec<(&'static str, &'static str)>,
}

impl Place for Few {
    fn env(&self, name: &str) -> Option<String> {
        self.env.get(name).map(|v| (*v).to_owned())
    }

    fn read(&self, path: &Path) -> io::Result<String> {
        self.files.iter().find(|(n, _)| Path::new(n) == path).map(|(_, t)| (*t).to_owned()).ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    fn list(&self, dir: &Path) -> io::Result<Vec<String>> {
        let of = |n: &&(&str, &str)| Path::new(n.0).parent() == Some(dir);
        Ok(self.files.iter().filter(of).filter_map(|(n, _)| Some(Path::new(n).file_name()?.to_string_lossy().into_owned())).collect())
    }
}

fn with(place: &Few, src: &str) -> Conversion {
    convert(src, "Caddyfile", place)
}

fn text(c: &Conversion) -> &str {
    c.yaml.as_deref().unwrap_or_else(|| panic!("{:#?}", c.diagnostics))
}

#[test]
fn snippets_with_arguments_and_blocks() {
    let src = "(answer) {\n\trespond {args[0]} \"{args[1]} of {args[0]}\" {args[2]}\n}\n(all) {\n\theader X-All \"{args[:]}\"\n\t{block}\n}\n(many) {\n\t@{args[0]} method {args[1:]}\n\trespond @{args[0]} many\n}\n:80 {\n\timport answer /a one 201\n\timport answer /b two 202\n\timport many m PUT PATCH\n\thandle /c {\n\t\timport all x {\n\t\t\trespond \"from {method}\"\n\t\t}\n\t}\n}\n";
    // (`{args[:]}` in quotes is one text, and stays as it is.)
    let src = src.replace("\"{args[:]}\"", "{args[0]}");
    let p = Proxy::of(&src);
    assert_eq!((p.get("/a").status, p.get("/a").body.as_str()), (201, "one of /a"));
    assert_eq!((p.get("/b").status, p.get("/b").body.as_str()), (202, "two of /b"));
    assert_eq!(p.ask("PATCH /z", "").body, "many");
    let r = p.get("/c");
    assert_eq!((r.body.as_str(), r.header("x-all").as_deref()), ("from GET", Some("x")));
}

#[test]
fn whole_sites_in_snippets_and_files() {
    let place = Few { files: vec![("sites/a.caddy", "a.test:80 {\n\timport ../parts/hello a\n}\n"), ("sites/b.caddy", "b.test:80 {\n\timport ../parts/hello b\n}\n"), ("sites/.hidden", "nonsense {{{\n"), ("sites/../parts/hello", "respond \"hello {args[0]}\"\n")], ..Few::default() };
    let c = with(&place, "import sites/*\n");
    assert!(text(&c).contains("hello a") && text(&c).contains("hello b"), "{}", text(&c));
    let c = with(&place, "(s) {\n\t{args[0]}:80 {\n\t\trespond {args[1]}\n\t}\n}\nimport s c.test x\nimport s d.test y\n");
    assert!(text(&c).contains("\"c.test\"") && text(&c).contains("\"d.test\""));
}

#[test]
fn an_error_in_a_file_names_it() {
    let place = Few { files: vec![("bad", "respond a\nnothing here\n"), ("open", "handle {\n")], ..Few::default() };
    let c = with(&place, ":80 {\n\timport bad\n}\n");
    assert!(c.diagnostics.iter().any(|d| d.line == 2 && d.message.starts_with("bad:2: ") && d.message.contains("nothing")), "{:?}", c.diagnostics);
    let c = with(&place, ":80 {\n\timport open\n}\n");
    assert!(c.diagnostics.iter().any(|d| d.line == 2 && d.message.starts_with("open:1: ")), "{:?}", c.diagnostics);
    let c = with(&place, ":80 {\n\timport none\n}\n");
    assert!(c.diagnostics.iter().any(|d| d.line == 2 && d.severity == Severity::Error && d.message.contains("none")), "{:?}", c.diagnostics);
    let c = with(&place, ":80 {\n\timport none/*\n\trespond a\n}\n");
    assert!(c.yaml.is_some() && c.diagnostics.iter().any(|d| d.line == 2 && d.severity == Severity::Warning));
}

#[test]
fn the_environment() {
    let place = Few { env: [("NAME", "a.test"), ("TWO", "one two"), ("EMPTY", "")].into(), ..Few::default() };
    let c = with(&place, "http://{$NAME} {\n\trespond {$TWO:x} 200\n}\n");
    // Two words, as in Caddy: the second is no code.
    assert!(c.yaml.is_none());
    let c = with(&place, "http://{$NAME} {\n\trespond \"{$TWO} {$NONE:default} {$EMPTY}\"\n}\n");
    assert!(text(&c).contains("one two default "), "{}", text(&c));
    assert!(c.diagnostics.iter().any(|d| d.line == 1 && d.message.contains("{$NAME}")));
    let c = with(&place, ":80 {\n\trespond {$NONE}\n}\n");
    assert!(c.diagnostics.iter().any(|d| d.line == 2 && d.severity == Severity::Error && d.message.contains("NONE")));
}

#[test]
fn what_never_ends_is_ended() {
    let c = conv("(a) {\n\timport a\n}\n:80 {\n\timport a\n}\n");
    assert!(c.yaml.is_none() && c.diagnostics.iter().any(|d| d.message.contains("сам себя")));
    // Each of them twice the one before it.
    let mut src = String::from("(s0) {\n\trespond /x a\n}\n");
    for i in 1..24 {
        src.push_str(&format!("(s{i}) {{\n\timport s{0}\n\timport s{0}\n}}\n", i - 1));
    }
    src.push_str(":80 {\n\timport s23\n}\n");
    let c = conv(&src);
    assert!(c.yaml.is_none() && c.diagnostics.iter().any(|d| d.message.contains("строк")), "{:?}", c.diagnostics);
    // Blocks that may all be left have as many ways through them as there are numbers with so many bits.
    let blocks: String = (0..40).map(|i| format!("\troute /p{i}* {{\n\t\trequest_header X-{i} 1\n\t}}\n")).collect();
    let c = conv(&site(&format!("{blocks}\treverse_proxy a:1")));
    assert!(c.yaml.is_none() && c.diagnostics.iter().any(|d| d.message.contains("слишком много путей")), "{:?}", c.diagnostics);
    let c = conv(&format!(":80 {{\n{}{}}}\n", "handle {\n".repeat(200), "}\n".repeat(200)));
    assert!(c.yaml.is_none());
}

#[test]
fn named_routes() {
    let p = Proxy::of("&(app) {\n\theader X-Named 1\n\trespond \"named {path}\"\n}\n:80 {\n\tinvoke /a/* app\n\trespond rest\n}\n");
    assert_eq!((p.get("/a/x").body.as_str(), p.get("/b").body.as_str()), ("named /a/x", "rest"));
    refused(":80 {\n\tinvoke none\n}\n", 2, "&(none)");
}

#[test]
fn what_is_written_wrong_has_its_line() {
    refused(":80 {\n\trespond a\n", 1, "не закрыт");
    refused(":80 {\n\trespond a\n}\n}\n", 4, "лишняя");
    refused(":80 { respond a\n}\n", 1, "новая строка");
    refused(":80 {\n\trespond \"a\n}\n", 2, "не закрыта");
    refused(":80 {\n\tnonsense\n}\n", 2, "nonsense");
    refused("{\n\tnonsense\n}\n:80 {\n\trespond a\n}\n", 2, "nonsense");
    refused(":80 {\n\trespond {args[0]}\n}\n", 2, "args");
    refused("(s) {\n\trespond {args[1]}\n}\n:80 {\n\timport s a\n}\n", 2, "args[1]");
    refused(":80 {\n\trespond a\n}\n{\n\tadmin off\n}\n", 4, "первыми");
    refused(":80 {\n\thandle {\n\t\ttls internal\n\t}\n}\n", 3, "прямо в блоке сайта");
    let c = conv("");
    assert!(c.yaml.is_none());
}
