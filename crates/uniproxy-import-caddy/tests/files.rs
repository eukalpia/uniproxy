//! `root`, `file_server`, `try_files`, `php_fastcgi`.

use crate::support::*;

fn www(name: &str) -> Dir {
    Dir::new(name, &[("index.html", "home"), ("a.txt", "text"), ("docs/index.html", "docs"), ("page.html", "page"), (".env", "secret"), ("private/x.txt", "private"), ("b/index.txt", "plain index"), ("empty/x.txt", "x"), ("404.html", "<h1>not here</h1>")])
}

#[test]
fn files_of_a_directory() {
    let dir = www("plain");
    let p = Proxy::of(&site(&format!("\troot * {}\n\tfile_server", dir.path().display())));
    assert_eq!(p.get("/").body, "home");
    assert_eq!(p.get("/a.txt").body, "text");
    assert_eq!(p.get("/b/").body, "plain index");
    assert_eq!((p.get("/docs").status, p.get("/docs").header("location").as_deref()), (308, Some("/docs/")));
    assert_eq!(p.get("/none").status, 404);
    // Stricter than Caddy, and told of.
    assert_eq!(p.get("/.env").status, 404);
    warned(&site("\troot * /srv\n\tfile_server"), 3, "с точки");
    // No list without `browse`.
    assert_eq!(p.get("/empty/").status, 404);
    assert_eq!(p.ask("POST /a.txt", "Content-Length: 0\r\n").status, 405);
}

#[test]
fn settings_of_the_file_server() {
    let dir = www("settings");
    let p = Proxy::of(&site(&format!("\tfile_server browse {{\n\t\troot {}\n\t\tindex page.html\n\t\thide *.txt private\n\t\tprecompressed gzip br\n\t}}", dir.path().display())));
    assert_eq!(p.get("/").body, "page");
    assert_eq!((p.get("/a.txt").status, p.get("/private/x.txt").status, p.get("/private/").status), (404, 404, 404));
    assert!(p.get("/docs/").body.contains("index.html"));
    assert!(p.yaml.contains("precompressed: [gzip, br]"));
    let p = Proxy::of(&site(&format!("\troot {}\n\trewrite /index.html\n\tfile_server {{\n\t\tstatus 503\n\t}}", dir.path().display())));
    assert_eq!((p.get("/any").status, p.get("/any").body.as_str()), (503, "home"));
}

#[test]
fn an_application_of_one_page() {
    let (dir, a) = (www("spa"), server("a", "200 OK", ""));
    let p = Proxy::of(&site(&format!("\thandle /api/* {{\n\t\treverse_proxy {a}\n\t}}\n\thandle {{\n\t\troot * {}\n\t\ttry_files {{path}} /index.html\n\t\tfile_server\n\t}}", dir.path().display())));
    assert_eq!(p.get("/api/x").by(), "a");
    assert_eq!(p.get("/a.txt").body, "text");
    assert_eq!((p.get("/any/where").status, p.get("/any/where").body.as_str()), (200, "home"));
}

#[test]
fn names_that_are_tried() {
    let dir = www("tried");
    let of = |names: &str| Proxy::of(&site(&format!("\troot * {}\n\ttry_files {names}\n\tfile_server", dir.path().display())));
    let p = of("{path} {path}.html =404");
    assert_eq!((p.get("/page").body.as_str(), p.get("/none").status), ("page", 404));
    let p = of("{path} {path}/ {path}/index.html /page.html");
    assert_eq!((p.get("/docs/").body.as_str(), p.get("/none").body.as_str()), ("docs", "page"));
    // (Caddy would send page.html: a directory is no file to it.)
    assert_eq!(p.get("/docs").header("location").as_deref(), Some("/docs/"));
    refused(&site("\troot * /srv\n\ttry_files /maintenance.html {path}\n\tfile_server"), 3, "первым переносится только {path}");
    refused(&site("\troot * /srv\n\ttry_files {path} /index.html?{query}\n\tfile_server"), 3, "строка запроса");
    refused(&site("\troot * /srv\n\ttry_files {path} {file.base}.*\n\tfile_server"), 3, "{path}");
}

/// Caddy rewrites first, so `/api/x` is `/index.html` when `reverse_proxy /api/*` is asked: whoever writes this
/// meant something else, and has to say what.
#[test]
fn try_files_before_a_proxy_with_a_path_is_an_error() {
    refused(&site("\troot * /srv\n\ttry_files {path} /index.html\n\treverse_proxy /api/* a:1\n\tfile_server"), 4, "после try_files");
    refused(&site("\troot * /srv\n\ttry_files {path} /index.html\n\treverse_proxy a:1"), 4, "после try_files");
    refused(&site("\troot * /srv\n\ttry_files {path} /index.html\n\trespond /x a"), 4, "после try_files");
}

#[test]
fn files_first_and_the_application_for_the_rest() {
    let (dir, a) = (www("first"), server("a", "200 OK", ""));
    let root = dir.path().display();
    for lines in [
        format!("\troot * {root}\n\t@static file\n\thandle @static {{\n\t\tfile_server\n\t}}\n\thandle {{\n\t\treverse_proxy {a}\n\t}}"),
        format!("\troot * {root}\n\t@static file {{path}}\n\troute {{\n\t\tfile_server @static\n\t\treverse_proxy {a}\n\t}}"),
        format!("\troute {{\n\t\tfile_server {{\n\t\t\troot {root}\n\t\t\tpass_thru\n\t\t}}\n\t\treverse_proxy {a}\n\t}}"),
    ] {
        let p = Proxy::of(&site(&lines));
        assert_eq!(p.get("/a.txt").body, "text", "{lines}\n{}", p.yaml);
        assert_eq!(p.get("/app").by(), "a", "{lines}\n{}", p.yaml);
        assert_eq!(p.ask("POST /a.txt", "Content-Length: 0\r\n").by(), "a", "{lines}");
    }
    refused(&site("\troot * /srv\n\t@down file /maintenance.html\n\thandle @down {\n\t\tfile_server\n\t}\n\treverse_proxy a:1"), 4, "матчер file");
}

#[test]
fn the_first_directory_that_matches_counts() {
    let (one, two) = (Dir::new("one", &[("x", "one")]), Dir::new("two", &[("x", "two"), ("t/x", "two t")]));
    let p = Proxy::of(&site(&format!("\troot * {}\n\troot /t/* {}\n\tfile_server\n\thandle_path /in/* {{\n\t\troot * {}\n\t\tfile_server\n\t}}", one.path().display(), two.path().display(), two.path().display())));
    assert_eq!((p.get("/x").body.as_str(), p.get("/t/x").body.as_str(), p.get("/in/x").body.as_str()), ("one", "two t", "two"));
    refused(&site("\tfile_server"), 2, "без root");
    refused(&site("\troot * /srv/{host}\n\tfile_server"), 3, "подстановки");
}

#[test]
fn a_file_that_is_not_there_is_not_kept_for_a_year() {
    let dir = www("missing");
    let p = Proxy::of(&site(&format!("\theader /assets/* Cache-Control \"max-age=31536000, immutable\"\n\troot * {}\n\tfile_server", dir.path().display())));
    let r = p.get("/assets/none.js");
    assert_eq!((r.status, r.all("cache-control").contains(&"max-age=31536000, immutable".to_owned())), (404, false), "{}", r.head);
}

#[test]
fn an_application_that_speaks_fastcgi() {
    let (cfg, said, text) = ok(&site("\troot * /srv/public\n\tphp_fastcgi unix//run/php.sock {\n\t\tenv APP_ENV prod\n\t}\n\tfile_server"));
    assert!(said.iter().any(|d| d.line == 3 && d.message.contains("PHP-FPM")));
    assert_eq!(cfg.sites[0].routes.len(), 1);
    for part in ["to: [\"unix:/run/php.sock\"]", "docroot: \"/srv/public\"", "root: \"/srv/public\"", "/srv/public/index.php", "APP_ENV", "pass_header: [Authorization]"] {
        assert!(text.contains(part), "{part}\n{text}");
    }
    let (_, _, text) = ok(&site("\treverse_proxy app:9000 {\n\t\ttransport fastcgi {\n\t\t\troot /srv\n\t\t\tsplit .php\n\t\t}\n\t}"));
    assert!(text.contains("docroot: \"/srv\"") && !text.contains("files:"), "{text}");
    refused(&site("\tphp_fastcgi app:9000"), 2, "root");
}

#[test]
fn pages_for_errors() {
    let dir = www("errors");
    let place = uniproxy_import_caddy::Here { dir: dir.path().to_owned() };
    let src = site(&format!("\troot * {}\n\tfile_server\n\thandle_errors 404 {{\n\t\trewrite * /{{err.status_code}}.html\n\t\tfile_server\n\t}}\n\thandle_errors {{\n\t\theader X-Page own\n\t\trespond \"{{err.status_code}} {{err.status_text}}\"\n\t}}", dir.path().display()));
    let c = uniproxy_import_caddy::convert(&src, "Caddyfile", &place);
    let text = c.yaml.unwrap_or_else(|| panic!("{:?}", c.diagnostics));
    assert!(text.contains("404: {text: \"<h1>not here</h1>\", content_type: \"text/html; charset=utf-8\"}"), "{text}");
    assert!(text.contains("502: {text: \"502 Bad Gateway\", content_type: \"text/plain; charset=utf-8\", headers: {\"X-Page\": \"own\"}}"), "{text}");
    // Where the files are not, the pages of the proxy stay.
    warned(&site("\troot * /srv\n\tfile_server\n\thandle_errors {\n\t\trewrite * /{err.status_code}.html\n\t\tfile_server\n\t}"), 4, "/srv/404.html");
}

#[test]
fn errors_that_are_made_and_answered() {
    let p = Proxy::of(&site("\terror /secret* \"no\" 403\n\terror /gone 410\n\trespond fine\n\thandle_errors {\n\t\t@denied expression {err.status_code} == 403\n\t\thandle @denied {\n\t\t\trespond \"go away\"\n\t\t}\n\t\thandle {\n\t\t\trespond \"code {err.status_code}\"\n\t\t}\n\t}"));
    let (denied, gone) = (p.get("/secret/x"), p.get("/gone"));
    assert_eq!((denied.status, denied.body.as_str()), (403, "go away"));
    assert_eq!((gone.status, gone.body.as_str()), (410, "code 410"));
    assert_eq!(p.get("/x").body, "fine");
    refused(&site("\trespond a\n\thandle_errors {\n\t\treverse_proxy a:1\n\t}"), 4, "handle_errors");
    refused(&site("\trespond a\n\thandle_errors {\n\t\t@x path /x\n\t\trespond @x b\n\t}"), 5, "err.status_code");
    refused(&site("\trespond a\n\thandle_errors {\n\t\trespond ok 200\n\t}"), 4, "не меняет кода");
}
