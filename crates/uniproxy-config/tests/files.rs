//! `files` in the configuration: a route, or a site in short form, that serves files from disk.

use std::time::Duration;

use serde_json::{Value, json};
use uniproxy_config::from_yaml;
use uniproxy_config::model::{Action, Config, Fallback, Files, PathMatch, Precompressed, Proxy, Symlinks};

fn errs(src: &str) -> Vec<String> {
    match from_yaml(src, "config.yaml") {
        Ok(_) => Vec::new(),
        Err(list) => list.iter().map(|e| e.to_string()).collect(),
    }
}

fn valid(src: &str) -> Config {
    from_yaml(src, "config.yaml").unwrap_or_else(|e| panic!("{e:#?}\n{src}"))
}

/// Exactly these errors, in this order.
fn errors_are(src: &str, expected: &[&str]) {
    assert_eq!(errs(src), expected, "source:\n{src}");
}

fn one(src: &str, expected: &str) {
    errors_are(src, &[expected]);
}

fn proxy(config: &Config, site: usize, route: usize) -> &Proxy {
    let Action::Proxy(p) = &config.sites[site].routes[route].action else { panic!("not a proxy route") };
    p
}

fn files(config: &Config, site: usize, route: usize) -> &Files {
    proxy(config, site, route).files.as_ref().expect("a route with files")
}

/// A route of `files` alone, at `/assets/*`, with the given block lines under `files:`.
fn asset_route(block: &str) -> String {
    format!("sites:\n  example.com:\n    routes:\n      - path: /assets/*\n        files:\n{block}")
}

// The string form and the block form ----------------------------------------------------------

#[test]
fn a_site_of_files_alone_in_short_form() {
    let config = valid("sites:\n  example.com:\n    files: /srv/www\n");
    let site = &config.sites[0];
    assert_eq!(site.routes.len(), 1);
    assert_eq!(site.routes[0].matcher.path, PathMatch::Prefix(String::new()));
    assert!(proxy(&config, 0, 0).backends.is_empty());
    assert_eq!(files(&config, 0, 0), &Files::new("/srv/www"));
    assert!(!proxy(&config, 0, 0).health.enabled, "no servers, so nothing to check");
    assert!(proxy(&config, 0, 0).alerts.is_none());
}

#[test]
fn the_block_form_with_only_root_has_every_default() {
    let config = valid("sites:\n  example.com:\n    routes:\n      - files: { root: /srv/www }\n");
    let f = files(&config, 0, 0);
    assert_eq!(f, &Files::new("/srv/www"));
    assert_eq!(f.index, vec!["index.html".to_owned()]);
    assert_eq!(f.precompressed, vec![Precompressed::Br, Precompressed::Zstd, Precompressed::Gzip]);
    assert_eq!(f.symlinks, Symlinks::Inside);
    assert!(f.fallback.is_empty() && !f.strip && !f.hidden && !f.listing);
}

#[test]
fn every_key_of_the_block() {
    let src = asset_route(
        "          root: /srv/app\n          index: [home.htm, index.html]\n          fallback: /shell.html\n          strip: true\n          precompressed: [zstd, br]\n          hidden: true\n          listing: true\n          random_index: false\n          symlinks: any\n",
    );
    let config = valid(&src);
    assert_eq!(
        files(&config, 0, 0),
        &Files {
            root: "/srv/app".into(),
            index: vec!["home.htm".into(), "index.html".into()],
            fallback: vec![Fallback::File("shell.html".into())],
            strip: true,
            precompressed: vec![Precompressed::Zstd, Precompressed::Br],
            hidden: true,
            listing: true,
            symlinks: Symlinks::Any,
            random_index: false,
        }
    );
}

#[test]
fn index_is_a_string_or_a_list_and_an_empty_list_means_none() {
    let one_name = valid(&asset_route("          root: /r\n          index: home.htm\n"));
    assert_eq!(files(&one_name, 0, 0).index, vec!["home.htm".to_owned()]);
    let none = valid(&asset_route("          root: /r\n          index: []\n"));
    assert!(files(&none, 0, 0).index.is_empty());
}

#[test]
fn precompressed_false_off_true_and_lists() {
    let of = |v: &str| valid(&asset_route(&format!("          root: /r\n          precompressed: {v}\n")));
    assert!(files(&of("false"), 0, 0).precompressed.is_empty());
    assert!(files(&of("off"), 0, 0).precompressed.is_empty());
    assert_eq!(files(&of("true"), 0, 0).precompressed, vec![Precompressed::Br, Precompressed::Zstd, Precompressed::Gzip]);
    assert_eq!(files(&of("[gzip, br]"), 0, 0).precompressed, vec![Precompressed::Gzip, Precompressed::Br]);
}

#[test]
fn symlinks_take_each_of_its_three_values() {
    let of = |v: &str| valid(&asset_route(&format!("          root: /r\n          symlinks: {v}\n")));
    assert_eq!(files(&of("inside"), 0, 0).symlinks, Symlinks::Inside);
    assert_eq!(files(&of("none"), 0, 0).symlinks, Symlinks::None);
    assert_eq!(files(&of("any"), 0, 0).symlinks, Symlinks::Any);
}

#[test]
fn files_with_to_is_a_route_with_servers_and_files() {
    let config = valid("sites:\n  example.com:\n    routes:\n      - path: /app/*\n        files: /srv/app/public\n        to: [\"127.0.0.1:3000\"]\n");
    let p = proxy(&config, 0, 0);
    assert_eq!(p.backends.len(), 1);
    assert_eq!(p.files, Some(Files::new("/srv/app/public")));
    assert!(p.health.enabled, "the servers keep their own checks");
}

#[test]
fn site_short_form_with_to_and_files_is_one_route_with_both() {
    let config = valid("sites:\n  example.com:\n    to: 127.0.0.1:3000\n    files: /srv/www\n");
    let p = proxy(&config, 0, 0);
    assert_eq!(p.backends.len(), 1);
    assert_eq!(p.files, Some(Files::new("/srv/www")));
}

#[test]
fn file_only_route_may_set_the_client_and_tarpit_timeouts() {
    let config = valid("sites:\n  example.com:\n    routes:\n      - files: { root: /r }\n        timeouts: { client: 5s, tarpit: 9s }\n");
    let t = &proxy(&config, 0, 0).timeouts;
    assert_eq!((t.client, t.tarpit), (Some(Duration::from_secs(5)), Duration::from_secs(9)));
}

// Errors: each with its text and position (the expected texts are checked by running them) ---

#[test]
fn an_empty_or_nul_root_is_an_error() {
    one("sites:\n  example.com:\n    files: \"\"\n", "config.yaml:3:12: корень files не может быть пустым");
    one("sites:\n  example.com:\n    files: { root: \"/a\\0b\" }\n", "config.yaml:3:20: корень files содержит NUL");
}

#[test]
fn a_block_without_root_is_an_error_at_the_block() {
    one("sites:\n  example.com:\n    files: { index: home.htm }\n", "config.yaml:3:12: обязательный ключ \"root\" отсутствует");
}

#[test]
fn an_unknown_key_of_files_is_an_error() {
    let src = "sites:\n  example.com:\n    files: { root: /r, indx: a.htm }\n";
    errors_are(src, &["config.yaml:3:24: неизвестный ключ \"indx\" — может быть, \"index\"?"]);
}

#[test]
fn index_names_are_plain() {
    one(&asset_route("          root: /r\n          index: a/b\n"), "config.yaml:7:18: index: содержит «/»: \"a/b\"");
    one(&asset_route("          root: /r\n          index: \"..\"\n"), "config.yaml:7:18: index: «.» и «..» не имена файлов: \"..\"");
    one(&asset_route("          root: /r\n          index: [\"\"]\n"), "config.yaml:7:19: index: пустое имя: \"\"");
}

#[test]
fn fallback_is_a_plain_path_without_the_slash_in_front() {
    let src = |v: &str| asset_route(&format!("          root: /r\n          fallback: {v}\n"));
    assert_eq!(files(&valid(&src("/index.html")), 0, 0).fallback, [Fallback::File("index.html".into())]);
    assert_eq!(files(&valid(&src("a/b.html")), 0, 0).fallback, [Fallback::File("a/b.html".into())]);
    one(&src("index.php"), "config.yaml:7:21: fallback: \"index.php\" — исходный текст программы, такие файлы не отдаются");
    one(&src("a/../b"), "config.yaml:7:21: fallback: «.» и «..» не имена файлов в пути \"a/../b\"");
    one(&src("a//b"), "config.yaml:7:21: fallback: пустое имя в пути \"a//b\"");
    one(&src("/"), "config.yaml:7:21: fallback: пустое имя в пути \"/\"");
    let several = files(&valid(&src("[\"{path}.html\", \"/old/{path}\", 404.html, \"=410\"]")), 0, 0).fallback.clone();
    let names = ["{path}.html", "old/{path}", "404.html"].map(|name| Fallback::File(name.into()));
    assert_eq!((&several[..3], &several[3]), (&names[..], &Fallback::Status(410)));
    one(&src("\"{path}.php\""), "config.yaml:7:21: fallback: \"{path}.php\" — исходный текст программы, такие файлы не отдаются");
    one(&src("[a.html, ../b]"), "config.yaml:7:30: fallback: «.» и «..» не имена файлов в пути \"../b\"");
    one(&src("[\"=404\", a.html]"), "config.yaml:7:30: fallback: после кода ответа ничего не пробуется");
    one(&src("\"=200\""), "config.yaml:7:21: fallback: \"=200\" — код страницы ошибки от 400, например =404");
    one(&src("[]"), "config.yaml:7:21: fallback: от 1 до 10 файлов");
}

#[test]
fn precompressed_refuses_doubles_unknown_kinds_and_an_empty_list() {
    let src = |v: &str| asset_route(&format!("          root: /r\n          precompressed: {v}\n"));
    one(&src("[br, br]"), "config.yaml:7:31: precompressed: \"br\" повторяется");
    one(&src("[xz]"), "config.yaml:7:27: precompressed: неизвестный вид \"xz\" — допустимо: br, zstd, gzip");
    one(&src("[]"), "config.yaml:7:26: список precompressed пуст: чтобы выключить, пишите false");
    one(&src("2"), "config.yaml:7:26: precompressed: ожидалось true, false, off или список — список из br, zstd, gzip");
}

#[test]
fn symlinks_and_booleans_are_checked_as_elsewhere() {
    one(&asset_route("          root: /r\n          symlinks: follow\n"), "config.yaml:7:21: symlinks: неизвестное значение \"follow\" — допустимо: inside, none, any");
    one(&asset_route("          root: /r\n          hidden: yes\n"), "config.yaml:7:19: ожидалось true или false — в YAML 1.2 yes, no, on и off — это строки; используйте true или false");
}

#[test]
fn files_with_redirect_is_an_error_at_files() {
    let src = "sites:\n  example.com:\n    routes:\n      - files: /r\n        redirect: { to: \"https://x.example/\" }\n";
    one(src, "config.yaml:4:9: files и redirect нельзя использовать вместе");
}

#[test]
fn fallback_with_to_or_fastcgi_is_an_error() {
    let with_to = "sites:\n  example.com:\n    routes:\n      - to: 127.0.0.1:3000\n        files: { root: /r, fallback: /index.html }\n";
    one(with_to, "config.yaml:5:28: fallback нужен только без to: то, чего нет на диске, получают серверы");
    let of_path = with_to.replace("/index.html", "[\"{path}.html\"]");
    assert!(errs(&of_path).is_empty(), "{:?}", errs(&of_path));
    one(&with_to.replace("/index.html", "[\"{path}.html\", \"=404\"]"), "config.yaml:5:28: fallback нужен только без to: то, чего нет на диске, получают серверы");
    let with_fastcgi = "sites:\n  example.com:\n    routes:\n      - files: { root: /r, fallback: /index.html }\n        fastcgi: { docroot: /srv }\n";
    let errors = errs(with_fastcgi);
    assert!(errors.iter().any(|e| e.ends_with("fallback нужен только без to: то, чего нет на диске, получают серверы")), "{errors:#?}");
    assert!(errors.iter().any(|e| e.ends_with("ключ \"fastcgi\" имеет смысл только вместе с to")), "{errors:#?}");
}

#[test]
fn server_keys_on_a_file_only_route_are_errors_each_at_its_key() {
    let src = "sites:\n  example.com:\n    routes:\n      - files: /r\n        balance: round-robin\n        retries: 2\n        alerts: {}\n";
    errors_are(
        src,
        &[
            "config.yaml:5:9: ключ \"balance\" имеет смысл только вместе с to",
            "config.yaml:6:9: ключ \"retries\" имеет смысл только вместе с to",
            "config.yaml:7:9: ключ \"alerts\" имеет смысл только вместе с to",
        ],
    );
}

#[test]
fn timeouts_of_a_file_only_route_may_not_set_server_timeouts() {
    let src = "sites:\n  example.com:\n    routes:\n      - files: /r\n        timeouts: { connect: 1s, client: 5s }\n";
    one(src, "config.yaml:5:21: ключ \"connect\" имеет смысл только вместе с to");
}

#[test]
fn strip_without_a_prefix_is_an_error() {
    let src = "sites:\n  example.com:\n    routes:\n      - path: /assets\n        files: { root: /r, strip: true }\n";
    one(src, "config.yaml:5:28: strip: отрезать нечего: нужен маршрут с префиксом, например path: /assets/*");
    let all = "sites:\n  example.com:\n    files: { root: /r, strip: true }\n";
    one(all, "config.yaml:3:24: strip: отрезать нечего: нужен маршрут с префиксом, например path: /assets/*");
    assert_eq!(errs("sites:\n  example.com:\n    routes:\n      - path: assets\n        files: { root: /r, strip: true }\n").len(), 1, "the path is told of once");
    let ok = "sites:\n  example.com:\n    routes:\n      - path: /assets/*\n        files: { root: /r, strip: true }\n";
    assert!(valid(ok).sites[0].routes[0].matcher.path == PathMatch::Prefix("/assets".into()));
}

#[test]
fn site_short_form_refuses_server_keys_and_routes() {
    let src = "sites:\n  example.com:\n    balance: round-robin\n    files: /r\n";
    one(src, "config.yaml:3:5: ключ \"balance\" имеет смысл только вместе с to");
    let with_routes = "sites:\n  example.com:\n    files: /r\n    routes:\n      - to: 127.0.0.1:3000\n";
    one(with_routes, "config.yaml:3:5: files и routes нельзя использовать вместе");
}

#[test]
fn a_route_needs_to_files_or_redirect_and_names_all_three() {
    one("sites:\n  example.com:\n    routes:\n      - path: /x/*\n", "config.yaml:4:9: маршрут должен содержать to, files, redirect, use_route или stats");
}

#[test]
fn the_examples_of_the_design_and_the_docs_parse() {
    let config = valid(
        "sites:\n  example.com:\n    files: /srv/www\n  app.example.com:\n    routes:\n      - path: /assets/*\n        files: { root: /srv/app/public, strip: true }\n        response_headers: { set: { Cache-Control: \"public, max-age=31536000, immutable\" } }\n      - files: /srv/app/public\n        to: [\"127.0.0.1:3000\"]\n  spa.example.com:\n    files: { root: /srv/spa/dist, fallback: /index.html }\n",
    );
    assert_eq!(config.sites.len(), 3);
    assert_eq!(files(&config, 2, 0).fallback, [Fallback::File("index.html".into())]);
    assert!(files(&config, 1, 0).strip);
    assert_eq!(proxy(&config, 1, 1).backends.len(), 1);
}

// The JSON schema (structure only: no validator is a dependency of this crate) ----------------

#[test]
fn the_schema_has_files_on_routes_and_sites_and_refuses_server_keys_without_to() {
    let schema: Value = serde_json::from_str(&uniproxy_config::json_schema()).expect("schema is JSON");
    let defs = &schema["$defs"];
    assert!(defs["files"]["anyOf"].is_array(), "files is a string or a block");
    assert_eq!(defs["route"]["properties"]["files"]["$ref"], "#/$defs/files");
    assert_eq!(defs["site"]["properties"]["files"]["$ref"], "#/$defs/files");
    assert_eq!(defs["files"]["anyOf"][1]["required"], json!(["root"]));

    // A route needs to, files or redirect, and not both to and redirect.
    assert!(defs["route"]["anyOf"].as_array().is_some_and(|a| a.len() == 5));
    // A site has routes alone, or to and/or files.
    assert!(defs["site"]["oneOf"].as_array().is_some_and(|a| a.len() == 2));

    let rule = defs["route"]["allOf"]
        .as_array()
        .and_then(|rules| rules.iter().find(|r| r["if"] == json!({ "required": ["files"], "not": { "required": ["to"] } })))
        .expect("a rule for files without to");
    let refused = rule["then"]["not"]["anyOf"].as_array().expect("the server keys");
    for key in ["balance", "health", "retries", "fastcgi", "alerts"] {
        assert!(refused.contains(&json!({ "required": [key] })), "{key} is refused");
    }
    assert!(!refused.contains(&json!({ "required": ["timeouts"] })), "timeouts is allowed");
    assert!(!refused.contains(&json!({ "required": ["bandwidth"] })), "bandwidth is allowed");
}

#[test]
fn a_random_index_takes_the_place_of_the_named_ones() {
    let load = |block: &str| uniproxy_config::from_yaml(&format!("sites:\n  a.test:\n    files: {{ root: /srv, {block} }}\n"), "t.yaml");
    let config = load("random_index: true").unwrap();
    let files = config.sites[0].routes[0].action.proxy().unwrap().files.clone().unwrap();
    assert!(files.random_index && files.index.is_empty());
    let errors = load("random_index: true, index: a.html").unwrap_err();
    assert!(errors[0].to_string().contains("index и random_index"), "{errors:?}");
}
