//! The order in which Caddy runs directives, against running servers: a translation in the order of the file
//! would answer each of these requests otherwise.

use crate::support::*;

#[test]
fn directives_run_in_the_order_of_caddy_and_not_in_that_of_the_file() {
    let a = server("a", "200 OK", "");
    // Written the other way round: `reverse_proxy` runs last, `redir` before `rewrite`, `rewrite` before `respond`.
    let p = Proxy::of(&site(&format!(
        "\treverse_proxy {a}\n\trespond /health 200 {{\n\t\tbody fine\n\t}}\n\trewrite /old /health\n\tredir /old2 /new 301\n\trequest_header X-Way done"
    )));
    assert_eq!(p.get("/x").by(), "a");
    assert_eq!(p.get("/x").got("x-way").as_deref(), Some("done"));
    assert_eq!((p.get("/health").status, p.get("/health").body.as_str()), (200, "fine"));
    // The rewritten path is what `respond` sees.
    assert_eq!(p.get("/old").body, "fine");
    let r = p.get("/old2");
    assert_eq!((r.status, r.header("location").as_deref()), (301, Some("/new")));
}

#[test]
fn a_redirect_comes_before_a_rewrite_of_the_same_path() {
    let p = Proxy::of(&site("\trewrite /a /b\n\tredir /b /never\n\trespond /b rewritten\n\trespond other"));
    // `redir` has been passed when the path becomes /b.
    assert_eq!(p.get("/a").body, "rewritten");
    assert_eq!(p.get("/b").status, 302);
}

#[test]
fn of_two_blocks_the_one_with_the_longer_path_comes_first() {
    let (a, b, c) = (server("a", "200 OK", ""), server("b", "200 OK", ""), server("c", "200 OK", ""));
    let p = Proxy::of(&site(&format!("\treverse_proxy {a}\n\treverse_proxy /api/* {b}\n\treverse_proxy /api/v2/* {c}")));
    assert_eq!(p.get("/").by(), "a");
    assert_eq!(p.get("/api/x").by(), "b");
    assert_eq!(p.get("/api/v2/x").by(), "c");
    // `/api/*` is what is below, and not the path itself.
    assert_eq!(p.get("/api").by(), "a");
}

#[test]
fn a_handle_without_a_matcher_is_the_last_one_wherever_it_stands() {
    let p = Proxy::of(&site("\thandle {\n\t\trespond rest\n\t}\n\thandle /a/* {\n\t\trespond a\n\t}\n\thandle_path /a/b/* {\n\t\trespond {uri}\n\t}"));
    assert_eq!(p.get("/").body, "rest");
    assert_eq!(p.get("/a/x").body, "a");
    assert_eq!(p.get("/a/b/c?d=1").body, "/c?d=1");
}

#[test]
fn one_handle_shuts_the_others_out_and_a_route_does_not() {
    let a = server("a", "200 OK", "");
    // The path of the second block is what the first one makes of it.
    let of = |kind: &str| site(&format!("\t{kind} /one/* {{\n\t\trewrite /two/x\n\t\trequest_header X-One yes\n\t}}\n\t{kind} /two/* {{\n\t\trequest_header X-Two yes\n\t}}\n\treverse_proxy {a}"));
    let r = Proxy::of(&of("handle")).get("/one/1");
    assert_eq!((r.target(), r.got("x-one").as_deref(), r.got("x-two")), ("/two/x", Some("yes"), None));
    let r = Proxy::of(&of("route")).get("/one/1");
    assert_eq!((r.target(), r.got("x-one").as_deref(), r.got("x-two").as_deref()), ("/two/x", Some("yes"), Some("yes")));
}

#[test]
fn a_route_keeps_the_order_that_is_written() {
    // Sorted, `redir` would come first, and the rewritten path would never be asked for.
    let p = Proxy::of(&site("\troute {\n\t\trewrite /a /b\n\t\tredir /b /c\n\t\trespond end\n\t}"));
    assert_eq!(p.get("/a").header("location").as_deref(), Some("/c"));
    assert_eq!(p.get("/x").body, "end");
}

#[test]
fn matchers_inside_of_a_handle_path_see_the_path_without_its_prefix() {
    let (a, b) = (server("a", "200 OK", ""), server("b", "200 OK", ""));
    let p = Proxy::of(&site(&format!("\thandle_path /api/* {{\n\t\t@v2 path /v2/*\n\t\treverse_proxy @v2 {b}\n\t\treverse_proxy {a}\n\t}}\n\thandle /v2/* {{\n\t\trespond outside\n\t}}\n\thandle {{\n\t\trespond rest\n\t}}")));
    let r = p.get("/api/v2/x?q=1");
    assert_eq!((r.by(), r.target()), ("b", "/v2/x?q=1"));
    let r = p.get("/api/v1/x");
    assert_eq!((r.by(), r.target()), ("a", "/v1/x"));
    // What the block has made of the path does not lead to another block.
    assert_eq!(p.get("/v2/x").body, "outside");
    assert_eq!(p.get("/v3").body, "rest");
}

#[test]
fn a_block_that_ends_without_an_answer_goes_on_behind_it() {
    let a = server("a", "200 OK", "");
    let p = Proxy::of(&site(&format!("\thandle /a/* {{\n\t\trequest_header X-A 1\n\t}}\n\thandle /b/* {{\n\t\trequest_header X-B 1\n\t\trespond /b/stop stopped\n\t}}\n\treverse_proxy {a}")));
    assert_eq!(p.get("/a/x").got("x-a").as_deref(), Some("1"));
    let r = p.get("/b/x");
    assert_eq!((r.got("x-a"), r.got("x-b").as_deref()), (None, Some("1")));
    assert_eq!(p.get("/b/stop").body, "stopped");
    assert_eq!(p.get("/c").got("x-a"), None);
}

#[test]
fn of_several_rewrites_only_the_first_that_matches_is_done() {
    let a = server("a", "200 OK", "");
    let p = Proxy::of(&site(&format!("\trewrite /docs/* /docs/index.html\n\trewrite /docs/json/* /docs/json/index.html\n\treverse_proxy {a}")));
    assert_eq!(p.get("/docs/json/x").target(), "/docs/json/index.html");
    assert_eq!(p.get("/docs/x").target(), "/docs/index.html");
    assert_eq!(p.get("/x").target(), "/x");
}

#[test]
fn the_order_can_be_changed() {
    let src = |order: &str| format!("{{\n{order}\n}}\n:80 {{\n\trespond /a respond\n\tredir /a /b\n}}\n");
    assert_eq!(Proxy::of(&src("\torder respond before redir")).get("/a").body, "respond");
    assert_eq!(Proxy::of(&src("\torder redir last")).get("/a").body, "respond");
    assert_eq!(Proxy::of(&src("\tadmin off")).get("/a").status, 302);
    refused("{\n\torder nothing before redir\n}\n:80 {\n\tnothing\n}\n", 5, "не переносится");
}

#[test]
fn the_same_site_without_an_answer_gives_an_empty_one() {
    let p = Proxy::of(&site("\trespond /a a"));
    let r = p.get("/b");
    assert_eq!((r.status, r.body.as_str()), (200, ""));
}
