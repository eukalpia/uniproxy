//! The PARAMS of a request: client headers, the CGI variables of chapter 10.2 and set-param.
use crate::common::{Req, get};

fn params_of(req: &Req) -> Vec<(Vec<u8>, Vec<u8>)> {
    req.params().expect("request should be sendable")
}

#[test]
fn the_cgi_variables_of_a_php_request_are_all_there() {
    let mut r = Req::get("/blog/post.php/extra?x=1&y=2");
    r.path = b"/blog/post.php/extra".to_vec();
    r.split = Some((0..14, Some(14..20)));
    r.tls = true;
    r.content_length = 42;
    r.remote_user = Some(b"alice".to_vec());
    r.headers = vec![(b"Host".to_vec(), b"example.com".to_vec()), (b"Content-Type".to_vec(), b"text/plain".to_vec())];
    let p = params_of(&r);
    let v = |n: &str| get(&p, n).map(|x| String::from_utf8_lossy(x).into_owned());
    assert_eq!(v("GATEWAY_INTERFACE").as_deref(), Some("CGI/1.1"));
    assert_eq!(v("DOCUMENT_ROOT").as_deref(), Some("/var/www/app"));
    assert_eq!(v("SCRIPT_NAME").as_deref(), Some("/blog/post.php"));
    assert_eq!(v("PATH_INFO").as_deref(), Some("/extra"));
    assert_eq!(v("PATH_TRANSLATED").as_deref(), Some("/var/www/app/extra"));
    assert_eq!(v("SCRIPT_FILENAME").as_deref(), Some("/var/www/app/blog/post.php"));
    assert_eq!(v("REQUEST_URI").as_deref(), Some("/blog/post.php/extra?x=1&y=2"));
    assert_eq!(v("REQUEST_METHOD").as_deref(), Some("GET"));
    assert_eq!(v("QUERY_STRING").as_deref(), Some("x=1&y=2"));
    assert_eq!(v("SERVER_NAME").as_deref(), Some("example.com"));
    assert_eq!(v("SERVER_PORT").as_deref(), Some("443"));
    assert_eq!(v("SERVER_PROTOCOL").as_deref(), Some("HTTP/1.1"));
    assert_eq!(v("REMOTE_ADDR").as_deref(), Some("203.0.113.7"));
    assert_eq!(v("REMOTE_PORT").as_deref(), Some("51234"));
    assert_eq!(v("CONTENT_LENGTH").as_deref(), Some("42"));
    assert_eq!(v("CONTENT_TYPE").as_deref(), Some("text/plain"));
    assert_eq!(v("HTTPS").as_deref(), Some("on"));
    assert_eq!(v("REMOTE_USER").as_deref(), Some("alice"));
    assert_eq!(v("AUTH_TYPE").as_deref(), Some("Basic"));
    assert_eq!(v("SERVER_SOFTWARE").as_deref(), Some("UniProxy"));
    assert_eq!(v("HTTP_HOST").as_deref(), Some("example.com"));
}

#[test]
fn without_a_split_the_whole_path_is_the_script_and_there_is_no_path_info() {
    let p = params_of(&Req::get("/index.php?q"));
    assert_eq!(get(&p, "SCRIPT_NAME"), Some(&b"/index.php"[..]));
    assert_eq!(get(&p, "PATH_INFO"), None);
    assert_eq!(get(&p, "PATH_TRANSLATED"), None);
    assert_eq!(get(&p, "QUERY_STRING"), Some(&b"q"[..]));
    assert_eq!(get(&p, "HTTPS"), None, "no TLS, no HTTPS");
    assert_eq!(get(&p, "REMOTE_USER"), None, "no authenticated user");
    assert_eq!(get(&p, "AUTH_TYPE"), None);
}

#[test]
fn a_path_ending_in_a_slash_gets_the_index_appended() {
    let p = params_of(&Req::get("/shop/"));
    assert_eq!(get(&p, "SCRIPT_NAME"), Some(&b"/shop/index.php"[..]));
    assert_eq!(get(&p, "SCRIPT_FILENAME"), Some(&b"/var/www/app/shop/index.php"[..]));
    let mut r = Req::get("/shop/");
    r.index = Vec::new();
    assert_eq!(get(&params_of(&r), "SCRIPT_NAME"), Some(&b"/shop/"[..]));
}

#[test]
fn an_empty_query_is_not_sent() {
    assert_eq!(get(&params_of(&Req::get("/a?")), "QUERY_STRING"), None);
}

#[test]
fn the_host_header_is_server_name_and_without_it_the_server_address_is() {
    let name = |host: Option<&str>| {
        let mut r = Req::get("/a");
        r.headers = host.iter().map(|h| (b"Host".to_vec(), h.as_bytes().to_vec())).collect();
        get(&params_of(&r), "SERVER_NAME").map(|v| String::from_utf8_lossy(v).into_owned())
    };
    assert_eq!(name(None).as_deref(), Some("192.0.2.1"));
    assert_eq!(name(Some("a.test:8080")).as_deref(), Some("a.test"));
    assert_eq!(name(Some("[2001:db8::1]:443")).as_deref(), Some("[2001:db8::1]"));
    assert_eq!(name(Some("[2001:db8::1]")).as_deref(), Some("[2001:db8::1]"));
}

#[test]
fn hop_by_hop_headers_and_credentials_are_not_passed() {
    let r = Req::get("/a")
        .header("Authorization", "Basic c2VjcmV0")
        .header("Keep-Alive", "5")
        .header("Upgrade", "h2c")
        .header("TE", "trailers")
        .header("X-Visible", "yes");
    let p = params_of(&r);
    assert_eq!(get(&p, "HTTP_AUTHORIZATION"), None);
    assert_eq!(get(&p, "HTTP_KEEP_ALIVE"), None);
    assert_eq!(get(&p, "HTTP_UPGRADE"), None);
    assert_eq!(get(&p, "HTTP_TE"), None);
    assert_eq!(get(&p, "HTTP_X_VISIBLE"), Some(&b"yes"[..]));
}

#[test]
fn pass_header_brings_back_a_hidden_header() {
    let mut r = Req::get("/a").header("Authorization", "Basic x");
    r.pass = vec![b"authorization".to_vec()];
    assert_eq!(get(&params_of(&r), "HTTP_AUTHORIZATION"), Some(&b"Basic x"[..]));
}

#[test]
fn content_length_comes_from_the_body_and_is_not_passed_twice() {
    let mut r = Req::get("/a").header("Content-Length", "999");
    r.content_length = 3;
    let p = params_of(&r);
    assert_eq!(get(&p, "CONTENT_LENGTH"), Some(&b"3"[..]));
    assert_eq!(get(&p, "HTTP_CONTENT_LENGTH"), None);
}

#[test]
fn set_param_replaces_a_variable_and_an_empty_one_is_ignored() {
    let mut r = Req::get("/a");
    r.extra = vec![
        (b"DOCUMENT_ROOT".to_vec(), b"/srv/other".to_vec()),
        (b"REDIRECT_STATUS".to_vec(), b"200".to_vec()),
        (b"HTTPS".to_vec(), Vec::new()),
    ];
    r.tls = true;
    let p = params_of(&r);
    assert_eq!(get(&p, "DOCUMENT_ROOT"), Some(&b"/srv/other"[..]));
    assert_eq!(get(&p, "SCRIPT_FILENAME"), Some(&b"/srv/other/a"[..]), "derived from the replacement");
    assert_eq!(get(&p, "REDIRECT_STATUS"), Some(&b"200"[..]));
    assert_eq!(get(&p, "HTTPS"), Some(&b"on"[..]), "an empty set-param does not replace");
}

#[test]
fn set_param_on_script_name_takes_the_path_info_with_it() {
    let mut r = Req::get("/a/b.php/x");
    r.split = Some((0..6, Some(6..8)));
    r.extra = vec![(b"SCRIPT_NAME".to_vec(), b"/fixed.php".to_vec())];
    let p = params_of(&r);
    assert_eq!(get(&p, "SCRIPT_NAME"), Some(&b"/fixed.php"[..]));
    assert_eq!(get(&p, "SCRIPT_FILENAME"), Some(&b"/var/www/app/fixed.php"[..]));
    assert_eq!(get(&p, "PATH_INFO"), None, "as HAProxy: not taken from the regex");
}

#[test]
fn a_set_param_replaces_a_client_header_of_the_same_name() {
    let mut r = Req::get("/a").header("X-Forwarded-Proto", "http");
    r.extra = vec![(b"HTTP_X_FORWARDED_PROTO".to_vec(), b"https".to_vec())];
    let p = params_of(&r);
    assert_eq!(get(&p, "HTTP_X_FORWARDED_PROTO"), Some(&b"https"[..]));
}

#[test]
fn httpoxy_proxy_header_is_never_passed_even_when_asked_for() {
    let mut r = Req::get("/a").header("Proxy", "http://attacker.example:3128");
    r.pass = vec![b"Proxy".to_vec()];
    let p = params_of(&r);
    assert!(p.iter().all(|(n, _)| n != b"HTTP_PROXY"), "{p:?}");
    let spelled = Req::get("/a").header("PROXY", "x");
    assert!(params_of(&spelled).iter().all(|(n, _)| n != b"HTTP_PROXY"));
    let underscores = Req::get("/a").header("Pro_xy", "x");
    assert_eq!(get(&params_of(&underscores), "HTTP_PRO_XY"), Some(&b"x"[..]), "a different header");
}

#[test]
fn names_that_map_to_one_fastcgi_name_are_joined_not_split() {
    let r = Req::get("/a").header("X-Foo", "one").header("X_Foo", "two").header("x-foo", "three");
    let p = params_of(&r);
    assert_eq!(get(&p, "HTTP_X_FOO"), Some(&b"one, two, three"[..]));
}

/// A comma would be a part of the value before it, and that cookie would be another one.
#[test]
fn the_pieces_of_a_cookie_make_one() {
    let r = Req::get("/a").header("cookie", "a=1").header("Cookie", "sid=x; b=2").header("Cookies", "no");
    assert_eq!(get(&params_of(&r), "HTTP_COOKIE"), Some(&b"a=1; sid=x; b=2"[..]));
}

#[test]
fn a_client_header_cannot_take_a_cgi_variable_name() {
    let r = Req::get("/a").header("Script-Name", "/evil").header("Server-Software", "x");
    let p = params_of(&r);
    assert_eq!(get(&p, "SCRIPT_NAME"), Some(&b"/a"[..]));
    assert_eq!(get(&p, "SERVER_SOFTWARE"), Some(&b"UniProxy"[..]));
    assert_eq!(get(&p, "HTTP_SCRIPT_NAME"), Some(&b"/evil"[..]), "it is only an HTTP_ name");
}

#[test]
fn a_bad_path_or_split_or_field_is_refused_and_nothing_is_left_behind() {
    let mut out = b"keep".to_vec();
    let mut r = Req::get("/a");
    r.split = Some((0..9, None));
    assert_eq!(r.write_into(&mut out), Err(uniproxy_fcgi::FcgiError::BadSplit));
    assert_eq!(out, b"keep");
    let bad_path = Req { path: b"/a/../b".to_vec(), ..Req::get("/a") };
    assert_eq!(bad_path.write_into(&mut out), Err(uniproxy_fcgi::FcgiError::BadPath));
    let nul = Req::get("/a").header("X", "a\0b");
    assert_eq!(nul.write_into(&mut out), Err(uniproxy_fcgi::FcgiError::BadField));
    assert_eq!(out, b"keep");
}

#[test]
fn a_long_header_value_is_split_over_records_and_still_reads_back() {
    let big = "v".repeat(100_000);
    let r = Req::get("/a").header("X-Big", &big);
    let mut out = Vec::new();
    r.write_into(&mut out).unwrap();
    let p = crate::common::params_of(&out);
    assert_eq!(get(&p, "HTTP_X_BIG").map(|v| v.len()), Some(100_000));
}

#[test]
fn content_length_with_underscore_is_not_passed_as_http_header() {
    let mut r = Req::get("/a").header("Content_Length", "999");
    r.content_length = 3;
    let p = params_of(&r);
    assert_eq!(get(&p, "CONTENT_LENGTH"), Some(&b"3"[..]));
    assert_eq!(get(&p, "HTTP_CONTENT_LENGTH"), None);
}

#[test]
fn script_name_and_path_info_overrides_and_splits_must_start_with_slash_and_avoid_traversal() {
    let mut out = Vec::new();
    for (param, bad) in [
        (&b"SCRIPT_NAME"[..], &b"relative.php"[..]),
        (b"SCRIPT_NAME", b"/../etc/passwd"),
        (b"PATH_INFO", b"relative"),
        (b"PATH_INFO", b"/a/../b"),
    ] {
        let mut r = Req::get("/a");
        r.extra = vec![(param.to_vec(), bad.to_vec())];
        assert_eq!(r.write_into(&mut out), Err(uniproxy_fcgi::FcgiError::BadPath), "{param:?}={bad:?}");
    }
    let mut bad_script_split = Req::get("/app/index.php/extra");
    bad_script_split.path = b"/app/index.php/extra".to_vec();
    bad_script_split.split = Some((1..14, None));
    assert_eq!(bad_script_split.write_into(&mut out), Err(uniproxy_fcgi::FcgiError::BadSplit));

    let mut bad_info_split = Req::get("/app/index.php/extra");
    bad_info_split.path = b"/app/index.php/extra".to_vec();
    bad_info_split.split = Some((0..14, Some(15..20)));
    assert_eq!(bad_info_split.write_into(&mut out), Err(uniproxy_fcgi::FcgiError::BadSplit));
}
