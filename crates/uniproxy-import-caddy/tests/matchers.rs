//! Matchers in all of their forms.

use crate::support::*;

/// Whether the lines `@m ...` match each request: a target and its fields.
fn check(matcher: &str, yes: &[(&str, &str)], no: &[(&str, &str)]) {
    let p = Proxy::of(&site(&format!("{matcher}\n\trespond @m yes\n\trespond no")));
    for (all, want) in [(yes, "yes"), (no, "no")] {
        for (line, fields) in all {
            assert_eq!(p.ask(line, fields).body, want, "{matcher}: {line} {fields}\n{}", p.yaml);
        }
    }
}

#[test]
fn paths() {
    check("\t@m path /a", &[("GET /a", ""), ("GET /A?x", ""), ("GET //a", ""), ("GET /%61", "")], &[("GET /a/", ""), ("GET /ab", ""), ("GET /", "")]);
    check("\t@m path /a/*", &[("GET /a/", ""), ("GET /a/b/c", ""), ("GET /A/b", ""), ("GET /%61/b", ""), ("GET //a//b", "")], &[("GET /a", ""), ("GET /ab", "")]);
    check("\t@m path /a*", &[("GET /a", ""), ("GET /ab/c", "")], &[("GET /b/a", "")]);
    check("\t@m path *.php *.PHTML", &[("GET /x/y.php", ""), ("GET /y.phtml", ""), ("GET /Y.PHP", "")], &[("GET /y.php/", ""), ("GET /y.phpx", "")]);
    check("\t@m path */admin/*", &[("GET /x/admin/y", ""), ("GET /admin/", "")], &[("GET /administrator", "")]);
    check("\t@m path /a/*/c", &[("GET /a/b/c", "")], &[("GET /a/b/b/c", ""), ("GET /a/b/cc", "")]);
    check("\t@m path /a /b/* *.js", &[("GET /a", ""), ("GET /b/x", ""), ("GET /x.js", "")], &[("GET /b", ""), ("GET /x.jsx", "")]);
    check("\t@m {\n\t\tpath /a\n\t\tpath /b\n\t}", &[("GET /a", ""), ("GET /b", "")], &[("GET /c", "")]);
    check("\t@m path /a+b(c).d", &[("GET /a+b(c).d", "")], &[("GET /aab(c)xd", "")]);
}

#[test]
fn expressions_on_paths_and_what_they_have_caught() {
    check("\t@m path_regexp ^/v(\\d+)/", &[("GET /v12/x", "")], &[("GET /V12/x", ""), ("GET /vx/", "")]);
    let p = Proxy::of(&site("\t@u path_regexp u ^/user/([a-z]+)/(?P<what>[^/]+)$\n\tredir @u /u/{re.u.1}?w={re.u.what}&all={re.1} 301\n\t@h header_regexp ua User-Agent \"(curl|wget)/([0-9]+)\"\n\trespond @h \"{re.ua.1} of {re.ua.2}\"\n\trespond none"));
    assert_eq!(p.get("/user/ann/photo").header("location").as_deref(), Some("/u/ann?w=photo&all=ann"));
    assert_eq!(p.ask("GET /", "User-Agent: x curl/8.1 y\r\n").body, "curl of 8");
    assert_eq!(p.get("/").body, "none");
    refused(&site("\trespond {re.none.1}"), 2, "нет регулярного выражения");
}

#[test]
fn methods_and_headers() {
    check("\t@m method get POST", &[("GET /", ""), ("POST /", "")], &[("PUT /", "")]);
    check("\t@m header X-A", &[("GET /", "X-A: 1\r\n")], &[("GET /", "")]);
    check("\t@m header !X-A", &[("GET /", "")], &[("GET /", "X-A: 1\r\n")]);
    check("\t@m header X-A one", &[("GET /", "X-A: one\r\n"), ("GET /", "X-A: two\r\nX-A: one\r\n")], &[("GET /", "X-A: one, two\r\n"), ("GET /", "")]);
    check("\t@m header X-A *b*", &[("GET /", "X-A: abc\r\n")], &[("GET /", "X-A: ac\r\n")]);
    check("\t@m header X-A a*", &[("GET /", "X-A: abc\r\n")], &[("GET /", "X-A: bac\r\n")]);
    // Values of one field are alternatives, fields are all wanted.
    check("\t@m {\n\t\theader X-A 1\n\t\theader X-A 2\n\t\theader X-B *\n\t}", &[("GET /", "X-A: 2\r\nX-B: x\r\n")], &[("GET /", "X-A: 2\r\n"), ("GET /", "X-A: 3\r\nX-B: x\r\n")]);
}

#[test]
fn websockets_as_everybody_asks_for_them() {
    let (a, b) = (server("a", "200 OK", ""), server("b", "200 OK", ""));
    let p = Proxy::of(&site(&format!("\t@ws {{\n\t\theader Connection *Upgrade*\n\t\theader Upgrade websocket\n\t}}\n\treverse_proxy @ws {a}\n\treverse_proxy {b}")));
    let r = p.ask("GET /", "Upgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n");
    assert_eq!(r.by(), "a", "{}\n{}", r.head, p.yaml);
    assert_eq!(p.get("/").by(), "b");
}

#[test]
fn queries() {
    check("\t@m query a=1 b=*", &[("GET /?a=1&b=", ""), ("GET /?b=2&a=1", "")], &[("GET /?a=1", ""), ("GET /?a=2&b=1", "")]);
    check("\t@m query a=1 a=x%20y", &[("GET /?a=1", "")], &[("GET /?a=3", "")]);
    check("\t@m query \"\"", &[("GET /", "")], &[("GET /?a", "")]);
    check("\t@m not query sig=*", &[("GET /", ""), ("GET /?sign=1", "")], &[("GET /?sig=1", "")]);
}

#[test]
fn hosts_and_addresses() {
    check("\t@m host b.test *.c.test", &[("GET /", "Host: B.test:80\r\n"), ("GET /", "Host: x.c.test\r\n")], &[("GET /", ""), ("GET /", "Host: x.y.c.test\r\n"), ("GET /", "Host: c.test\r\n")]);
    check("\t@m remote_ip 127.0.0.0/8", &[("GET /", "")], &[]);
    check("\t@m remote_ip 10.1.2.3/8 ::1", &[], &[("GET /", "")]);
    check("\t@m client_ip private_ranges", &[("GET /", "X-Forwarded-For: 8.8.8.8\r\n")], &[]);
    refused(&site("\t@m remote_ip here\n\trespond @m a"), 2, "не адрес");
}

#[test]
fn who_the_client_is_behind_a_trusted_proxy() {
    let src = "{\n\tservers {\n\t\ttrusted_proxies static 127.0.0.1/32\n\t\tclient_ip_headers CF-Connecting-IP X-Forwarded-For\n\t}\n}\n:80 {\n\t@c client_ip 8.8.8.8\n\t@r remote_ip 127.0.0.1\n\trespond @c \"client {client_ip} {remote_host}\"\n\trespond @r remote\n}\n";
    let p = Proxy::of(src);
    assert_eq!(p.ask("GET /", "X-Forwarded-For: 8.8.8.8\r\n").body, "client 8.8.8.8 127.0.0.1");
    assert_eq!(p.ask("GET /", "CF-Connecting-IP: 8.8.8.8\r\nX-Forwarded-For: 9.9.9.9\r\n").body, "client 8.8.8.8 127.0.0.1");
    assert_eq!(p.ask("GET /", "X-Forwarded-For: 8.8.4.4\r\n").body, "remote");
    // The trust of one proxy does not reach the matchers of others.
    refused(&site("\t@c client_ip 8.8.8.8\n\trespond @c yes\n\treverse_proxy a:1 {\n\t\ttrusted_proxies private_ranges\n\t}"), 2, "client_ip вместе с trusted_proxies");
    warned(&site("\treverse_proxy a:1 {\n\t\ttrusted_proxies private_ranges\n\t}"), 3, "один на все сайты");
    // Without trust nobody can say who they are.
    let p = Proxy::of(&site("\t@c client_ip 8.8.8.8\n\trespond @c yes\n\trespond no"));
    assert_eq!(p.ask("GET /", "X-Forwarded-For: 8.8.8.8\r\nCF-Connecting-IP: 8.8.8.8\r\n").body, "no");
}

#[test]
fn negations_and_their_blocks() {
    check("\t@m not path /a /b/*", &[("GET /c", "")], &[("GET /a", ""), ("GET /b/x", "")]);
    // A block is one condition: not (path and method).
    check("\t@m not {\n\t\tpath /a\n\t\tmethod POST\n\t}", &[("GET /a", ""), ("POST /b", "")], &[("POST /a", "")]);
    check("\t@m {\n\t\tnot path /a\n\t\tnot method POST\n\t}", &[("GET /b", "")], &[("GET /a", ""), ("POST /b", "")]);
}

#[test]
fn simple_expressions() {
    check("\t@m expression {method} == 'GET' && !{path}.startsWith('/a')", &[("GET /b", "")], &[("GET /a", ""), ("POST /b", "")]);
    check("\t@m `path('/a/*') || {header.X-A}.contains(\"b\")`", &[("GET /a/x", ""), ("GET /", "X-A: abc\r\n")], &[("GET /", "")]);
    check("\t@m `{query.n} in ['1', '2'] && {host} != 'b.test'`", &[("GET /?n=2", "")], &[("GET /?n=3", ""), ("GET /?n=1", "Host: b.test\r\n")]);
    refused(&site("\t@m expression size({path}) > 3\n\trespond @m a"), 2, "expression");
}

#[test]
fn variables_of_the_site() {
    check("\tvars x {header.X-A}\n\tvars /v/* x special\n\t@m vars x special other", &[("GET /v/1", ""), ("GET /", "X-A: other\r\n")], &[("GET /", "")]);
    check("\t@m vars {method} PUT", &[("PUT /", "")], &[("GET /", "")]);
    check("\t@m vars_regexp {header.X-A} ^[a-c]+$", &[("GET /", "X-A: abc\r\n")], &[("GET /", "X-A: abd\r\n")]);
}

#[test]
fn protocols() {
    check("\t@m protocol http", &[("GET /", "")], &[]);
    check("\t@m protocol https", &[], &[("GET /", "")]);
    check("\t@m protocol http/1.1", &[("GET /", "")], &[]);
    check("\t@m protocol http/2+", &[], &[("GET /", "")]);
    check("\t@m protocol grpc", &[("POST /", "Content-Type: application/grpc+proto\r\nContent-Length: 0\r\n")], &[("GET /", "")]);
}

#[test]
fn what_is_no_matcher() {
    refused(&site("\trespond @none a"), 2, "@none не определён");
    refused(&site("\t@m nothing x\n\trespond @m a"), 2, "nothing");
    refused(&site("\t@m path /a\n\t@m path /b\n\trespond @m a"), 3, "уже есть");
    refused(&site("\t@m\n\trespond @m a"), 2, "пуст");
    refused(&site("\t@m path {vars.x}/a\n\trespond @m a"), 2, "подстановка");
    refused(&site("\t@m path /a%2Fb\n\trespond @m a"), 2, "раскодированный");
    refused(&site("\t@m file /maintenance\n\trespond @m closed 503"), 2, "матчер file");
}

/// A block that protects something holds for every spelling of its path.
#[test]
fn no_spelling_gets_around_a_block() {
    let a = server("a", "200 OK", "");
    let p = Proxy::of(&site(&format!("\t@admin path /admin /admin/*\n\trespond @admin 403\n\treverse_proxy {a}")));
    for path in ["/admin", "/admin/x", "/ADMIN/x", "//admin/x", "/%61dmin/x", "/admin%2Fx", "/x/../admin/x", "/./admin/x", "/admin//x", "/Admin/%zz", "/admin/%", "/%41DMIN"] {
        let r = p.get(path);
        assert!(matches!(r.status, 400 | 403), "{path}: {} {}", r.status, r.body);
    }
    assert_eq!(p.get("/administrator").by(), "a");
}
