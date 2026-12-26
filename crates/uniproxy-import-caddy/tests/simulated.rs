//! Sites of chance: a small Caddy, which walks the directives of a site as Caddy does, says what each request gets,
//! and the imported configuration has to answer the same over real sockets.

use std::fmt::Write;
use std::sync::OnceLock;

use proptest::prelude::*;

use crate::support::*;

/// A matcher.
#[derive(Debug, Clone)]
enum M {
    All,
    /// Written in the line itself.
    Path(&'static str),
    NotPath(&'static str),
    Method(&'static str),
    /// The trail that `request_header` has left holds this digit.
    Trail(u8),
}

#[derive(Debug, Clone)]
enum D {
    Handle(M, Vec<D>),
    HandlePath(&'static str, Vec<D>),
    Route(M, Vec<D>),
    Rewrite(M, &'static str),
    Strip(M, &'static str),
    /// Adds a digit to the trail.
    Mark(M, u8),
    Method(M, &'static str),
    /// Writes a field of the answer; `true`: over the finished one.
    Head(M, bool, u8),
    Respond(M, u8),
    Redir(M, u8),
    Proxy(M),
}

const PATHS: [&str; 6] = ["/a", "/a/*", "/a/b*", "/b*", "*c", "/d"];
const TARGETS: [&str; 5] = ["/a", "/a/b", "/b/c", "/d", "/e"];

fn matcher() -> impl Strategy<Value = M> {
    prop_oneof![
        3 => Just(M::All),
        4 => proptest::sample::select(&PATHS[..]).prop_map(M::Path),
        1 => proptest::sample::select(&PATHS[..]).prop_map(M::NotPath),
        1 => proptest::sample::select(&["GET", "POST"][..]).prop_map(M::Method),
        2 => (0..4u8).prop_map(M::Trail),
    ]
}

fn directive() -> impl Strategy<Value = D> {
    let leaf = prop_oneof![
        2 => (matcher(), proptest::sample::select(&TARGETS[..])).prop_map(|(m, p)| D::Rewrite(m, p)),
        1 => (matcher(), proptest::sample::select(&["/a", "/a/b", "/b"][..])).prop_map(|(m, p)| D::Strip(m, p)),
        3 => (matcher(), 0..4u8).prop_map(|(m, n)| D::Mark(m, n)),
        1 => (matcher(), proptest::sample::select(&["GET", "PUT"][..])).prop_map(|(m, v)| D::Method(m, v)),
        2 => (matcher(), any::<bool>(), 0..9u8).prop_map(|(m, d, n)| D::Head(m, d, n)),
        3 => (matcher(), 0..9u8).prop_map(|(m, n)| D::Respond(m, n)),
        1 => (matcher(), 0..9u8).prop_map(|(m, n)| D::Redir(m, n)),
        3 => matcher().prop_map(D::Proxy),
    ];
    leaf.prop_recursive(3, 24, 5, |inner| {
        let block = proptest::collection::vec(inner, 0..5);
        prop_oneof![
            4 => (matcher(), block.clone()).prop_map(|(m, all)| D::Handle(m, all)),
            2 => (proptest::sample::select(&["/a/*", "/b/*", "/a/b*"][..]), block.clone()).prop_map(|(p, all)| D::HandlePath(p, all)),
            2 => (matcher(), block).prop_map(|(m, all)| D::Route(m, all)),
        ]
    })
}

impl M {
    /// Defines what cannot stand in the line, and gives the word for the line.
    fn write(&self, defined: &mut String, count: &mut usize) -> String {
        let text = match self {
            M::All => return String::new(),
            M::Path(p) if p.starts_with('/') => return format!(" {p}"),
            M::Path(p) => format!("path {p}"),
            M::NotPath(p) => format!("not path {p}"),
            M::Method(m) => format!("method {m}"),
            M::Trail(n) => format!("header X-Trail *{n}*"),
        };
        *count += 1;
        let _ = writeln!(defined, "@m{count} {text}");
        format!(" @m{count}")
    }

    fn holds(&self, r: &Request) -> bool {
        match self {
            M::All => true,
            M::Path(p) => path_matches(p, &r.path),
            M::NotPath(p) => !path_matches(p, &r.path),
            M::Method(m) => r.method == *m,
            M::Trail(n) => r.trail.contains(&n.to_string()),
        }
    }

    /// Its only path, by which Caddy sorts.
    fn path(&self) -> Option<&str> {
        if let M::Path(p) = self { Some(p) } else { None }
    }
}

fn path_matches(pattern: &str, path: &str) -> bool {
    match (pattern.strip_prefix('*'), pattern.strip_suffix('*')) {
        (Some(end), _) => path.ends_with(end),
        (_, Some(begin)) => path.starts_with(begin),
        _ => path == pattern,
    }
}

impl D {
    fn matcher(&self) -> M {
        match self {
            D::Handle(m, _) | D::Route(m, _) | D::Rewrite(m, _) | D::Strip(m, _) | D::Mark(m, _) | D::Method(m, _) | D::Head(m, _, _) | D::Respond(m, _) | D::Redir(m, _) | D::Proxy(m) => m.clone(),
            D::HandlePath(p, _) => M::Path(p),
        }
    }

    /// Its place in the order of Caddy.
    fn place(&self) -> u8 {
        match self {
            D::Head(..) => 0,
            D::Redir(..) => 1,
            D::Method(..) => 2,
            D::Rewrite(..) => 3,
            D::Strip(..) => 4,
            D::Mark(..) => 5,
            D::Handle(..) | D::HandlePath(..) => 6,
            D::Route(..) => 7,
            D::Respond(..) => 8,
            D::Proxy(..) => 9,
        }
    }

    fn write(&self, out: &mut String, defined: &mut String, count: &mut usize, to: &str) {
        let m = self.matcher().write(defined, count);
        let _ = match self {
            D::Handle(_, all) | D::Route(_, all) => {
                let _ = writeln!(out, "{}{m} {{", if matches!(self, D::Handle(..)) { "handle" } else { "route" });
                all.iter().for_each(|d| d.write(out, defined, count, to));
                writeln!(out, "}}")
            }
            D::HandlePath(_, all) => {
                let _ = writeln!(out, "handle_path{m} {{");
                all.iter().for_each(|d| d.write(out, defined, count, to));
                writeln!(out, "}}")
            }
            D::Rewrite(_, p) => writeln!(out, "rewrite{} {p}", if m.is_empty() { " *" } else { &m }),
            D::Strip(_, p) => writeln!(out, "uri{m} strip_prefix {p}"),
            D::Mark(_, n) => writeln!(out, "request_header{m} X-Trail \"{{header.X-Trail}}{n}\""),
            D::Method(_, v) => writeln!(out, "method{m} {v}"),
            D::Head(_, deferred, n) => writeln!(out, "header{m} {}X-R {n}", if *deferred { ">" } else { "" }),
            D::Respond(_, n) => writeln!(out, "respond{m} \"{n} {{method}} {{path}} {{header.X-Trail}}\""),
            D::Redir(_, n) => writeln!(out, "redir{} /to{n}", if m.is_empty() { " *" } else { &m }),
            D::Proxy(_) => writeln!(out, "reverse_proxy{m} {to}"),
        };
    }
}

#[derive(Debug, Clone)]
struct Request {
    method: String,
    path: String,
    /// Begins with an `x`, so that it is never empty.
    trail: String,
    at_once: Option<u8>,
    /// The first of them has the last word.
    deferred: Option<u8>,
}

/// What a client sees: the status, who has answered and what they saw, and the field.
#[derive(Debug, PartialEq)]
struct Seen {
    status: u16,
    text: String,
    field: Vec<String>,
}

/// Runs a list of handlers. `None`: nobody has answered, and what follows the list goes on.
fn run(all: &[D], sorted: bool, r: &mut Request) -> Option<(u16, String)> {
    let mut list: Vec<&D> = all.iter().collect();
    if sorted {
        list.sort_by_key(|d| d.place());
        // Those of one name by the length of their paths, as an insertion.
        for i in 1..list.len() {
            let mut j = i;
            while j > 0 && list[j].place() == list[j - 1].place() && comes_first(&list[j].matcher(), &list[j - 1].matcher()) {
                list.swap(j, j - 1);
                j -= 1;
            }
        }
    }
    let (mut handled, mut rewritten) = (false, false);
    for d in list {
        let is_handle = matches!(d, D::Handle(..) | D::HandlePath(..));
        if is_handle && handled || matches!(d, D::Rewrite(..)) && rewritten || !d.matcher().holds(r) {
            continue;
        }
        handled |= is_handle;
        match d {
            D::Handle(_, inner) => {
                if let Some(end) = run(inner, true, r) {
                    return Some(end);
                }
            }
            D::Route(_, inner) => {
                if let Some(end) = run(inner, false, r) {
                    return Some(end);
                }
            }
            D::HandlePath(p, inner) => {
                strip(r, p.trim_end_matches('*'));
                if let Some(end) = run(inner, true, r) {
                    return Some(end);
                }
            }
            D::Rewrite(_, p) => {
                rewritten = true;
                r.path = (*p).to_owned();
            }
            D::Strip(_, p) => strip(r, p),
            D::Mark(_, n) => r.trail.push_str(&n.to_string()),
            D::Method(_, v) => r.method = (*v).to_owned(),
            D::Head(_, false, n) => r.at_once = Some(*n),
            D::Head(_, true, n) => _ = r.deferred.get_or_insert(*n),
            D::Respond(_, n) => return Some((200, format!("{n} {} {} {}", r.method, r.path, r.trail))),
            D::Redir(_, n) => return Some((302, format!("/to{n}"))),
            D::Proxy(_) => return Some((200, format!("server {} {} {}", r.method, r.path, r.trail))),
        }
    }
    None
}

fn comes_first(a: &M, b: &M) -> bool {
    match (a.path(), b.path()) {
        (Some(a), Some(b)) => {
            let (x, y) = (a.trim_end_matches('*'), b.trim_end_matches('*'));
            match x == y {
                true => a.len() < b.len(),
                false if x.len() == y.len() => x < y,
                false => x.len() > y.len(),
            }
        }
        _ => !matches!(a, M::All) && matches!(b, M::All),
    }
}

fn strip(r: &mut Request, prefix: &str) {
    if let Some(rest) = r.path.strip_prefix(prefix.trim_end_matches('/')) {
        r.path = format!("/{}", rest.trim_start_matches('/'));
    }
}

fn expected(all: &[D], method: &str, path: &str) -> Seen {
    let mut r = Request { method: method.into(), path: path.into(), trail: "x".into(), at_once: None, deferred: None };
    let (status, text) = run(all, true, &mut r).unwrap_or((200, String::new()));
    Seen { status, text, field: r.deferred.or(r.at_once).map(|n| n.to_string()).into_iter().collect() }
}

fn seen(p: &Proxy, method: &str, path: &str) -> Seen {
    let a = p.ask(&format!("{method} {path}"), "X-Trail: x\r\nContent-Length: 0\r\n");
    let text = match a.status {
        302 => a.header("location").unwrap_or_default(),
        _ if a.by() == "server" => {
            let line = a.body.lines().nth(1).unwrap_or("").to_owned();
            format!("server {} {}", line.trim_end_matches(" HTTP/1.1"), a.got("x-trail").unwrap_or_default())
        }
        _ => a.body.clone(),
    };
    Seen { status: a.status, text, field: a.all("x-r") }
}

fn site_of(all: &[D]) -> String {
    static SERVER: OnceLock<std::net::SocketAddr> = OnceLock::new();
    let to = SERVER.get_or_init(|| server("server", "200 OK", "")).to_string();
    let (mut body, mut defined, mut count) = (String::new(), String::new(), 0);
    all.iter().for_each(|d| d.write(&mut body, &mut defined, &mut count, &to));
    site(&format!("{defined}{body}"))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 150, max_shrink_iters: 400, ..ProptestConfig::default() })]

    #[test]
    fn every_request_gets_what_caddy_would_give(all in proptest::collection::vec(directive(), 1..7)) {
        let src = site_of(&all);
        let c = conv(&src);
        // (It may say that it cannot, which is no wrong answer.)
        prop_assume!(c.yaml.is_some());
        let p = Proxy::of(&src);
        for method in ["GET", "POST"] {
            for path in ["/a", "/a/", "/a/b", "/a/b/c", "/b", "/b/x", "/d", "/e", "/"] {
                let (want, got) = (expected(&all, method, path), seen(&p, method, path));
                prop_assert_eq!(&got, &want, "{} {}\n{}\n{}", method, path, src, p.yaml);
            }
        }
    }
}
