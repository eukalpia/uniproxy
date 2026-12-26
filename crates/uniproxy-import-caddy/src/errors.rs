//! `handle_errors`: pages in the place of those that the proxy has for its own errors.
//!
//! UniProxy keeps a page for each code, so the directives are gone through once for every code, with what an
//! error is written in: a text or a file is a page, and what asks somebody else is not.

use std::path::Path;

use uniproxy_import_base::text::quote;

use crate::cel::{Expr, Test};
use crate::flow::{Cx, Item, items};
use crate::matcher::{Named, Part, Set};
use crate::tree::{Spot, Stmt};
use crate::values::{Piece, pieces, short};

/// The errors that the proxy makes, with what they are called.
const CODES: [(u16, &str); 18] = [
    (400, "Bad Request"),
    (401, "Unauthorized"),
    (403, "Forbidden"),
    (404, "Not Found"),
    (405, "Method Not Allowed"),
    (408, "Request Timeout"),
    (410, "Gone"),
    (413, "Request Entity Too Large"),
    (415, "Unsupported Media Type"),
    (416, "Requested Range Not Satisfiable"),
    (421, "Misdirected Request"),
    (429, "Too Many Requests"),
    (431, "Request Header Fields Too Large"),
    (500, "Internal Server Error"),
    (501, "Not Implemented"),
    (502, "Bad Gateway"),
    (503, "Service Unavailable"),
    (504, "Gateway Timeout"),
];

/// The most bytes that a page may have to be kept in the configuration.
const LARGEST: usize = 64 * 1024;

struct Page<'a, 'b> {
    cx: &'a mut Cx<'b>,
    code: u16,
    text: &'static str,
    root: Option<String>,
    path: Option<String>,
    kind: Option<String>,
    headers: Vec<(String, String)>,
}

/// What became of the directives.
enum End {
    /// The value of the page.
    Page(String),
    /// None of them has answered.
    Nothing,
    /// This file is not here.
    Missing(String),
    /// It has been told why there is none.
    Refused,
}

/// The pages of a site, by their codes. `root` is that of the site.
pub fn pages(cx: &mut Cx<'_>, blocks: &[&Stmt], known: &Named, root: Option<&str>) -> Vec<(u16, String)> {
    let mut out: Vec<(u16, String)> = Vec::new();
    // Those for every code come last, wherever they stand.
    let mut blocks: Vec<&Stmt> = blocks.to_vec();
    blocks.sort_by_key(|b| b.args().is_empty());
    let mut taken: Vec<u16> = Vec::new();
    for block in blocks {
        let wanted = block.args();
        let is_wanted = |code: u16| wanted.is_empty() || wanted.iter().any(|w| w.parse() == Ok(code) || w.strip_suffix("xx").is_some_and(|k| k.parse() == Ok(code / 100)));
        for odd in wanted.iter().filter(|w| !matches!(**w, "4xx" | "5xx") && !CODES.iter().any(|(c, _)| w.parse() == Ok(*c))) {
            block.spot.warn(cx.diags, format!("handle_errors {odd}: такой ошибки UniProxy сам не отвечает, или своей страницы у неё нет"));
        }
        let inner = items(cx, block.body(), known, true, 0);
        let mut missing: Vec<String> = Vec::new();
        for (code, text) in CODES.into_iter().filter(|(c, _)| is_wanted(*c)) {
            if taken.contains(&code) {
                continue;
            }
            taken.push(code);
            let mut page = Page { cx, code, text, root: root.map(str::to_owned), path: None, kind: None, headers: Vec::new() };
            match page.run(&inner) {
                End::Page(value) => out.push((code, value)),
                End::Nothing => {}
                End::Missing(file) if missing.contains(&file) => {}
                End::Missing(file) => missing.push(file),
                End::Refused => break,
            }
        }
        // (Caddy, too, has a page of its own for a code without a file.)
        if !missing.is_empty() {
            block.spot.warn(cx.diags, format!("handle_errors: файлы страниц становятся частью конфигурации, а здесь не читаются: {}. Для этих кодов останутся встроенные страницы. Импортируйте там, где лежат файлы, или задайте errors сайта", missing.join(", ")));
        }
    }
    out
}

impl Page<'_, '_> {
    fn run(&mut self, all: &[Item]) -> End {
        let mut handled = false;
        for item in all {
            if item.name == "handle" && handled {
                continue;
            }
            let spot = item.spot().clone();
            let holds = match &item.set {
                None => true,
                Some(set) => match self.holds(set) {
                    Some(holds) => holds,
                    None => {
                        spot.error(self.cx.diags, "handle_errors: переносятся матчеры по {err.status_code}: у UniProxy на код одна страница");
                        return End::Refused;
                    }
                },
            };
            if !holds {
                continue;
            }
            let texts = item.texts();
            match (item.name.as_str(), texts.as_slice()) {
                ("handle" | "route", _) => {
                    handled |= item.name == "handle";
                    match self.run(&item.inner) {
                        End::Nothing => {}
                        end => return end,
                    }
                }
                ("root", [root]) => self.root = Some((*root).to_owned()),
                ("rewrite", [to]) => {
                    let Some(path) = self.filled(to, &spot) else { return End::Refused };
                    self.path = Some(path.split('?').next().unwrap_or_default().to_owned());
                }
                ("header", _) => {
                    let block: Vec<(String, Vec<String>)> = item.stmt.body().iter().map(|s| (s.name().to_owned(), s.args().iter().map(|a| (*a).to_owned()).collect())).collect();
                    let first = texts.split_first().map(|(name, values)| ((*name).to_owned(), values.iter().map(|v| (*v).to_owned()).collect()));
                    for (name, values) in first.into_iter().chain(block) {
                        let name = name.trim_start_matches(['>', '+', '?']).trim_end_matches(':').to_owned();
                        let ([value], false) = (values.as_slice(), name.starts_with('-')) else { continue };
                        let Some(value) = self.filled(value, &spot) else { return End::Refused };
                        if name.eq_ignore_ascii_case("content-type") { self.kind = Some(value) } else { self.headers.push((name, value)) }
                    }
                }
                ("respond", _) => return self.respond(item, &spot),
                ("redir", [to, more @ ..]) => {
                    let code = match more {
                        [] | ["302" | "temporary"] => 302,
                        ["303"] => 303,
                        _ => {
                            spot.error(self.cx.diags, "handle_errors: redir переносится с кодом 302 или 303");
                            return End::Refused;
                        }
                    };
                    let Some(to) = self.filled(to, &spot) else { return End::Refused };
                    return End::Page(format!("{{loc: {}, code: {code}}}", quote(&to)));
                }
                ("file_server", _) => return self.file(&spot),
                ("encode" | "log_skip" | "log_append" | "log_name" | "log_level" | "tracing", _) => {}
                (name, _) => {
                    spot.error(self.cx.diags, format!("handle_errors: {name} не переносится: страница ошибки в UniProxy — текст, файл или перенаправление (errors сайта)"));
                    return End::Refused;
                }
            }
        }
        End::Nothing
    }

    /// The text with the code and its name in it.
    fn filled(&mut self, text: &str, spot: &Spot) -> Option<String> {
        let mut out = String::new();
        for piece in pieces(text) {
            match piece {
                Piece::Text(text) => out.push_str(&text),
                Piece::Placeholder(name) => match short(name).as_str() {
                    "err.status_code" => out.push_str(&self.code.to_string()),
                    "err.status_text" => out.push_str(self.text),
                    "err.message" | "err.id" | "err.trace" => {}
                    other => {
                        spot.error(self.cx.diags, format!("handle_errors: подстановка {{{other}}} не переносится, у страницы один текст на код"));
                        return None;
                    }
                },
            }
        }
        Some(out)
    }

    fn respond(&mut self, item: &Item, spot: &Spot) -> End {
        let texts = item.texts();
        let below = item.stmt.body().iter().find(|s| s.name() == "body").and_then(|s| s.words.get(1)).map(|w| w.text.as_str());
        let is_code = |t: &str| t.len() == 3 && t.bytes().all(|b| b.is_ascii_digit()) || matches!(t, "{err.status_code}" | "{http.error.status_code}");
        let (body, code) = match texts.as_slice() {
            [] => (below.unwrap_or(""), None),
            [one] if is_code(one) => (below.unwrap_or(""), Some(*one)),
            [body] => (*body, None),
            [body, code] => (*body, Some(*code)),
            _ => ("", None),
        };
        if let Some(code) = code.filter(|c| !c.starts_with('{'))
            && code.parse() != Ok(self.code)
        {
            spot.error(self.cx.diags, format!("handle_errors: ответ {code} на ошибку {} не переносится, страница не меняет кода", self.code));
            return End::Refused;
        }
        let Some(body) = self.filled(body, spot) else { return End::Refused };
        let kind = self.kind.clone().unwrap_or_else(|| if crate::json::is_object_or_list(&body) { "application/json".into() } else { "text/plain; charset=utf-8".into() });
        End::Page(self.page(&body, &kind))
    }

    fn page(&self, body: &str, kind: &str) -> String {
        let mut out = format!("{{text: {}, content_type: {}", quote(body), quote(kind));
        if !self.headers.is_empty() {
            let all: Vec<String> = self.headers.iter().map(|(n, v)| format!("{}: {}", quote(n), quote(v))).collect();
            out.push_str(&format!(", headers: {{{}}}", all.join(", ")));
        }
        out.push('}');
        out
    }

    /// A file is a part of the configuration: it is read here.
    fn file(&mut self, spot: &Spot) -> End {
        let (Some(root), Some(path)) = (self.root.clone(), self.path.clone()) else {
            spot.error(self.cx.diags, "handle_errors: file_server переносится после root и rewrite на файл страницы");
            return End::Refused;
        };
        if path.split('/').any(|part| part == "..") {
            spot.error(self.cx.diags, format!("handle_errors: путь {path}"));
            return End::Refused;
        }
        let file = format!("{}/{}", root.trim_end_matches('/'), path.trim_start_matches('/'));
        let text = match self.cx.place.read(Path::new(&file)) {
            Ok(text) if text.len() <= LARGEST => text,
            Ok(_) => {
                spot.warn(self.cx.diags, format!("страница {file} больше {LARGEST} байт и не перенесена: останется встроенная (errors сайта)"));
                return End::Nothing;
            }
            Err(_) => return End::Missing(file),
        };
        let kind = match path.rsplit('.').next() {
            Some("html" | "htm") => "text/html; charset=utf-8",
            Some("json") => "application/json",
            _ => "text/plain; charset=utf-8",
        };
        let kind = self.kind.clone().unwrap_or_else(|| kind.to_owned());
        End::Page(self.page(&text, &kind))
    }

    /// Whether the matcher holds for the code. `None`: that depends on more than the code.
    fn holds(&self, set: &Set) -> Option<bool> {
        set.parts.iter().try_fold(true, |all, part| {
            let one = match part {
                Part::Expression(expr) => self.truth(expr)?,
                Part::Vars(name, values) if name == "{err.status_code}" || name == "{http.error.status_code}" => values.iter().any(|v| v.parse() == Ok(self.code)),
                Part::Not(sets) => !sets.iter().map(|s| self.holds(s)).collect::<Option<Vec<bool>>>()?.contains(&true),
                Part::Path(all) if all.iter().any(|p| p == "*" || p == "/*") => true,
                _ => return None,
            };
            Some(all && one)
        })
    }

    fn truth(&self, expr: &Expr) -> Option<bool> {
        Some(match expr {
            Expr::Known(known) => *known,
            Expr::Not(inner) => !self.truth(inner)?,
            Expr::All(all) => !all.iter().map(|e| self.truth(e)).collect::<Option<Vec<_>>>()?.contains(&false),
            Expr::Any(all) => all.iter().map(|e| self.truth(e)).collect::<Option<Vec<_>>>()?.contains(&true),
            Expr::Compare(name, test) if short(name) == "err.status_code" => match test {
                Test::Is(values) => values.iter().any(|v| v.parse() == Ok(self.code)),
                Test::Order(how, n) => {
                    let code = i64::from(self.code);
                    match *how {
                        "ge" => code >= *n,
                        "gt" => code > *n,
                        "le" => code <= *n,
                        _ => code < *n,
                    }
                }
                _ => return None,
            },
            _ => return None,
        })
    }
}
