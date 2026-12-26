//! Placeholders: `{host}`, `{http.request.header.X-A}`, `{re.name.1}`. Each is a sample of UniProxy.

use crate::cond::{Dep, Deps};
use crate::flow::{Flow, State};
use crate::tree::Spot;
use crate::words::{arg, ident, literal, word};

/// A sample expression, and what it looks at.
#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    pub expr: String,
    pub deps: Deps,
}

impl Sample {
    pub fn new(expr: impl Into<String>, deps: impl IntoIterator<Item = Dep>) -> Sample {
        Sample { expr: expr.into(), deps: deps.into_iter().collect() }
    }

    /// Something that no rule changes.
    fn fixed(expr: impl Into<String>) -> Sample {
        Sample::new(expr, [])
    }

    pub fn var(name: &str) -> Sample {
        Sample::new(format!("var({name})"), [Dep::Var(name.to_owned())])
    }
}

/// A text with its placeholders, as a format of UniProxy.
#[derive(Debug, Clone, PartialEq)]
pub struct Format {
    pub text: String,
    /// The text itself, if there are no placeholders in it.
    pub plain: Option<String>,
    pub deps: Deps,
}

impl Format {
    /// As one word of a rule.
    pub fn word(&self) -> String {
        // The first `if` of a rule begins its condition, in quotes or not.
        match self.text.as_str() {
            text @ ("if" | "unless") => format!("%[str({text})]"),
            text => word(text),
        }
    }

    pub fn of_text(text: &str) -> Format {
        Format { text: literal(text), plain: Some(text.to_owned()), deps: Deps::new() }
    }
}

/// A piece of a text.
pub enum Piece<'a> {
    Text(String),
    /// Without its braces.
    Placeholder(&'a str),
}

/// The text cut at its placeholders. What stands in braces and cannot be one (JSON) is text.
pub fn pieces(text: &str) -> Vec<Piece<'_>> {
    let mut out = Vec::new();
    let mut plain = String::new();
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        if let Some(brace) = rest.strip_prefix('\\').and_then(|r| r.chars().next()).filter(|c| matches!(c, '{' | '}')) {
            plain.push(brace);
            rest = &rest[2..];
            continue;
        }
        if let Some(inner) = rest.strip_prefix('{')
            && let Some(close) = inner.find('}')
            && is_name(&inner[..close])
        {
            if !plain.is_empty() {
                out.push(Piece::Text(std::mem::take(&mut plain)));
            }
            out.push(Piece::Placeholder(&inner[..close]));
            rest = &inner[close + 1..];
            continue;
        }
        plain.push(c);
        rest = &rest[c.len_utf8()..];
    }
    if !plain.is_empty() {
        out.push(Piece::Text(plain));
    }
    out
}

fn is_name(name: &str) -> bool {
    let first = name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, '?' | '%' | '_'));
    first && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '?' | '%' | '/' | '~'))
}

pub fn has_placeholder(text: &str) -> bool {
    pieces(text).iter().any(|p| matches!(p, Piece::Placeholder(_)))
}

/// The short name of a placeholder with the long one that it stands for.
const LONG: [(&str, &str); 26] = [
    ("http.request.host.labels.", "labels."),
    ("http.request.hostport", "hostport"),
    ("http.request.host", "host"),
    ("http.request.port", "port"),
    ("http.request.method", "method"),
    ("http.request.scheme", "scheme"),
    ("http.request.header.", "header."),
    ("http.request.cookie.", "cookie."),
    ("http.request.uri.path.file.", "file."),
    ("http.request.uri.path.file", "file"),
    ("http.request.uri.path.dir", "dir"),
    ("http.request.uri.path.", "path."),
    ("http.request.uri.path", "path"),
    ("http.request.uri.query.", "query."),
    ("http.request.uri.query", "query"),
    ("http.request.uri.prefixed_query", "?query"),
    ("http.request.uri", "uri"),
    ("http.request.remote.host", "remote_host"),
    ("http.request.remote.port", "remote_port"),
    ("http.request.remote", "remote"),
    ("http.request.orig_uri", "orig_uri"),
    ("http.request.local.port", "server_port"),
    ("http.regexp.", "re."),
    ("http.vars.", "vars."),
    ("http.error.", "err."),
    ("http.reverse_proxy.", "rp."),
];

/// The name as this module knows it.
pub fn short(name: &str) -> String {
    for (long, short) in LONG {
        match name.strip_prefix(long) {
            Some("") => return short.to_owned(),
            Some(rest) if long.ends_with('.') => return format!("{short}{rest}"),
            _ => {}
        }
    }
    match name {
        "http.vars.client_ip" | "vars.client_ip" => "client_ip".to_owned(),
        "http.reverse_proxy.upstream.hostport" => "upstream_hostport".to_owned(),
        name => name.to_owned(),
    }
}

const HOST: &str = "req.hdr(host),host_only";

fn host() -> Dep {
    Dep::Header("host".into())
}

impl Flow<'_, '_> {
    /// The sample of a placeholder of a request. An error is what to say of one that has none.
    pub fn sample(&mut self, st: &mut State, name: &str) -> Result<Sample, String> {
        let name = short(name);
        if name == "client_ip" {
            return Ok(Sample::fixed("src"));
        }
        if let Some(var) = self.mapped.get(&name) {
            return Ok(Sample::var(var));
        }
        let header = |name: &str| Dep::Header(name.to_ascii_lowercase());
        Ok(match name.split_once('.').map_or((name.as_str(), ""), |(a, b)| (a, b)) {
            ("host", "") => Sample::new(HOST, [host()]),
            ("hostport", "") => Sample::new("req.hdr(host)", [host()]),
            ("port", "") => Sample::new("req.hdr(host),port_only", [host()]),
            ("labels", n) => {
                let n: i64 = n.parse().ok().filter(|n| (0..100).contains(n)).ok_or("неверный номер метки")?;
                Sample::new(format!("{HOST},field({},.)", -(n + 1)), [host()])
            }
            ("method", "") => Sample::new("method", [Dep::Method]),
            ("scheme", "") => Sample::fixed("ssl_fc,iif(https,http)"),
            ("uri", "") => Sample::new("pathq", [Dep::Path, Dep::Query]),
            ("path", "") => Sample::new("path", [Dep::Path]),
            ("path", n) if n.parse::<usize>().is_ok_and(|n| n < 100) => Sample::new(format!("path,field({},/)", n.parse::<usize>().unwrap_or(0) + 2), [Dep::Path]),
            ("file", "") => Sample::new("path,field(-1,/)", [Dep::Path]),
            ("dir", "") => Sample::new("path,regsub(\"/+[^/]*$\",/)", [Dep::Path]),
            ("query" | "%query", "") => Sample::new("query", [Dep::Query]),
            ("?query", "") => Sample::new("query(with_qm)", [Dep::Query]),
            ("query", param) => Sample::new(format!("url_param({}),url_dec", arg(param)), [Dep::Query]),
            ("header", field) if !field.is_empty() => Sample::new(format!("req.fhdr({})", arg(field)), [header(field)]),
            ("cookie", cookie) if !cookie.is_empty() => Sample::new(format!("req.cook({})", arg(cookie)), [header("cookie")]),
            // The connection itself; behind trusted proxies `src` is who they say.
            ("remote_host", "") => Sample::fixed(if self.cx.options.trusted.is_empty() { "src" } else { "fc_src" }),
            ("remote_port", "") => Sample::fixed(if self.cx.options.trusted.is_empty() { "src_port" } else { "fc_src_port" }),
            ("server_port", "") => Sample::fixed("dst_port"),
            ("orig_uri", part @ ("" | "path" | "query")) => {
                self.site.wants_original = true;
                match part {
                    "path" => Sample::fixed("var(txn.orig_uri),field(1,?)"),
                    "query" => Sample::fixed("var(txn.orig_uri),field(2,?)"),
                    _ => Sample::fixed("var(txn.orig_uri)"),
                }
            }
            ("orig_path", "") => return self.sample(st, "orig_uri.path"),
            ("orig_query", "") => return self.sample(st, "orig_uri.query"),
            ("vars", var) if !var.is_empty() => Sample::var(&format!("txn.v_{}", ident(var))),
            ("re", _) => return self.capture(st, &name["re.".len().min(name.len())..]),
            ("env", var) if !var.is_empty() => Sample::fixed(format!("env({})", arg(var))),
            ("system", "hostname") => Sample::fixed("hostname"),
            ("time", "now.unix") => Sample::fixed("date"),
            ("http", "request.uuid") => {
                self.site.unique_id = true;
                Sample::fixed("unique-id")
            }
            ("http", "auth.user.id") => Sample::new("http_auth_user", [header("authorization")]),
            ("tls_client_subject", "") | ("http", "request.tls.client.subject") => Sample::fixed("ssl_c_s_dn(,0,rfc2253)"),
            ("tls_client_issuer", "") | ("http", "request.tls.client.issuer") => Sample::fixed("ssl_c_i_dn(,0,rfc2253)"),
            ("tls_client_fingerprint", "") | ("http", "request.tls.client.fingerprint") => Sample::fixed("ssl_c_der,sha2(256),hex,lower"),
            ("http", "request.tls.server_name") => Sample::fixed("ssl_fc_sni"),
            _ => return Err(format!("подстановка {{{name}}} не переносится")),
        })
    }

    /// The text with its placeholders as samples. `None`: an error has been told of.
    pub fn format(&mut self, st: &mut State, text: &str, spot: &Spot) -> Option<Format> {
        let mut out = Format { text: String::new(), plain: None, deps: Deps::new() };
        let mut plain = Some(String::new());
        for piece in pieces(text) {
            let name = match piece {
                Piece::Text(text) => {
                    out.text.push_str(&literal(&text));
                    plain.iter_mut().for_each(|p| p.push_str(&text));
                    continue;
                }
                Piece::Placeholder(name) => name,
            };
            plain = None;
            // Two samples in one.
            let names: &[&str] = if short(name) == "remote" { &["remote_host", ":", "remote_port"] } else { &[name] };
            for name in names {
                if *name == ":" {
                    out.text.push(':');
                    continue;
                }
                match self.sample(st, name) {
                    Ok(sample) => {
                        let sample = self.inline(st, sample, spot);
                        out.text.push_str(&format!("%[{}]", sample.expr));
                        out.deps.extend(sample.deps);
                    }
                    Err(why) => {
                        spot.error(self.cx.diags, why);
                        return None;
                    }
                }
            }
        }
        out.plain = plain;
        Some(out)
    }

    /// A sample that can stand in `%[...]`, which ends with the first bracket: one that has a bracket of its own
    /// is kept in a variable first.
    fn inline(&mut self, st: &mut State, sample: Sample, spot: &Spot) -> Sample {
        if !sample.expr.contains(']') {
            return sample;
        }
        let var = self.new_var("s");
        self.rule(st, format!("set-var({var}) {}", word(&sample.expr)), crate::cond::Cond::always(), [Dep::Var(var.clone())], spot);
        Sample::var(&var)
    }

    /// A format for the time of the response, when the request has been changed for the server: what it takes
    /// from the request is kept in a variable now.
    pub fn format_for_later(&mut self, st: &mut State, text: &str, spot: &Spot) -> Option<Format> {
        let format = self.format(st, text, spot)?;
        if format.deps.iter().all(|dep| matches!(dep, Dep::Var(_))) {
            return Some(format);
        }
        let var = self.new_var("s");
        self.rule(st, format!("set-var-fmt({var}) {}", format.word()), crate::cond::Cond::always(), [Dep::Var(var.clone())], spot);
        Some(Format { text: format!("%[var({var})]"), plain: None, deps: [Dep::Var(var)].into() })
    }

    /// `{re.name.1}`, `{re.1}`: a group of the expression that has matched.
    fn capture(&mut self, st: &mut State, name: &str) -> Result<Sample, String> {
        let (of, group) = name.rsplit_once('.').unwrap_or(("", name));
        let found = st.regexps.iter().rev().find(|r| of.is_empty() || r.name.as_deref() == Some(of)).cloned();
        let Some(re) = found else {
            return Err(format!("{{re.{name}}}: перед этой строкой нет регулярного выражения{}", if of.is_empty() { String::new() } else { format!(" с именем {of}") }));
        };
        let number = group.parse::<usize>().ok().or_else(|| group_number(&re.text, group)).filter(|n| *n < 100);
        let Some(number) = number else { return Err(format!("{{re.{name}}}: в выражении нет группы {group}")) };
        // The match may be in the middle of the text.
        let around = format!("(?s)^.*?(?:{}).*$", re.text);
        Ok(Sample { expr: format!("{},regsub({},{})", re.sample.expr, arg(&around), arg(&format!("\\{number}"))), deps: re.sample.deps })
    }
}

/// The number of the group `name` of an expression.
fn group_number(re: &str, name: &str) -> Option<usize> {
    let re = regex::Regex::new(re).ok()?;
    re.capture_names().position(|n| n == Some(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_names_are_short_ones() {
        for (long, name) in [
            ("http.request.uri.path", "path"),
            ("http.request.uri.path.0", "path.0"),
            ("http.request.uri.path.file.base", "file.base"),
            ("http.request.header.X-A", "header.X-A"),
            ("http.regexp.a.1", "re.a.1"),
            ("http.request.host.labels.1", "labels.1"),
            ("http.request.remote.host", "remote_host"),
            ("http.request.uuid", "http.request.uuid"),
            ("host", "host"),
        ] {
            assert_eq!(short(long), name);
        }
    }

    #[test]
    fn braces_of_json_are_no_placeholders() {
        assert!(!has_placeholder(r#"{"a": {"b": 1}}"#));
        assert!(!has_placeholder("\\{host\\}"));
        assert!(has_placeholder("a{host}b"));
        assert_eq!(pieces("a{host}b{ x }").len(), 3);
    }
}
