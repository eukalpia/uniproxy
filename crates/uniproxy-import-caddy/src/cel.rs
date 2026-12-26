//! The simple part of CEL, in which `expression` is written: comparisons of placeholders with constants, the
//! matchers as functions, `&&`, `||`, `!` and parentheses.

use crate::matcher::{Looked, Part};

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    /// `true` or `false`.
    Known(bool),
    Part(Box<Part>),
    /// A placeholder, without its braces, and what it is compared with.
    Compare(String, Test),
    Not(Box<Expr>),
    All(Vec<Expr>),
    Any(Vec<Expr>),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Test {
    /// Equal to one of them.
    Is(Vec<String>),
    /// `ge`, `gt`, `le` or `lt`.
    Order(&'static str, i64),
    Begins(String),
    Ends(String),
    Contains(String),
    Matches(String),
}

const DEEPEST: usize = 32;

pub fn parse(text: &str) -> Result<Expr, String> {
    let tokens = tokens(text)?;
    let mut parser = Parser { tokens: &tokens, at: 0, depth: 0 };
    let expr = parser.any()?;
    match parser.tokens.get(parser.at) {
        None => Ok(expr),
        Some(left) => Err(format!("непонятно продолжение {left:?}")),
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Placeholder(String),
    Text(String),
    Number(i64),
    Name(String),
    Sign(&'static str),
}

const SIGNS: [&str; 18] = ["&&", "||", "==", "!=", ">=", "<=", ">", "<", "!", "(", ")", "[", "]", "{", "}", ",", ".", ":"];

fn tokens(text: &str) -> Result<Vec<Tok>, String> {
    let mut out = Vec::new();
    let mut rest = text.trim_start();
    while let Some(c) = rest.chars().next() {
        // (A map of a matcher begins with a quote after its brace.)
        if let Some(inner) = rest.strip_prefix('{')
            && let Some((name, after)) = inner.split_once('}')
            && is_placeholder(name)
        {
            out.push(Tok::Placeholder(name.to_owned()));
            rest = after.trim_start();
            continue;
        }
        let (raw, quoted) = match rest.strip_prefix('r') {
            Some(q) if q.starts_with(['"', '\'']) => (true, q),
            _ => (false, rest),
        };
        if let Some(quote) = quoted.chars().next().filter(|c| matches!(c, '"' | '\'')) {
            let (value, after) = string(&quoted[1..], quote, raw)?;
            out.push(Tok::Text(value));
            rest = after.trim_start();
            continue;
        }
        if c.is_ascii_digit() || c == '-' {
            let end = rest[1..].find(|c: char| !c.is_ascii_digit()).map_or(rest.len(), |i| i + 1);
            out.push(Tok::Number(rest[..end].parse().map_err(|_| format!("число \"{}\"", &rest[..end]))?));
            rest = rest[end..].trim_start();
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(rest.len());
            out.push(Tok::Name(rest[..end].to_owned()));
            rest = rest[end..].trim_start();
            continue;
        }
        let Some(sign) = SIGNS.iter().find(|s| rest.starts_with(**s)) else {
            return Err(format!("знак \"{c}\""));
        };
        out.push(Tok::Sign(sign));
        rest = rest[sign.len()..].trim_start();
    }
    Ok(out)
}

fn is_placeholder(name: &str) -> bool {
    !name.is_empty() && !name.contains(['"', '\'', ':', ' ', '{'])
}

fn string(text: &str, quote: char, raw: bool) -> Result<(String, &str), String> {
    let mut out = String::new();
    let mut chars = text.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            c if c == quote => return Ok((out, &text[i + c.len_utf8()..])),
            '\\' if !raw => match chars.next() {
                Some((_, 'n')) => out.push('\n'),
                Some((_, 't')) => out.push('\t'),
                Some((_, c @ ('\\' | '"' | '\''))) => out.push(c),
                _ => return Err("неизвестная последовательность с \\".into()),
            },
            c => out.push(c),
        }
    }
    Err("строка не закрыта".into())
}

struct Parser<'a> {
    tokens: &'a [Tok],
    at: usize,
    depth: usize,
}

impl Parser<'_> {
    fn sign(&mut self, sign: &str) -> bool {
        let found = matches!(self.tokens.get(self.at), Some(Tok::Sign(s)) if *s == sign);
        self.at += usize::from(found);
        found
    }

    fn need(&mut self, sign: &str) -> Result<(), String> {
        if self.sign(sign) { Ok(()) } else { Err(format!("нужно \"{sign}\"")) }
    }

    fn next(&mut self) -> Result<Tok, String> {
        let token = self.tokens.get(self.at).cloned().ok_or("выражение обрывается")?;
        self.at += 1;
        Ok(token)
    }

    fn any(&mut self) -> Result<Expr, String> {
        self.depth += 1;
        if self.depth > DEEPEST {
            return Err(format!("вложенность больше {DEEPEST}"));
        }
        let mut all = vec![self.all()?];
        while self.sign("||") {
            all.push(self.all()?);
        }
        self.depth -= 1;
        Ok(if all.len() == 1 { all.remove(0) } else { Expr::Any(all) })
    }

    fn all(&mut self) -> Result<Expr, String> {
        let mut all = vec![self.one()?];
        while self.sign("&&") {
            all.push(self.one()?);
        }
        Ok(if all.len() == 1 { all.remove(0) } else { Expr::All(all) })
    }

    fn one(&mut self) -> Result<Expr, String> {
        let mut negated = false;
        while self.sign("!") {
            negated = !negated;
        }
        let expr = if self.sign("(") {
            let inner = self.any()?;
            self.need(")")?;
            inner
        } else {
            match self.next()? {
                Tok::Placeholder(name) => self.compared(name)?,
                Tok::Name(name) if name == "true" || name == "false" => Expr::Known(name == "true"),
                Tok::Name(name) => self.call(&name)?,
                other => return Err(format!("непонятно {other:?}")),
            }
        };
        Ok(if negated { Expr::Not(Box::new(expr)) } else { expr })
    }

    fn compared(&mut self, name: String) -> Result<Expr, String> {
        if self.sign(".") {
            let Tok::Name(method) = self.next()? else { return Err("после точки нужен метод".into()) };
            self.need("(")?;
            let Tok::Text(value) = self.next()? else { return Err(format!("{method}: нужна строка")) };
            self.need(")")?;
            let test = match method.as_str() {
                "startsWith" => Test::Begins(value),
                "endsWith" => Test::Ends(value),
                "contains" => Test::Contains(value),
                "matches" => Test::Matches(value),
                other => return Err(format!("метод {other}")),
            };
            return Ok(Expr::Compare(name, test));
        }
        if matches!(self.tokens.get(self.at), Some(Tok::Name(n)) if n == "in") {
            self.at += 1;
            self.need("[")?;
            let mut values = Vec::new();
            while !self.sign("]") {
                values.push(self.constant()?);
                if !self.sign(",") {
                    self.need("]")?;
                    break;
                }
            }
            return Ok(Expr::Compare(name, Test::Is(values)));
        }
        let Tok::Sign(sign) = self.next()? else { return Err("после подстановки нужно сравнение".into()) };
        let order = match sign {
            "==" => return Ok(Expr::Compare(name, Test::Is(vec![self.constant()?]))),
            "!=" => return Ok(Expr::Not(Box::new(Expr::Compare(name, Test::Is(vec![self.constant()?]))))),
            ">=" => "ge",
            ">" => "gt",
            "<=" => "le",
            "<" => "lt",
            other => return Err(format!("сравнение {other}")),
        };
        match self.next()? {
            Tok::Number(n) => Ok(Expr::Compare(name, Test::Order(order, n))),
            _ => Err("больше и меньше бывают только числа".into()),
        }
    }

    fn constant(&mut self) -> Result<String, String> {
        match self.next()? {
            Tok::Text(text) => Ok(text),
            Tok::Number(n) => Ok(n.to_string()),
            Tok::Name(name) if name == "true" || name == "false" => Ok(name),
            _ => Err("сравнивать можно только с постоянной".into()),
        }
    }

    /// A matcher as a function: `path('/a*')`, `header({'X-A': 'b'})`.
    fn call(&mut self, name: &str) -> Result<Expr, String> {
        self.need("(")?;
        let mut texts = Vec::new();
        let mut pairs = Vec::new();
        while !self.sign(")") {
            if self.sign("{") {
                while !self.sign("}") {
                    let key = self.constant()?;
                    self.need(":")?;
                    let values = if self.sign("[") {
                        let mut values = Vec::new();
                        while !self.sign("]") {
                            values.push(self.constant()?);
                            self.sign(",");
                        }
                        values
                    } else {
                        vec![self.constant()?]
                    };
                    pairs.push((key, values));
                    self.sign(",");
                }
            } else {
                texts.push(self.constant()?);
            }
            if !self.sign(",") {
                self.need(")")?;
                break;
            }
        }
        let one = |part| Ok(Expr::Part(Box::new(part)));
        match (name, texts.as_slice()) {
            ("path", [_, ..]) => one(Part::Path(texts)),
            ("host", [_, ..]) => one(Part::Host(texts)),
            ("method", [_, ..]) => one(Part::Method(texts)),
            ("remote_ip", [_, ..]) => one(Part::RemoteIp(texts)),
            ("client_ip", [_, ..]) => one(Part::ClientIp(texts)),
            ("protocol", [_]) => one(Part::Protocol(texts.remove(0).to_ascii_lowercase())),
            ("path_regexp", [re]) => one(Part::Regexp(None, Looked::Path, re.clone())),
            ("path_regexp", [name, re]) => one(Part::Regexp(Some(name.clone()), Looked::Path, re.clone())),
            ("header_regexp", [field, re]) => one(Part::Regexp(None, Looked::Header(field.clone()), re.clone())),
            ("header_regexp", [name, field, re]) => one(Part::Regexp(Some(name.clone()), Looked::Header(field.clone()), re.clone())),
            ("header" | "query", []) if !pairs.is_empty() => Ok(Expr::All(
                pairs
                    .into_iter()
                    .map(|(key, values)| Expr::Part(Box::new(if name == "header" { Part::Header(key, Some(values)) } else { Part::Query(key, values) })))
                    .collect(),
            )),
            _ => Err(format!("функция {name}()")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_people_write() {
        let is = |name: &str, value: &str| Expr::Compare(name.into(), Test::Is(vec![value.into()]));
        assert_eq!(parse("{method} == 'GET'").unwrap(), is("method", "GET"));
        assert_eq!(parse("{err.status_code} in [404, 410]").unwrap(), Expr::Compare("err.status_code".into(), Test::Is(vec!["404".into(), "410".into()])));
        assert_eq!(parse("{path}.startsWith(\"/a\") && !({method} != \"GET\" || path('/b*', '/c'))").unwrap(), Expr::All(vec![
            Expr::Compare("path".into(), Test::Begins("/a".into())),
            Expr::Not(Box::new(Expr::Any(vec![
                Expr::Not(Box::new(is("method", "GET"))),
                Expr::Part(Box::new(Part::Path(vec!["/b*".into(), "/c".into()]))),
            ]))),
        ]));
        assert_eq!(parse("header({'X-A': 'b', 'X-C': ['d', 'e']})").unwrap(), Expr::All(vec![
            Expr::Part(Box::new(Part::Header("X-A".into(), Some(vec!["b".into()])))),
            Expr::Part(Box::new(Part::Header("X-C".into(), Some(vec!["d".into(), "e".into()])))),
        ]));
        assert_eq!(parse(r"path_regexp(r'^/\d+$')").unwrap(), Expr::Part(Box::new(Part::Regexp(None, Looked::Path, r"^/\d+$".into()))));
    }

    #[test]
    fn what_is_more_than_that_is_refused() {
        for text in ["", "{a}", "{a} ==", "{a} == {b}", "size({a}) > 3", "({a} == 'b'", "{a} == 'b' {c}", "'a' == {a}", "{a} > 'b'", "{a} + 1 == 2", &"(".repeat(100)] {
            assert!(parse(text).is_err(), "{text}");
        }
    }
}
