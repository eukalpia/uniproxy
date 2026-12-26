//! `h1-case-adjust` and `h1-case-adjust-file` of the global section: how header names are written for
//! peers over HTTP/1 that care. `option h1-case-adjust-bogus-client|server` turns them on.

use super::Ctx;
use crate::lexer::Word;

/// The names as they are to be written.
#[derive(Debug, Clone, Default)]
pub struct H1Case {
    lines: Vec<String>,
    /// Of the last `h1-case-adjust-file`.
    file: Vec<String>,
}

impl H1Case {
    pub fn names(&self) -> Vec<String> {
        let mut out = self.lines.clone();
        out.extend(self.file.iter().filter(|n| !self.lines.iter().any(|l| l.eq_ignore_ascii_case(n))).cloned());
        out
    }
}

/// `<from> <to>`: `from` in lower case, `to` the same but for the case.
fn pair(from: &str, to: &str) -> Result<String, String> {
    let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    if from.is_empty() || !from.bytes().all(token) {
        return Err(format!("\"{from}\" не имя заголовка"));
    }
    if from.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(format!("\"{from}\" должно быть в нижнем регистре"));
    }
    if !from.eq_ignore_ascii_case(to) {
        return Err(format!("\"{from}\" и \"{to}\" должны отличаться только регистром"));
    }
    Ok(to.to_string())
}

/// Handles the two words of the global section. `false`: not one of them.
pub(crate) fn global(kw: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) -> bool {
    match (kw, args) {
        ("h1-case-adjust", [from, to]) => match pair(&from.text, &to.text) {
            Ok(to) if cx.h1_case.lines.iter().any(|n| n.eq_ignore_ascii_case(&to)) => cx.diags.error(line, format!("h1-case-adjust: {} уже задан", from.text)),
            Ok(to) => cx.h1_case.lines.push(to),
            Err(why) => cx.diags.error(line, format!("h1-case-adjust: {why}")),
        },
        ("h1-case-adjust-file", [path]) => match file(&path.text, cx) {
            Ok(names) => cx.h1_case.file = names,
            Err(why) => cx.diags.error(line, format!("h1-case-adjust-file {}: {why}", path.text)),
        },
        ("h1-case-adjust" | "h1-case-adjust-file", _) => cx.diags.error(line, format!("{kw}: нужно h1-case-adjust FROM TO или h1-case-adjust-file FILE")),
        _ => return false,
    }
    true
}

/// Two names a line; empty lines and lines that begin with `#` say nothing.
fn file(path: &str, cx: &Ctx<'_>) -> Result<Vec<String>, String> {
    let full = cx.base_dir.map_or_else(|| path.into(), |dir| dir.join(path));
    let text = crate::read_file::text(&full).map_err(|e| e.to_string())?;
    let mut out: Vec<String> = Vec::new();
    for (at, line) in text.lines().enumerate() {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            [] => {}
            [first, ..] if first.starts_with('#') => {}
            [from, to] => {
                let to = pair(from, to).map_err(|why| format!("строка {}: {why}", at + 1))?;
                if out.iter().any(|n| n.eq_ignore_ascii_case(&to)) {
                    return Err(format!("строка {}: {from} уже задан", at + 1));
                }
                out.push(to);
            }
            _ => return Err(format!("строка {}: нужно два имени", at + 1)),
        }
    }
    Ok(out)
}
