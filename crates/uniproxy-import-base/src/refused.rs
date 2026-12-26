//! Words that go over as they are, and that UniProxy does not take: a name, a log target, a condition. It
//! names a place of the output, and whoever runs the import needs the line of the source with that word.
//! Each keyword could look at its words itself; what one of them forgets is found here.

use uniproxy_config::ConfigError;

/// A line of the source.
#[derive(Debug, Clone, Default)]
pub struct Line<'a> {
    pub line: usize,
    pub words: Vec<&'a str>,
    /// What stands from each word to the end of the line, as it is written. May be empty.
    pub tails: Vec<&'a str>,
    /// The line begins with a value, and not with a keyword.
    pub no_keyword: bool,
}

/// So many of the errors are looked up: the first ones are read.
const MOST: usize = 50;

/// The errors with the lines that their words are in; 0 where there is none. `None`: not one of the words is
/// in the file, and the output is wrong by itself.
pub fn by_lines(errors: &[ConfigError], yaml: &str, source: &[Line<'_>]) -> Option<Vec<(usize, String)>> {
    // What is left out because of an error is missing elsewhere, which tells nobody anything.
    let follows = |e: &&ConfigError| ["нет маршрута", "нет секции", "не объявлен", "неизвестный SPOE-движок"].iter().any(|text| e.message.contains(text));
    let (after, first): (Vec<&ConfigError>, Vec<&ConfigError>) = errors.iter().partition(follows);
    let lines: Vec<&str> = yaml.lines().collect();
    let line_of = |e: &ConfigError| {
        let value = value_at(lines.get(e.line.checked_sub(1)?)?, e.col).filter(|_| !is_ours(&e.message))?;
        lines_with(&value, source)
    };
    let told: Vec<(usize, String)> = if first.is_empty() { after } else { first }
        .into_iter()
        .take(MOST)
        .map(|e| {
            let (line, others) = line_of(e).unwrap_or_default();
            let hint = e.hint.as_ref().map(|h| format!(" — {h}")).unwrap_or_default();
            let also = if others.is_empty() { String::new() } else { format!(" (то же слово есть в строках: {})", others.join(", ")) };
            (line, format!("UniProxy этого не принимает: {}{hint}{also}", e.message))
        })
        .collect();
    told.iter().any(|(line, _)| *line > 0).then_some(told)
}

/// A mistake of the output itself: how it is written, or two things in it that must not be the same.
fn is_ours(message: &str) -> bool {
    ["синтаксическая ошибка", "дублирующийся ключ", "неизвестный ключ"].iter().any(|begin| message.starts_with(begin)) || message.contains("уже ")
}

/// The text in quotes at this column of a line of the output: every text of the source stands in them.
fn value_at(line: &str, col: usize) -> Option<String> {
    let mut chars = line.chars().skip(col.checked_sub(1)?);
    if chars.next()? != '"' {
        return None;
    }
    let mut out = String::new();
    loop {
        match chars.next()? {
            '"' => return Some(out),
            '\\' => out.push(match chars.next()? {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'u' => char::from_u32(chars.by_ref().take(4).try_fold(0, |n, c| Some(n * 16 + c.to_digit(16)?))?)?,
                c => c,
            }),
            c => out.push(c),
        }
    }
}

/// The first line that has `value`, and the others.
fn lines_with(value: &str, source: &[Line<'_>]) -> Option<(usize, Vec<String>)> {
    let is_it = |text: &str| text.eq_ignore_ascii_case(value);
    let whole = |l: &&Line<'_>| {
        l.words.iter().any(|w| is_it(w)) || l.tails.iter().any(|t| is_it(t)) || (1..l.words.len()).any(|from| is_it(&l.words[from..].join(" ")))
    };
    let mut found: Vec<usize> = source.iter().filter(whole).map(|l| l.line).collect();
    if found.is_empty() {
        // A part of a word (`a,b`), or a text made of one (`/base/a`): the longest that there is.
        let small = value.to_ascii_lowercase();
        let common = |word: &str| {
            let word = word.to_ascii_lowercase();
            match (word.contains(&small), small.contains(&word)) {
                (true, _) if !small.is_empty() => small.len(),
                (_, true) => word.len(),
                _ => 0,
            }
        };
        let of = |l: &Line<'_>| {
            let values = &l.words[usize::from(!l.no_keyword).min(l.words.len())..];
            (values.iter().map(|w| common(w)).max().unwrap_or(0), l.line)
        };
        let all: Vec<(usize, usize)> = source.iter().map(of).collect();
        let most = all.iter().map(|(n, _)| *n).max().filter(|n| *n > 0)?;
        found = all.into_iter().filter(|(n, _)| *n == most).map(|(_, line)| line).collect();
    }
    found.sort_unstable();
    found.dedup();
    let (first, others) = found.split_first()?;
    Some((*first, others.iter().take(5).map(usize::to_string).collect()))
}

#[cfg(test)]
mod tests {
    use super::value_at;
    use crate::text::quote;

    #[test]
    fn a_value_is_read_as_it_was_written() {
        for value in ["", "a", "a\"b\\c", "\r\n\t\u{0}\u{2028}é", "}: \"", "\\u0041"] {
            let line = format!("  {}: {{x: {}, y: \"z\"}}", quote("é"), quote(value));
            let col = line.chars().take_while(|c| *c != 'x').count() + 4;
            assert_eq!(value_at(&line, col).as_deref(), Some(value), "{line}");
        }
        assert_eq!(value_at("a: b", 4), None);
        assert_eq!(value_at("a: \"b", 4), None);
        assert_eq!(value_at("a", 9), None);
    }
}
