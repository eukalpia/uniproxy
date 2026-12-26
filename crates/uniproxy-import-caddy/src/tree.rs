//! The lines of a Caddyfile with the blocks that belong to them.

use std::rc::Rc;

use uniproxy_import_base::diag::Diags;

use crate::lexer::{Bad, FromEnv, Token};

/// Blocks in blocks: deeper than any file goes, and no more than the stack can take.
const DEEPEST: usize = 48;

/// Where something is written: the line of the Caddyfile, and the place in a file that this line imports.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Spot {
    pub line: usize,
    pub inner: Option<Rc<str>>,
}

impl Spot {
    fn message(&self, text: String) -> String {
        match &self.inner {
            Some(place) => format!("{place}: {text}"),
            None => text,
        }
    }

    pub fn error(&self, diags: &mut Diags, text: impl Into<String>) {
        diags.error(self.line, self.message(text.into()));
    }

    pub fn warn(&self, diags: &mut Diags, text: impl Into<String>) {
        diags.warn(self.line, self.message(text.into()));
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    pub text: String,
    /// It stood in no quotes.
    pub plain: bool,
    pub env: FromEnv,
    /// The `import` that has given it to a snippet.
    pub given: Option<Spot>,
}

impl Word {
    /// One that the importer puts in.
    pub fn of(text: &str) -> Word {
        Word { text: text.to_owned(), plain: true, env: FromEnv::default(), given: None }
    }
}

/// One line: its words, and the block that it opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stmt {
    pub words: Vec<Word>,
    pub block: Option<Vec<Stmt>>,
    pub spot: Spot,
}

impl Stmt {
    /// The first word; empty for a block without a name.
    pub fn name(&self) -> &str {
        self.words.first().map_or("", |w| w.text.as_str())
    }

    /// The words after the first.
    pub fn args(&self) -> Vec<&str> {
        self.words.iter().skip(1).map(|w| w.text.as_str()).collect()
    }

    pub fn body(&self) -> &[Stmt] {
        self.block.as_deref().unwrap_or_default()
    }
}

/// The lines of one file. `at` makes the place of a line of it.
pub fn build(tokens: Vec<Token>, at: &dyn Fn(usize) -> Spot) -> Result<Vec<Stmt>, Bad> {
    let mut tree = Tree { tokens: tokens.into_iter().peekable(), at };
    let all = tree.lines(None, 0)?;
    // The addresses of a site may go on in the next line after a comma, and its brace may stand alone.
    let mut out: Vec<Stmt> = Vec::with_capacity(all.len());
    for stmt in all {
        match out.last_mut().filter(|last| last.block.is_none()) {
            Some(last) if last.words.last().is_some_and(|w| w.plain && w.text.ends_with(',')) => {
                last.words.extend(stmt.words);
                last.block = stmt.block;
            }
            Some(last) if stmt.words.is_empty() => last.block = stmt.block,
            _ => out.push(stmt),
        }
    }
    Ok(out)
}

struct Tree<'a> {
    tokens: std::iter::Peekable<std::vec::IntoIter<Token>>,
    at: &'a dyn Fn(usize) -> Spot,
}

impl Tree<'_> {
    /// Lines up to the end of the block that `opened` names, or to that of the file.
    fn lines(&mut self, opened: Option<usize>, depth: usize) -> Result<Vec<Stmt>, Bad> {
        let mut out = Vec::new();
        loop {
            let Some(first) = self.tokens.peek() else {
                return match opened {
                    Some(line) => Err(Bad(line, "блок { не закрыт".into())),
                    None => Ok(out),
                };
            };
            let line = first.line;
            if first.plain && first.text == "}" {
                self.tokens.next();
                if opened.is_none() {
                    return Err(Bad(line, "лишняя }".into()));
                }
                if self.tokens.peek().is_some_and(|next| next.line == line) {
                    return Err(Bad(line, "после } нужна новая строка".into()));
                }
                return Ok(out);
            }
            out.push(self.line(line, depth)?);
        }
    }

    fn line(&mut self, line: usize, depth: usize) -> Result<Stmt, Bad> {
        let mut words = Vec::new();
        let mut end = line;
        while let Some(token) = self.tokens.next_if(|t| t.line == end) {
            if token.plain && token.text == "{" {
                if self.tokens.peek().is_some_and(|next| next.line == end) {
                    return Err(Bad(end, "после { нужна новая строка".into()));
                }
                if words.is_empty() && depth > 0 {
                    return Err(Bad(end, "{ без директивы перед ней".into()));
                }
                if depth >= DEEPEST {
                    return Err(Bad(end, format!("блоков друг в друге больше {DEEPEST}")));
                }
                let block = self.lines(Some(end), depth + 1)?;
                return Ok(Stmt { words, block: Some(block), spot: (self.at)(line) });
            }
            if token.plain && token.text == "}" {
                return Err(Bad(end, "перед } нужна новая строка".into()));
            }
            end = token.end;
            words.push(Word { text: token.text, plain: token.plain, env: token.env, given: None });
        }
        Ok(Stmt { words, block: None, spot: (self.at)(line) })
    }
}
