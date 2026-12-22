//! Директива `acl`: именованное условие, на которое ссылаются правила.

use super::{Ctx, Proxy};
use crate::lexer::Word;
use crate::sections::Directive;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclDef {
    pub name: String,
    /// Слова после имени: критерий, флаги, шаблоны.
    pub words: Vec<Word>,
    /// Исходный текст после имени, как в haproxy.cfg (для переноса в `acls`).
    pub body: String,
    pub line: usize,
}

pub(super) fn acl(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>) {
    let args = &d.words[1..];
    let line = d.line;
    match args {
        [name, rest @ ..] if !rest.is_empty() => p.acls.push(AclDef {
            name: name.text.clone(),
            words: rest.to_vec(),
            body: d.tail(2).to_string(),
            line,
        }),
        _ => cx.diags.error(line, "acl: нужны имя и критерий"),
    }
}
