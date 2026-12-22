//! Директива `cache-use` / `cache-store`: ссылка на секцию `cache`.

use super::{Ctx, Proxy};
use crate::lexer::Word;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheRef {
    pub name: String,
    /// `cache-store` (ответ), иначе `cache-use` (запрос).
    pub store: bool,
    pub line: usize,
}

/// `cache-use NAME` / `cache-store NAME` без условия.
pub(super) fn cache_ref(p: &mut Proxy, rest: &[Word], line: usize, cx: &mut Ctx<'_>, store: bool) {
    let kw = if store { "cache-store" } else { "cache-use" };
    match rest {
        [name] => p.cache_refs.push(CacheRef {
            name: name.text.clone(),
            store,
            line,
        }),
        [name, kwc, ..] if kwc.is("if") || kwc.is("unless") => cx.diags.error(
            line,
            format!(
                "{kw} {}: условие не переносится: кеш сайта не умеет выбирать запросы",
                name.text
            ),
        ),
        _ => cx
            .diags
            .error(line, format!("{kw}: нужно имя секции cache")),
    }
}
