//! `use_backend` и `default_backend`: выбор бэкенда по условию и по карте хостов.

use super::{wrong_section, Ctx, Proxy};
use crate::lexer::Word;
use crate::sections::{Directive, Kind};

/// Условие правила до разбора ACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CondSrc {
    Always,
    /// Слова после `if` (или `unless`: третий элемент `true`). ACL и `{ ... }` разбираются в `cond.rs`.
    Words(Vec<Word>, usize, bool),
    /// Уже разобранное условие (map-файлы): OR по AND-наборам примитивов.
    Prims(Vec<Vec<crate::cond::Prim>>, usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseRule {
    pub backend: String,
    pub cond: CondSrc,
    pub line: usize,
    /// The condition as the line writes it, `if ...` or `unless ...`, with its quotes; empty when
    /// there is none, or it comes from a map.
    pub text: String,
}

/// `use_backend NAME [if COND]` или `use_backend %[req.hdr(host),lower,map(FILE[,DEF])] `.
pub(super) fn use_backend(p: &mut Proxy, args: &[Word], line: usize, cond_text: &str, cx: &mut Ctx<'_>) {
    let Some(target) = args.first() else {
        cx.diags.error(line, "use_backend: нужно имя бэкенда");
        return;
    };
    // A map of hosts is a site for each host. Any other expression is worked out for each request.
    if args.len() == 1
        && let Some((is_dom, map)) = map_expr(&target.text)
    {
        map_use(p, is_dom, map, line, cx);
        return;
    }
    let cond = match &args[1..] {
        [] => CondSrc::Always,
        [kw, rest @ ..] if kw.is("if") && !rest.is_empty() => CondSrc::Words(rest.to_vec(), line, false),
        // Refused where the condition is resolved for HTTP; a TCP route carries it over.
        [kw, rest @ ..] if kw.is("unless") && !rest.is_empty() => CondSrc::Words(rest.to_vec(), line, true),
        _ => {
            cx.diags
                .error(line, "use_backend: после имени ожидается \"if COND\"");
            return;
        }
    };
    let text = if matches!(cond, CondSrc::Always) { String::new() } else { cond_text.trim().to_string() };
    p.uses.push(UseRule {
        backend: target.text.clone(),
        cond,
        line,
        text,
    });
}

pub(super) fn default_backend(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) {
    let args = &d.words[1..];
    let line = d.line;
    if !wrong_section(
        p,
        d,
        cx,
        inherited,
        &[Kind::Defaults, Kind::Frontend, Kind::Listen],
    ) {
        match args {
            [name] => p.default_backend = Some((name.text.clone(), line)),
            _ => cx
                .diags
                .error(line, "default_backend принимает ровно одно имя бэкенда"),
        }
    }
}

/// `%[req.hdr(host),lower,map(FILE[,DEF])]` и вариант `map_dom`. Читает файл рядом с конфигом.
fn map_use(p: &mut Proxy, is_dom: bool, args: &str, line: usize, cx: &mut Ctx<'_>) {
    let (file, default) = match args.split_once(',') {
        Some((f, d)) => (f, Some(d)),
        None => (args, None),
    };
    let Some(base) = cx.base_dir else {
        cx.diags.error(
            line,
            format!("map-файл \"{file}\": каталог конфига не задан, файл не прочитан"),
        );
        return;
    };
    let path = base.join(file);
    let text = match crate::read_file::text(&path) {
        Ok(t) => t,
        Err(e) => {
            cx.diags
                .error(line, format!("map-файл \"{file}\" не читается: {e}"));
            return;
        }
    };
    if is_dom {
        cx.diags.warn(
            line,
            "map_dom сопоставляет по доменным частям: переносится приблизительно (имя и его поддомены)",
        );
    }
    for (n, raw) in text.lines().enumerate() {
        let body = raw.split('#').next().unwrap_or("").trim();
        if body.is_empty() {
            continue;
        }
        let fields: Vec<&str> = body.split_whitespace().collect();
        let [key, backend] = fields.as_slice() else {
            cx.diags.error(
                line,
                format!(
                    "map-файл \"{file}\", строка {}: ожидалось \"ключ значение\"",
                    n + 1
                ),
            );
            continue;
        };
        if key.chars().any(|c| c.is_ascii_uppercase()) {
            cx.diags.error(
                line,
                format!(
                    "map-файл \"{file}\", строка {}: ключ \"{key}\" должен быть в нижнем регистре",
                    n + 1
                ),
            );
            continue;
        }
        if crate::cond::check_host(key, line, cx).is_none() {
            continue;
        }
        let dnf: Vec<Vec<crate::cond::Prim>> = if is_dom {
            vec![
                vec![crate::cond::Prim::Host((*key).to_string())],
                vec![crate::cond::Prim::Host(format!("*.{key}"))],
            ]
        } else {
            vec![vec![crate::cond::Prim::Host((*key).to_string())]]
        };
        p.uses.push(UseRule {
            backend: (*backend).to_string(),
            cond: CondSrc::Prims(dnf, line),
            line,
            text: String::new(),
        });
    }
    // Whoever is not in the map gets the default of the map, and no later rule is asked.
    if let Some(backend) = default {
        p.uses.push(UseRule { backend: backend.to_string(), cond: CondSrc::Always, line, text: String::new() });
    }
}

fn map_expr(expr: &str) -> Option<(bool, &str)> {
    let inner = expr.strip_prefix("%[")?.strip_suffix(']')?;
    let (fetch, map) = inner.split_once(",lower,")?;
    if !matches!(crate::cond::of_host(fetch), Some("req.hdr" | "hdr")) {
        return None;
    }
    let (is_dom, args) = match (map.strip_prefix("map("), map.strip_prefix("map_dom(")) {
        (Some(args), _) => (false, args),
        (_, Some(args)) => (true, args),
        _ => return None,
    };
    let args = args.strip_suffix(')')?;
    (!args.contains(')')).then_some((is_dom, args))
}
