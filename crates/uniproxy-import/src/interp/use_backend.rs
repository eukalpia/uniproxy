//! `use_backend` и `default_backend`: выбор бэкенда по условию и по карте хостов.

use super::{wrong_section, Ctx, Proxy};
use crate::lexer::Word;
use crate::sections::{Directive, Kind};

/// Условие правила до разбора ACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CondSrc {
    Always,
    /// Слова после `if`. ACL и `{ ... }` разбираются в `cond.rs`.
    Words(Vec<Word>, usize),
    /// Уже разобранное условие (map-файлы): OR по AND-наборам примитивов.
    Prims(Vec<Vec<crate::cond::Prim>>, usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseRule {
    pub backend: String,
    pub cond: CondSrc,
    pub line: usize,
}

/// `use_backend NAME [if COND]` или `use_backend %[req.hdr(host),lower,map(FILE[,DEF])] `.
pub(super) fn use_backend(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let Some(target) = args.first() else {
        cx.diags.error(line, "use_backend: нужно имя бэкенда");
        return;
    };
    if target.text.starts_with("%[") {
        if args.len() > 1 {
            cx.diags
                .error(line, "use_backend с map не поддерживает условия if/unless");
            return;
        }
        map_use(p, &target.text, line, cx);
        return;
    }
    let cond = match &args[1..] {
        [] => CondSrc::Always,
        [kw, rest @ ..] if kw.is("if") && !rest.is_empty() => CondSrc::Words(rest.to_vec(), line),
        [kw, ..] if kw.is("unless") => {
            cx.diags.error(
                line,
                "unless (отрицание условия) не переносится: UniProxy не умеет «кроме»",
            );
            return;
        }
        _ => {
            cx.diags
                .error(line, "use_backend: после имени ожидается \"if COND\"");
            return;
        }
    };
    p.uses.push(UseRule {
        backend: target.text.clone(),
        cond,
        line,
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
fn map_use(p: &mut Proxy, expr: &str, line: usize, cx: &mut Ctx<'_>) {
    let Some((is_dom, args)) = map_expr(expr, line, cx) else {
        return;
    };

    let (file, default) = match args.split_once(',') {
        Some((f, d)) => (f, Some(d)),
        None => (args, None),
    };
    if let Some(d) = default {
        cx.diags.warn(
            line,
            format!("значение по умолчанию карты \"{d}\" не переносится: UniProxy не обслуживает неизвестные хосты"),
        );
    }
    let Some(base) = cx.base_dir else {
        cx.diags.error(
            line,
            format!("map-файл \"{file}\": каталог конфига не задан, файл не прочитан"),
        );
        return;
    };
    let path = base.join(file);
    let text = match std::fs::read_to_string(&path) {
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
        });
    }
}

fn map_expr<'e>(expr: &'e str, line: usize, cx: &mut Ctx<'_>) -> Option<(bool, &'e str)> {
    let inner = expr.strip_prefix("%[").and_then(|s| s.strip_suffix(']'));
    let parts: Vec<&str> = inner.map(|s| s.split(',').collect()).unwrap_or_default();
    let (is_dom, args) = match parts.as_slice() {
        [h, "lower", m] if matches!(*h, "req.hdr(host)" | "hdr(host)") => {
            if let Some(a) = m.strip_prefix("map(").and_then(|s| s.strip_suffix(')')) {
                (false, a)
            } else if let Some(a) = m.strip_prefix("map_dom(").and_then(|s| s.strip_suffix(')')) {
                (true, a)
            } else {
                cx.diags.error(
                    line,
                    format!("use_backend: выражение \"{expr}\" не поддерживается"),
                );
                return None;
            }
        }
        _ => {
            cx.diags.error(
                line,
                format!("use_backend: выражение \"{expr}\" не поддерживается"),
            );
            return None;
        }
    };
    Some((is_dom, args))
}
