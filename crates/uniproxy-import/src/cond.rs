//! Условия правил: ACL, `{ критерий ... }`, `||` и `!`, и их перевод в примитивы матчинга.
//!
//! Условие — OR из AND-наборов (ДНФ). Каждый AND-набор превращается в маршрут: один хост
//! (ключ сайта), путь, методы и заголовки. Если набор противоречив (два разных хоста), он
//! отбрасывается: такой набор не совпадает ни с одним запросом.

use crate::diag::Diags;
use crate::env::Env;
use crate::interp::{AclDef, Ctx};
use crate::lexer::{self, Word};
use uniproxy_config::model::{PathMatch, ValueMatch};

/// Один примитив матчинга.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prim {
    /// Ключ сайта: `example.com` или `*.example.com`, в нижнем регистре.
    Host(String),
    Path(PathMatch),
    /// Список методов: совпадение с любым из них.
    Method(Vec<String>),
    /// Заголовок (имя в нижнем регистре).
    Header(String, ValueMatch),
    /// То, для чего своего матчера нет: часть условия `if` маршрута, как в HAProxy.
    Acl(String),
    /// Всё условие `unless` маршрута.
    Unless(String),
}

/// `or` в любом регистре — то же, что `||` (acl.c).
fn is_or(w: &Word) -> bool {
    w.is("||") || w.text.eq_ignore_ascii_case("or")
}

/// The text of a rule before its condition, and the condition: its `if` or `unless`, and what stands behind.
/// Read as rules are read: a string in quotes may have an `if` in it.
pub(crate) fn of_rule(text: &str) -> (&str, Option<(&str, &str)>) {
    // (A line that cannot be read again is refused as a rule, whatever is said of its condition.)
    let words = lexer::split(text, &Env::default()).map(|s| s.words).unwrap_or_default();
    let found = words.iter().zip(words.iter().skip(1)).find_map(|(w, next)| {
        let kw = text.get(w.start..w.end).filter(|kw| matches!(*kw, "if" | "unless"))?;
        Some((text.get(..w.start)?.trim_end(), kw, text.get(next.start..words.last()?.end)?))
    });
    match found {
        Some((head, kw, expr)) => (head, Some((kw, expr))),
        None => (text.trim(), None),
    }
}

/// The alternatives of a condition. In braces `||` and `or` are patterns, as acl.c reads them.
pub(crate) fn alternatives(words: &[Word]) -> impl Iterator<Item = &[Word]> {
    let mut braces = false;
    words.split(move |w| {
        match w.text.trim_start_matches('!') {
            "{" => braces = true,
            "}" => braces = false,
            _ => {}
        }
        !braces && is_or(w)
    })
}

/// Слово так, как его пишут в условии: в кавычках, если без них оно распалось бы.
pub(crate) fn written(w: &str) -> String {
    let plain = !w.is_empty() && !w.contains([' ', '\t', '#', '"', '\'', '\\', '$']);
    if plain {
        w.to_string()
    } else if !w.contains('\'') {
        format!("'{w}'")
    } else {
        format!("\"{}\"", w.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

/// Условие `use_backend`: что можно, становится матчерами маршрута (хост, путь, метод, заголовок), а
/// остальное идёт в его `if` как есть. `try_native` говорит, что переносится матчерами.
pub fn resolve_route(words: &[Word], acls: &[AclDef], cx: &mut Ctx<'_>, line: usize) -> Option<Dnf> {
    let mut out: Dnf = Vec::new();
    for group in alternatives(words) {
        if group.is_empty() {
            cx.diags.error(line, "пустой операнд у «||»");
            return None;
        }
        let atoms = terms(group, cx, line)?.into_iter().map(|t| term(t, acls, cx, line)).collect::<Vec<_>>();
        let Some(combos) = product(&atoms) else {
            cx.diags.error(line, "условие раскрывается более чем в 256 вариантов");
            return None;
        };
        let sets: Vec<Vec<Prim>> = combos.into_iter().filter_map(|set| merge(set).transpose()).collect::<Result<_, _>>().unwrap_or_else(|_| {
            // Two paths in one condition, for example: then all of it is for `if`.
            vec![vec![Prim::Acl(group.iter().map(|w| written(&w.text)).collect::<Vec<_>>().join(" "))]]
        });
        if out.len() + sets.len() > MAX_ALTERNATIVES {
            cx.diags.error(line, "условие раскрывается более чем в 256 вариантов");
            return None;
        }
        out.extend(sets);
    }
    if out.is_empty() {
        cx.diags.warn(line, "условие никогда не выполняется: правило не даст маршрутов");
    }
    Some(out)
}

/// Одно слагаемое группы: отрицание и слова (`{`, что внутри, `}`, или имя ACL).
pub(crate) struct Term<'a> {
    pub(crate) negated: bool,
    pub(crate) words: &'a [Word],
    /// Первое слово без знаков `!`.
    pub(crate) first: &'a str,
}

pub(crate) fn terms<'a>(group: &'a [Word], cx: &mut Ctx<'_>, line: usize) -> Option<Vec<Term<'a>>> {
    let mut out = Vec::new();
    let (mut i, mut negated) = (0, false);
    while let Some(w) = group.get(i) {
        let first = w.text.trim_start_matches('!');
        negated ^= (w.text.len() - first.len()) % 2 == 1;
        if first.is_empty() {
            i += 1;
            continue;
        }
        let len = match first {
            "{" => match group[i..].iter().position(|x| x.is("}")) {
                Some(end) => end + 1,
                None => {
                    cx.diags.error(line, "незакрытая «{» в условии");
                    return None;
                }
            },
            "}" => {
                cx.diags.error(line, "лишняя «}» в условии");
                return None;
            }
            _ => 1,
        };
        out.push(Term { negated, words: &group[i..i + len], first });
        (i, negated) = (i + len, false);
    }
    if negated || out.is_empty() {
        cx.diags.error(line, "«!» без условия после него");
        return None;
    }
    Some(out)
}

/// Матчеры слагаемого, если они есть и значат то же самое, или оно само для `if`.
fn term(t: Term<'_>, acls: &[AclDef], cx: &mut Ctx<'_>, line: usize) -> Vec<Prim> {
    if !t.negated {
        let mut tried = Diags::new();
        let mut quiet = Ctx {
            h1_case: Default::default(),
            origins: Default::default(),
            tracked: Default::default(),
            dns: Default::default(),
            diags: &mut tried,
            base_dir: cx.base_dir,
            acls: cx.acls.clone(),
            unix_bind: Default::default(),
            tls_defaults: Default::default(),
            socks4: cx.socks4,
            lift: cx.lift.clone(),
        };
        let found = if t.first == "{" {
            atom(&t.words[1..t.words.len() - 1], &mut quiet, line)
        } else {
            let defs: Vec<&AclDef> = acls.iter().filter(|a| a.name == t.first).collect();
            let alts: Option<Vec<Vec<Prim>>> = defs.iter().map(|d| atom(&d.words, &mut quiet, d.line)).collect();
            alts.filter(|a| !a.is_empty()).map(|a| a.concat())
        };
        if let Some(prims) = found
            && !tried.has_errors()
        {
            cx.diags.extend(tried);
            return prims;
        }
    }
    let mut text = if t.negated { "!".to_string() } else { String::new() };
    text.push_str(t.first);
    for w in &t.words[1..] {
        text.push(' ');
        text.push_str(&written(&w.text));
    }
    vec![Prim::Acl(text)]
}

/// OR из AND-наборов. Пустой список — условие никогда не выполняется.
pub type Dnf = Vec<Vec<Prim>>;

const MAX_ALTERNATIVES: usize = 256;

/// Разбирает условие правила (слова после `if`). `None` — ошибка уже выдана.
pub fn resolve(words: &[Word], acls: &[AclDef], cx: &mut Ctx<'_>, line: usize) -> Option<Dnf> {
    let mut out: Dnf = Vec::new();
    for group in alternatives(words) {
        if group.is_empty() {
            cx.diags.error(line, "пустой операнд у «||»");
            return None;
        }
        let atoms = group_atoms(group, acls, cx, line)?;
        let Some(combos) = product(&atoms) else {
            cx.diags
                .error(line, "условие раскрывается более чем в 256 вариантов");
            return None;
        };
        for set in combos {
            if out.len() >= MAX_ALTERNATIVES {
                cx.diags
                    .error(line, "условие раскрывается более чем в 256 вариантов");
                return None;
            }
            match merge(set) {
                Ok(Some(prims)) => out.push(prims),
                Ok(None) => {}
                Err(msg) => {
                    cx.diags.error(line, msg);
                    return None;
                }
            }
        }
    }
    if out.is_empty() {
        cx.diags.warn(
            line,
            "условие никогда не выполняется: правило не даст маршрутов",
        );
    }
    Some(out)
}

/// Атомы одной группы (AND): каждый атом — OR-список примитивов.
fn group_atoms(
    group: &[Word],
    acls: &[AclDef],
    cx: &mut Ctx<'_>,
    line: usize,
) -> Option<Vec<Vec<Prim>>> {
    let mut atoms = Vec::new();
    let mut i = 0;
    while i < group.len() {
        let w = group[i].text.as_str();
        if w == "{" {
            let end = group[i..].iter().position(|x| x.is("}"));
            let Some(end) = end else {
                cx.diags.error(line, "незакрытая «{» в условии");
                return None;
            };
            let inner = &group[i + 1..i + end];
            atoms.push(atom(inner, cx, line)?);
            i += end + 1;
            continue;
        }
        if w == "}" {
            cx.diags.error(line, "лишняя «}» в условии");
            return None;
        }
        if w.starts_with('!') {
            cx.diags
                .error(line, format!("отрицание \"{w}\" в условии не переносится"));
            return None;
        }
        if w == "&&" || w == "||" {
            cx.diags.error(
                line,
                format!("оператор \"{w}\" в этой позиции не поддерживается"),
            );
            return None;
        }
        let defs: Vec<&AclDef> = acls.iter().filter(|a| a.name == w).collect();
        if defs.is_empty() {
            cx.diags.error(line, format!("неизвестный ACL \"{w}\""));
            return None;
        }
        // Несколько строк `acl NAME` с одним именем дают OR.
        let mut alts = Vec::new();
        for def in defs {
            alts.extend(atom(&def.words, cx, def.line)?);
        }
        atoms.push(alts);
        i += 1;
    }
    Some(atoms)
}

/// Декартово произведение атомов: каждый AND-набор берёт по одному примитиву из атома.
/// `None`, если число наборов превысило предел (чтобы варианты никогда не отбрасывались тихо).
fn product(atoms: &[Vec<Prim>]) -> Option<Vec<Vec<Prim>>> {
    let mut acc: Vec<Vec<Prim>> = vec![Vec::new()];
    for alts in atoms {
        let mut next = Vec::new();
        for set in &acc {
            for prim in alts {
                if next.len() >= MAX_ALTERNATIVES * 4 {
                    return None;
                }
                let mut s = set.clone();
                s.push(prim.clone());
                next.push(s);
            }
        }
        acc = next;
    }
    Some(acc)
}

/// Narrower of two compatible hosts (`*.example.com` + `admin.example.com` -> `admin.example.com`).
fn narrow_host<'a>(a: &'a str, b: &'a str) -> Option<&'a str> {
    if a == b {
        return Some(a);
    }
    if let Some(sfx) = a.strip_prefix('*')
        && b.len() > sfx.len()
        && b.ends_with(sfx)
    {
        return Some(b);
    }
    if let Some(sfx) = b.strip_prefix('*')
        && a.len() > sfx.len()
        && a.ends_with(sfx)
    {
        return Some(a);
    }
    None
}

/// Сливает примитивы одного AND-набора.
/// `Ok(None)` — набор противоречив (никогда не совпадёт). `Err` — не переносится точно.
fn merge(set: Vec<Prim>) -> Result<Option<Vec<Prim>>, String> {
    let mut out: Vec<Prim> = Vec::new();
    for prim in set {
        match &prim {
            Prim::Host(h) => {
                if let Some(idx) = out.iter().position(|p| matches!(p, Prim::Host(_))) {
                    let Prim::Host(existing) = &out[idx] else { unreachable!() };
                    match narrow_host(existing, h) {
                        Some(winner) => out[idx] = Prim::Host(winner.to_string()),
                        None => return Ok(None),
                    }
                } else {
                    out.push(prim);
                }
            }
            Prim::Path(pm) => {
                if let Some(Prim::Path(existing)) = out.iter().find(|p| matches!(p, Prim::Path(_)))
                {
                    if existing == pm {
                        continue;
                    }
                    if matches!((existing, pm), (PathMatch::Exact(_), PathMatch::Exact(_))) {
                        return Ok(None);
                    }
                    return Err(
                        "несколько условий пути в одном правиле не переносится точно".into(),
                    );
                }
                out.push(prim);
            }
            Prim::Method(ms) => {
                if let Some(idx) = out.iter().position(|p| matches!(p, Prim::Method(_))) {
                    let Prim::Method(prev) = &out[idx] else {
                        unreachable!()
                    };
                    let both: Vec<String> =
                        prev.iter().filter(|m| ms.contains(m)).cloned().collect();
                    if both.is_empty() {
                        return Ok(None);
                    }
                    out[idx] = Prim::Method(both);
                } else {
                    out.push(prim);
                }
            }
            Prim::Header(name, vm) => {
                if let Some(idx) = out
                    .iter()
                    .position(|p| matches!(p, Prim::Header(n, _) if n == name))
                {
                    let Prim::Header(_, prev) = out[idx].clone() else {
                        unreachable!()
                    };
                    match (prev, vm) {
                        (a, b) if a == *b => {}
                        (ValueMatch::Present, ValueMatch::Exact(_)) => {
                            out[idx] = Prim::Header(name.clone(), vm.clone());
                        }
                        (ValueMatch::Exact(_), ValueMatch::Present) => {}
                        // A header may be there twice, or have a list for its value.
                        (ValueMatch::Exact(_), ValueMatch::Exact(_)) => {
                            return Err(format!("два значения заголовка {name} в одном условии матчером не переносятся"));
                        }
                        (ValueMatch::Present, ValueMatch::Present) => {}
                    }
                } else {
                    out.push(prim);
                }
            }
            Prim::Acl(_) | Prim::Unless(_) => out.push(prim),
        }
    }
    Ok(Some(out))
}

/// `hdr`, if `fetch` is `hdr(Host)`: the name of a header has no case.
pub(crate) fn of_host(fetch: &str) -> Option<&str> {
    let (name, arg) = fetch.strip_suffix(')')?.split_once('(')?;
    arg.eq_ignore_ascii_case("host").then_some(name)
}

/// Один критерий ACL (или inline `{ ... }`) с флагами и шаблонами.
fn atom(words: &[Word], cx: &mut Ctx<'_>, line: usize) -> Option<Vec<Prim>> {
    let Some(crit) = words.first() else {
        cx.diags.error(line, "пустой критерий в условии");
        return None;
    };
    let mut ci = false;
    let mut mmatch: Option<String> = None;
    let mut patterns: Vec<String> = Vec::new();
    let mut i = 1;
    let mut flags_done = false;
    while i < words.len() {
        let w = words[i].text.as_str();
        if !flags_done && w.starts_with('-') && w.len() > 1 {
            match w {
                "-i" => ci = true,
                "-m" => {
                    let Some(m) = words.get(i + 1) else {
                        cx.diags.error(line, "-m требует метод сопоставления");
                        return None;
                    };
                    mmatch = Some(m.text.clone());
                    i += 1;
                }
                "--" => flags_done = true,
                other => {
                    cx.diags
                        .error(line, format!("флаг \"{other}\" в ACL не поддерживается"));
                    return None;
                }
            }
        } else {
            // (Behind the first pattern, or behind `--`, a dash is a letter as any other.)
            flags_done = true;
            patterns.push(w.to_string());
        }
        i += 1;
    }
    let crit = crit.text.as_str();

    // Only HTTP Host header criteria become site hosts; TLS SNI (`ssl_fc_sni`, `req.ssl_sni`,
    // `ssl_sni`) must stay a TLS condition so plaintext HTTP or no-SNI TLS cannot match it.
    let host_kind = match of_host(crit) {
        Some("hdr" | "req.hdr") => Some("str"),
        Some("hdr_dom" | "req.hdr_dom") => Some("dom"),
        Some("hdr_end" | "req.hdr_end") => Some("end"),
        _ => None,
    };
    if let Some(default) = host_kind {
        let mode = mmatch.as_deref().unwrap_or(default);
        return host_atom(&patterns, ci, mode, line, cx, crit);
    }

    match crit {
        "path" | "path_beg" => {
            let default = if crit == "path_beg" { "beg" } else { "str" };
            let mode = mmatch.as_deref().unwrap_or(default);
            return path_atom(&patterns, ci, mode, line, cx);
        }
        "method" => {
            let m = mmatch.as_deref().unwrap_or("str");
            if ci || m != "str" || patterns.is_empty() {
                cx.diags.error(line, "method: нужны шаблоны без флагов");
                return None;
            }
            for p in &patterns {
                if p.is_empty() || !p.chars().all(|c| c.is_ascii_uppercase()) {
                    cx.diags.error(
                        line,
                        format!("method: метод \"{p}\" должен быть заглавными буквами"),
                    );
                    return None;
                }
            }
            return Some(vec![Prim::Method(patterns)]);
        }
        _ => {}
    }

    if let Some(name) = crit
        .strip_prefix("hdr(")
        .or_else(|| crit.strip_prefix("req.hdr("))
        .and_then(|r| r.strip_suffix(')'))
    {
        let m = mmatch.as_deref().unwrap_or("str");
        return header_atom(name, &patterns, ci, m, line, cx);
    }

    if crit.contains("http_req_rate") {
        cx.diags.error(
            line,
            format!("ACL \"{crit}\": счётчик частоты переносится только для http-request deny с условием «gt N»"),
        );
        return None;
    }
    cx.diags.error(
        line,
        format!("критерий \"{crit}\" в условии не переносится"),
    );
    None
}

fn host_atom(
    patterns: &[String],
    ci: bool,
    mode: &str,
    line: usize,
    cx: &mut Ctx<'_>,
    crit: &str,
) -> Option<Vec<Prim>> {
    if patterns.is_empty() {
        cx.diags.error(line, format!("{crit}: нужны имена хостов"));
        return None;
    }
    let mut out = Vec::new();
    for raw in patterns {
        if !ci && raw.chars().any(|c| c.is_ascii_uppercase()) {
            cx.diags.warn(line, format!("имя хоста \"{raw}\" переносится в нижний регистр: без -i HAProxy сравнивал бы с учётом регистра"));
        }
        let name = raw.to_ascii_lowercase();
        match mode {
            "str" => {
                check_host(&name, line, cx)?;
                out.push(Prim::Host(name));
            }
            "dom" => {
                let base = name.trim_matches('.');
                check_host(base, line, cx)?;
                cx.diags.warn(
                    line,
                    "hdr_dom сопоставляет любую доменную часть имени: переносится приблизительно (имя и *.имя)",
                );
                out.push(Prim::Host(base.to_string()));
                out.push(Prim::Host(format!("*.{base}")));
            }
            "end" => {
                let Some(rest) = name.strip_prefix('.') else {
                    cx.diags.error(line, format!("hdr_end: суффикс \"{name}\" переносится только с ведущей точкой (.example.com)"));
                    return None;
                };
                check_host(rest, line, cx)?;
                cx.diags.warn(
                    line,
                    "hdr_end(host) сопоставляет любой уровень поддоменов (a.b.example.com): маска *.example.com в UniProxy совпадает только с одним уровнем поддомена",
                );
                out.push(Prim::Host(format!("*.{rest}")));
            }
            other => {
                cx.diags.error(
                    line,
                    format!("сопоставление \"{other}\" для имени хоста не переносится"),
                );
                return None;
            }
        }
    }
    Some(out)
}

fn path_atom(
    patterns: &[String],
    ci: bool,
    mode: &str,
    line: usize,
    cx: &mut Ctx<'_>,
) -> Option<Vec<Prim>> {
    if ci {
        cx.diags.error(
            line,
            "путь с флагом -i не переносится: UniProxy сравнивает пути с учётом регистра",
        );
        return None;
    }
    if patterns.is_empty() {
        cx.diags.error(line, "path: нужны шаблоны пути");
        return None;
    }
    let mut out = Vec::new();
    for p in patterns {
        if !p.starts_with('/') {
            cx.diags
                .error(line, format!("путь \"{p}\" должен начинаться с /"));
            return None;
        }
        if p.contains('*') {
            cx.diags
                .error(line, format!("путь \"{p}\": «*» в условии не переносится"));
            return None;
        }
        match mode {
            "str" => out.push(Prim::Path(PathMatch::Exact(p.clone()))),
            "beg" => {
                let prefix = p.trim_end_matches('/').to_string();
                if p != "/" && prefix.is_empty() {
                    cx.diags.error(
                        line,
                        format!("path_beg {p} не переносится матчером пути: после удаления «/» остался бы пустой префикс"),
                    );
                    return None;
                }
                if p != "/" {
                    let note = if p.ends_with('/') {
                        format!("path_beg {p} переносится как {prefix}/*: в UniProxy он также совпадает с самим {prefix} без завершающего «/»")
                    } else {
                        format!("path_beg {p} переносится приблизительно: UniProxy сопоставляет по границе сегмента, HAProxy — по строке, поэтому например /apix совпадает там и не совпадает здесь")
                    };
                    cx.diags.warn(line, note);
                }
                out.push(Prim::Path(PathMatch::Prefix(prefix)));
            }
            other => {
                cx.diags.error(
                    line,
                    format!("сопоставление пути \"{other}\" не переносится"),
                );
                return None;
            }
        }
    }
    Some(out)
}

fn header_atom(
    name: &str,
    patterns: &[String],
    ci: bool,
    mode: &str,
    line: usize,
    cx: &mut Ctx<'_>,
) -> Option<Vec<Prim>> {
    let name = name.to_ascii_lowercase();
    if !crate::interp::valid_header_name(&name) {
        cx.diags
            .error(line, format!("недопустимое имя заголовка \"{name}\""));
        return None;
    }
    match mode {
        "found" if patterns.is_empty() => Some(vec![Prim::Header(name, ValueMatch::Present)]),
        "str" if !patterns.is_empty() && !ci => {
            cx.diags.warn(
                line,
                format!("hdr({name}): матчер заголовка UniProxy сравнивает значение целиком без разбиения по запятым, как fhdr({name}) в HAProxy"),
            );
            Some(
                patterns
                    .iter()
                    .map(|v| Prim::Header(name.clone(), ValueMatch::Exact(v.clone())))
                    .collect(),
            )
        }
        "str" if ci => {
            cx.diags.error(
                line,
                format!("hdr({name}) с флагом -i не переносится: значения сравниваются точно"),
            );
            None
        }
        other => {
            cx.diags.error(
                line,
                format!("hdr({name}): сопоставление \"{other}\" не переносится"),
            );
            None
        }
    }
}

/// Имя сайта: `host.example.com` или `*.example.com`. Буквы, цифры и дефис, метки через точку.
pub fn check_host(name: &str, line: usize, cx: &mut Ctx<'_>) -> Option<()> {
    let base = name.strip_prefix("*.").unwrap_or(name);
    if is_host(base) {
        Some(())
    } else {
        cx.diags.error(
            line,
            format!("имя хоста \"{name}\" не переносится: нужны буквы, цифры и дефис"),
        );
        None
    }
}

fn is_host(base: &str) -> bool {
    !base.is_empty()
        && base.len() <= 253
        && base.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
