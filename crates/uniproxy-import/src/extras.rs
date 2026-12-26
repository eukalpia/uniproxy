//! Секции `userlist` и `cache`: разбор, проверка и перевод в модель UniProxy.
//!
//! `userlist` → `userlists`: пользователи с хешем или открытым паролем, членство в группах
//! (`group G users a,b` и `user U ... groups g`) сводится в поле `groups` каждого пользователя.
//! Список проверяет `uniproxy_auth::Userlist::parse` тем же способом, что и сервис.
//!
//! `cache NAME` → блок `cache` сайта: `total-max-size` (мегабайты) → `size`,
//! `max-object-size` (байты) → `max_object`, `max-age` (секунды) → `max_age`,
//! `process-vary on|off` → `vary`.

use std::collections::HashMap;
use std::time::Duration;

use uniproxy_config::model::{UserDef, UserPassword, UserlistDef};

use crate::diag::Diags;
use crate::lexer::Word;
use crate::sections::{Directive, Kind, Section};

/// Имя файла, которое попадает в `RuleText.file` и в сообщения о правилах.
pub const SRC_FILE: &str = "haproxy.cfg";

/// Секция `cache` после перевода в значения UniProxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheDef {
    pub line: usize,
    pub size: u64,
    pub max_object: u64,
    pub max_age: Duration,
    pub vary: bool,
}

/// Секции `cache` по имени. Значения по умолчанию — как в HAProxy: 1 МБ всего, `process-vary off`,
/// `max-age` 60 секунд; `max-object-size` по умолчанию — `size / 256`, как в UniProxy.
pub fn caches(sections: &[Section], diags: &mut Diags) -> HashMap<String, CacheDef> {
    let mut out = HashMap::new();
    for s in sections.iter().filter(|s| s.kind == Kind::Cache) {
        let Some(name) = s.name.clone() else { continue };
        let mut total_mb: Option<u64> = None;
        let mut max_object: Option<u64> = None;
        let mut max_age: Option<u64> = None;
        let mut vary: Option<bool> = None;
        for d in &s.body {
            let args = &d.words[1..];
            match d.words[0].text.as_str() {
                "total-max-size" => match single_number(d, args, diags) {
                    Some(n) if (1..=4095).contains(&n) => total_mb = Some(n),
                    Some(n) => diags.error(d.line, format!("total-max-size {n}: нужно от 1 до 4095 мегабайт")),
                    None => {}
                },
                "max-object-size" => {
                    if let Some(n) = single_number(d, args, diags) {
                        // (Zero is the default of HAProxy.)
                        max_object = Some(n).filter(|n| *n > 0);
                    }
                }
                "max-age" => match single_number(d, args, diags) {
                    Some(n) if (1..=crate::time::MAX_SECONDS).contains(&n) => max_age = Some(n),
                    Some(_) => diags.error(d.line, "max-age: нужно от 1 секунды до 100 лет"),
                    None => {}
                },
                "process-vary" => match args {
                    [v] if v.is("on") => vary = Some(true),
                    [v] if v.is("off") => vary = Some(false),
                    _ => diags.error(d.line, "process-vary: нужно on или off"),
                },
                other => diags.error(
                    d.line,
                    format!("директива cache \"{other}\" не переносится: UniProxy знает total-max-size, max-object-size, max-age, process-vary"),
                ),
            }
        }
        let size = total_mb.unwrap_or(1) << 20;
        let max_object = max_object.unwrap_or((size / 256).max(1));
        if max_object > size / 2 {
            diags.error(
                s.line,
                format!("max-object-size {max_object} больше половины размера кеша {size}"),
            );
            continue;
        }
        out.insert(
            name,
            CacheDef {
                line: s.line,
                size,
                max_object,
                max_age: Duration::from_secs(max_age.unwrap_or(60)),
                vary: vary.unwrap_or(false),
            },
        );
    }
    out
}

fn single_number(d: &Directive, args: &[Word], diags: &mut Diags) -> Option<u64> {
    match args {
        [n] => match n.text.parse::<u64>() {
            Ok(v) => Some(v),
            Err(_) => {
                diags.error(
                    d.line,
                    format!(
                        "{}: ожидалось целое число, получено \"{}\"",
                        d.words[0].text, n.text
                    ),
                );
                None
            }
        },
        _ => {
            diags.error(
                d.line,
                format!("{} принимает ровно одно число", d.words[0].text),
            );
            None
        }
    }
}

/// Секции `userlist` в порядке объявления.
pub fn userlists(sections: &[Section], diags: &mut Diags) -> Vec<UserlistDef> {
    let mut out = Vec::new();
    for s in sections.iter().filter(|s| s.kind == Kind::Userlist) {
        let Some(name) = s.name.clone() else { continue };
        if let Some(def) = userlist(&name, s, diags) {
            out.push(def);
        }
    }
    out
}

struct Group {
    name: String,
    members: Vec<(String, usize)>,
}

fn userlist(name: &str, s: &Section, diags: &mut Diags) -> Option<UserlistDef> {
    let mut users: Vec<UserDef> = Vec::new();
    let mut groups: Vec<Group> = Vec::new();
    let mut ok = true;
    for d in &s.body {
        let args = &d.words[1..];
        match d.words[0].text.as_str() {
            "user" => match user(d, args, diags) {
                Some(u) => {
                    if users.iter().any(|x| x.name == u.name) {
                        diags.error(
                            d.line,
                            format!("пользователь \"{}\" уже объявлен в списке {name}", u.name),
                        );
                        ok = false;
                    } else {
                        users.push(u);
                    }
                }
                None => ok = false,
            },
            "group" => match group(d, args, diags) {
                Some(g) => groups.push(g),
                None => ok = false,
            },
            other => {
                diags.error(
                    d.line,
                    format!("директива userlist \"{other}\" не переносится: нужны user и group"),
                );
                ok = false;
            }
        }
    }
    // Членство из `group G users a,b` сливается в поле groups каждого пользователя.
    for g in &groups {
        for (member, line) in &g.members {
            match users.iter_mut().find(|u| &u.name == member) {
                Some(u) => {
                    if !u.groups.contains(&g.name) {
                        u.groups.push(g.name.clone());
                    }
                }
                None => {
                    diags.error(
                        *line,
                        format!(
                            "группа \"{}\": пользователь \"{member}\" не объявлен в списке {name}",
                            g.name
                        ),
                    );
                    ok = false;
                }
            }
        }
    }
    if !ok {
        return None;
    }
    if users.is_empty() {
        diags.error(s.line, format!("список {name} пуст"));
        return None;
    }
    validate(name, s.line, &users, diags).then(|| UserlistDef {
        name: name.to_string(),
        users,
    })
}

fn user(d: &Directive, args: &[Word], diags: &mut Diags) -> Option<UserDef> {
    let (uname, password, rest) = match args {
        [u, kw, p, rest @ ..] if kw.is("password") => (u, UserPassword::Hash(p.text.clone()), rest),
        [u, kw, p, rest @ ..] if kw.is("insecure-password") => {
            diags.warn(
                d.line,
                format!("пароль пользователя \"{}\" открытым текстом (insecure-password): хранить так небезопасно, лучше хеш", u.text),
            );
            (u, UserPassword::Insecure(p.text.clone()), rest)
        }
        _ => {
            diags.error(
                d.line,
                "user: нужны имя и password <хеш> или insecure-password <пароль>",
            );
            return None;
        }
    };
    if !valid_ident(&uname.text) {
        diags.error(
            d.line,
            format!("неверное имя пользователя \"{}\"", uname.text),
        );
        return None;
    }
    let groups = match rest {
        [] => Vec::new(),
        [kw, list] if kw.is("groups") => list
            .text
            .split(',')
            .filter(|g| !g.is_empty())
            .map(str::to_string)
            .collect(),
        _ => {
            diags.error(
                d.line,
                format!(
                    "user {}: после пароля ожидалось groups <список>",
                    uname.text
                ),
            );
            return None;
        }
    };
    if let Some(bad) = groups.iter().find(|g| !valid_ident(g)) {
        diags.error(d.line, format!("неверное имя группы \"{bad}\""));
        return None;
    }
    Some(UserDef {
        name: uname.text.clone(),
        password,
        groups,
        file: SRC_FILE.to_string(),
        line: d.line,
    })
}

fn group(d: &Directive, args: &[Word], diags: &mut Diags) -> Option<Group> {
    let (gname, members) = match args {
        [g] => (g, Vec::new()),
        [g, kw, list] if kw.is("users") => (
            g,
            list.text
                .split(',')
                .filter(|m| !m.is_empty())
                .map(|m| (m.to_string(), d.line))
                .collect(),
        ),
        _ => {
            diags.error(d.line, "group: нужны имя и необязательно users <список>");
            return None;
        }
    };
    if !valid_ident(&gname.text) {
        diags.error(d.line, format!("неверное имя группы \"{}\"", gname.text));
        return None;
    }
    Some(Group {
        name: gname.text.clone(),
        members,
    })
}

/// A password as `uniproxy_auth` reads it, in a line of a userlist.
pub(crate) fn valid_password(password: &str) -> bool {
    !password.is_empty() && !password.bytes().any(|b| b.is_ascii_whitespace() || b == b'#' || b == b'\\')
}

/// Проверка тем же путём, что сервис: строки `group` и `user` уходят в `uniproxy_auth`.
fn validate(name: &str, list_line: usize, users: &[UserDef], diags: &mut Diags) -> bool {
    let mut group_names: Vec<String> = users
        .iter()
        .flat_map(|u| u.groups.iter().cloned())
        .collect();
    group_names.sort_unstable();
    group_names.dedup();
    let mut lines: Vec<String> = group_names.iter().map(|g| format!("group {g}")).collect();
    let first_user = lines.len();
    for u in users {
        let (kw, pw) = match &u.password {
            UserPassword::Hash(h) => ("password", h),
            UserPassword::Insecure(p) => ("insecure-password", p),
        };
        if !pw.is_empty() && !valid_password(pw) {
            diags.error(
                u.line,
                format!(
                    "пароль пользователя \"{}\" содержит пробел, # или \\",
                    u.name
                ),
            );
            return false;
        }
        let mut l = format!("user {} {kw} {pw}", u.name);
        if !u.groups.is_empty() {
            l.push_str(&format!(" groups {}", u.groups.join(",")));
        }
        lines.push(l);
    }
    match uniproxy_auth::Userlist::parse(lines.iter().map(String::as_str)) {
        Ok(_) => {
            // Предупреждения о незашифрованных паролях уже выданы выше, по каждому пользователю.
            true
        }
        Err(e) => {
            let at = e
                .line()
                .and_then(|n| n.checked_sub(1))
                .map(|i| {
                    if i < first_user {
                        list_line
                    } else {
                        users.get(i - first_user).map_or(list_line, |u| u.line)
                    }
                })
                .unwrap_or(list_line);
            diags.error(at, format!("список {name}: {}", e.message()));
            false
        }
    }
}

pub(crate) fn valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}
