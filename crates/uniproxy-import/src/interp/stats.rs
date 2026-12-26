//! `stats ...` of a proxy section: the statistics page that HAProxy serves on the frontend or in the
//! backend. `routes/stats_page.rs` makes a route of it.

use uniproxy_config::model::{Shown, UserDef, UserPassword, UserlistDef};

use super::{Ctx, Kind, Mode, Proxy};
use crate::extras::{SRC_FILE, valid_ident, valid_password};
use crate::sections::Directive;
use crate::time::parse_ms_or_none;

/// As HAProxy has them built in.
const URI: &str = "/haproxy?stats";
const REALM: &str = "\"HAProxy Statistics\"";
/// The longest text that a page can show.
const MAX_TEXT: usize = 256;

#[derive(Debug, Clone, Default)]
pub struct Stats {
    /// The line that turned it on. `None`: the section has no page.
    pub line: Option<usize>,
    /// The lines are those of `defaults`.
    inherited: bool,
    uri: Option<String>,
    /// As it is written, with its quotes.
    realm: Option<(String, usize)>,
    users: Vec<UserDef>,
    pub scope: Vec<(String, usize)>,
    /// Milliseconds.
    pub refresh: Option<u64>,
    pub node: Shown,
    pub description: Shown,
    pub version: bool,
    pub legends: bool,
    /// `if ...` and `unless ...` of `stats admin`.
    pub admin: Vec<(String, usize)>,
    /// `stats http-request`, or the login of `stats auth`: rules of the route.
    pub rules: Vec<(String, usize)>,
    /// Lines of `redirect` in the same section: HAProxy runs them after the page.
    pub redirects: Vec<usize>,
}

impl Stats {
    pub fn uri(&self) -> &str {
        self.uri.as_deref().unwrap_or(URI)
    }
}

/// One `stats ...` line.
pub(super) fn directive(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) {
    // The first line of its own makes a section forget those of `defaults` (proxy_parse_stats).
    if !inherited && p.stats.inherited {
        p.stats = Stats::default();
    }
    p.stats.inherited = inherited;
    let of_defaults = p.kind == Kind::Defaults;
    let (s, line) = (&mut p.stats, d.line);
    let args: Vec<&str> = d.words[1..].iter().map(|w| w.text.as_str()).collect();
    match args.as_slice() {
        ["hide-version"] => {
            // (By itself it turns nothing on.)
            s.version = false;
            return;
        }
        ["enable"] => {}
        ["show-version"] => s.version = true,
        ["show-legends"] => {
            s.legends = true;
            cx.diags.warn(line, "stats show-legends: страница показывает режим и номера, но не адреса серверов и не cookie");
        }
        ["show-modules"] => cx.diags.warn(line, "stats show-modules не переносится: счётчиков отдельных модулей HAProxy у UniProxy нет"),
        ["uri", uri] => {
            let fits = |b: u8| (0x21..0x7f).contains(&b) && !matches!(b, b'"' | b'#' | b'<' | b'>' | b'\\');
            if !uri.starts_with('/') || uri.starts_with("//") || uri.len() > MAX_TEXT || !uri.bytes().all(fits) {
                cx.diags.error(line, format!("stats uri {uri}: нужен путь от /, без пробелов, кавычек и #"));
                return;
            }
            s.uri = Some((*uri).to_owned());
        }
        ["realm", _] => s.realm = Some((d.tail(2).to_owned(), line)),
        ["auth", account] => {
            let (name, password) = account.split_once(':').unwrap_or((account, ""));
            if !valid_ident(name) || !valid_password(password) {
                cx.diags.error(line, format!("stats auth: имя \"{name}\" или его пароль не переносится: в имени буквы, цифры, _ - ., в пароле нет пробелов, # и \\"));
                return;
            }
            cx.diags.warn(line, format!("пароль пользователя \"{name}\" открытым текстом (stats auth): хранить так небезопасно, лучше хеш"));
            let user = UserDef { name: name.to_owned(), password: UserPassword::Insecure(password.to_owned()), groups: Vec::new(), file: SRC_FILE.to_owned(), line };
            // Of two accounts with one name HAProxy takes the first.
            if !s.users.iter().any(|u| u.name == user.name) {
                s.users.push(user);
            }
        }
        ["scope", name] => s.scope.push(((*name).to_owned(), line)),
        ["refresh", time] => {
            // Without a unit it is seconds here.
            let with_unit = if time.bytes().all(|b| b.is_ascii_digit()) { format!("{time}s") } else { (*time).to_owned() };
            match parse_ms_or_none(&with_unit) {
                Ok(Some(ms)) => s.refresh = Some(ms.max(1000)),
                Ok(None) => s.refresh = None,
                Err(e) => return cx.diags.error(line, format!("stats refresh: {e}")),
            }
        }
        ["show-node"] => s.node = Shown::Own,
        ["show-node", name] => s.node = shown(name),
        ["show-desc"] => s.description = Shown::Own,
        ["show-desc", words @ ..] => s.description = shown(&words.join(" ")),
        ["admin", "if" | "unless", _, ..] if !of_defaults => s.admin.push((d.tail(2).to_owned(), line)),
        ["http-request", action, ..] if !of_defaults => {
            let rule = d.tail(2);
            let with_realm = args.get(2) == Some(&"realm");
            s.rules.push((if *action == "auth" && !with_realm { rule.replacen("auth", &format!("auth realm {REALM}"), 1) } else { rule.to_owned() }, line));
        }
        ["admin" | "http-request", ..] if of_defaults => return cx.diags.error(line, format!("stats {} не допускается в секции defaults", args[0])),
        _ => return cx.diags.error(line, format!("stats {}: неизвестная или неполная директива", args.join(" "))),
    }
    p.stats.line.get_or_insert(line);
}

/// A text for the page, as long as it may be there.
fn shown(text: &str) -> Shown {
    let clean: String = text.chars().filter(|c| !c.is_control()).collect();
    let text = clean.trim();
    if text.is_empty() { Shown::No } else { Shown::Text(text[..text.floor_char_boundary(MAX_TEXT)].trim_end().to_owned()) }
}

/// When all lines of the section are read. `redirects`: its `redirect` lines.
pub(super) fn finish(p: &mut Proxy, redirects: Vec<usize>, cx: &mut Ctx<'_>) {
    let Some(line) = p.stats.line.filter(|_| p.kind != Kind::Defaults) else { return };
    if p.mode != Mode::Http {
        if !p.stats.inherited {
            cx.diags.warn(line, "stats действует только в mode http: пропущено");
        }
        p.stats = Stats::default();
        return;
    }
    p.stats.redirects = redirects;
    if let Some((_, first)) = p.stats.rules.first()
        && (!p.stats.users.is_empty() || p.stats.realm.is_some())
    {
        cx.diags.error(*first, "stats auth и stats realm вместе со stats http-request не действуют: вход задаёт что-то одно");
    }
}

/// Makes userlists of the accounts of `stats auth`, and the rule that asks for them. Sections with the
/// same accounts share a list.
pub(crate) fn logins(proxies: &mut [Proxy], lists: &mut Vec<UserlistDef>) {
    let own = lists.len();
    for p in proxies {
        if p.stats.users.is_empty() {
            continue;
        }
        let users = std::mem::take(&mut p.stats.users);
        let name = match lists[own..].iter().find(|l| l.users == users) {
            Some(list) => list.name.clone(),
            None => {
                let base = match p.name.as_deref().filter(|_| !p.stats.inherited) {
                    Some(section) if valid_ident(section) && section.len() < 48 => format!("stats-{section}"),
                    _ => "stats".to_owned(),
                };
                let is_free = |name: &String| !lists.iter().any(|l| l.name == *name);
                let numbered = (2..).map(|n| format!("{base}-{n}"));
                let name = std::iter::once(base.clone()).chain(numbered).find(is_free).unwrap_or(base);
                lists.push(UserlistDef { name: name.clone(), users });
                name
            }
        };
        let (realm, line) = p.stats.realm.clone().unwrap_or((REALM.to_owned(), p.stats.line.unwrap_or(p.line)));
        p.stats.rules.push((format!("auth realm {realm} unless {{ http_auth({name}) }}"), line));
    }
}
