//! FastCGI: `fastcgi_apps` (the applications), `fastcgi` on a route (the use of one), and the
//! checks of both. And `uwsgi` and `scgi` of a route, whose servers have these schemes.

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value;

use super::rules::decode_acls;
use super::util::{block, bool_value, fields, get, has_ctl, null_error, required, text, typed, valid_header_name, valid_ident};

const APP_KEYS: &[&str] = &["docroot", "index", "path_info", "log_stderr", "pass_header", "set_param", "acls", "keep_conn"];
const SET_PARAM_KEYS: &[&str] = &["name", "value", "if", "unless"];
const PASS_HEADER_KEYS: &[&str] = &["name", "if", "unless"];

/// The parameters that say how long a request is: they are ours.
const FRAMING: [&str; 2] = ["CONTENT_LENGTH", "SCGI"];

/// `fastcgi_apps: { NAME: { ... } }`.
pub(super) fn decode_fastcgi_apps(d: &mut Diags, node: &Node) -> Option<Vec<FastcgiAppDef>> {
    let entries = block(d, node)?;
    let mut out: Vec<FastcgiAppDef> = Vec::new();
    for e in entries {
        if !valid_ident(&e.key) {
            d.err(e.key_pos, format!("неверное имя приложения \"{}\"", e.key), Some("допустимы буквы, цифры, _ - .".into()));
            continue;
        }
        if let Some(prev) = out.iter().find(|a| a.name == e.key) {
            d.err(e.key_pos, format!("приложение \"{}\" уже объявлено", e.key), Some(format!("строка {}", prev.line)));
            continue;
        }
        let Some(app) = decode_app(d, &e.value) else { continue };
        out.push(FastcgiAppDef { name: e.key.clone(), app, line: e.key_pos.line, col: e.key_pos.col });
    }
    Some(out)
}

/// What the servers of a route run, if they do not speak HTTP: the key `fastcgi` says it, or the scheme of
/// the servers. `None`: an error, which has been told.
pub(super) fn app_of_route(d: &mut Diags, entries: &[Entry], backends: &[Backend], to: Pos) -> Option<Option<FastcgiUse>> {
    let scheme = backends.iter().find_map(|b| b.app);
    let named = |app: AppScheme| Some(app) == scheme;
    for other in [AppScheme::Uwsgi, AppScheme::Scgi].into_iter().filter(|app| !named(*app)) {
        if let Some(e) = get(entries, other.name()) {
            d.err(e.key_pos, format!("{0}: серверы маршрута говорят не {0}", other.name()), Some(format!("адрес сервера: {}://host:port или {}+unix:/путь", other.name(), other.name())));
            return None;
        }
    }
    let fastcgi = get(entries, "fastcgi");
    let Some(scheme) = scheme else {
        return fastcgi.map(|e| decode_use(d, e)).map_or(Some(None), |used| used.map(Some));
    };
    if backends.iter().any(|b| b.app != Some(scheme) || b.http2) || fastcgi.is_some() {
        d.err(to, format!("{}://: все серверы маршрута должны говорить на одном протоколе", scheme.name()), None);
        return None;
    }
    let (app, pos) = match get(entries, scheme.name()) {
        Some(e) => (decode_gateway(d, &e.value, scheme)?, e.key_pos),
        None => (FastcgiApp { protocol: protocol(scheme, 0, 0), ..FastcgiApp::default() }, to),
    };
    Some(Some(FastcgiUse { source: FastcgiSource::Inline(app), line: pos.line, col: pos.col }))
}

fn protocol(scheme: AppScheme, modifier1: u8, modifier2: u8) -> AppProtocol {
    match scheme {
        AppScheme::Uwsgi => AppProtocol::Uwsgi { modifier1, modifier2 },
        AppScheme::Scgi => AppProtocol::Scgi,
    }
}

/// The block `uwsgi` or `scgi`.
fn decode_gateway(d: &mut Diags, node: &Node, scheme: AppScheme) -> Option<FastcgiApp> {
    let keys: &[&str] = match scheme {
        AppScheme::Uwsgi => &["mount", "set_param", "acls", "modifier1", "modifier2"],
        AppScheme::Scgi => &["mount", "set_param", "acls"],
    };
    let entries = fields(d, node, keys)?;
    let mount = match get(entries, "mount") {
        None => Some(None),
        Some(e) => {
            let path = text(d, &e.value)?;
            let good = path.starts_with('/') && !path.ends_with('/') && !has_ctl(path) && !path.split('/').skip(1).any(|part| matches!(part, "" | "." | ".."));
            if !good {
                d.err(e.value.pos, format!("mount: \"{path}\""), Some("путь, под которым стоит приложение, без косой черты в конце: /app".into()));
                return None;
            }
            Some(Some(path.to_owned()))
        }
    };
    let acls = match get(entries, "acls") {
        Some(e) => decode_acls(d, &e.value),
        None => Some(Vec::new()),
    };
    let set_param = match get(entries, "set_param") {
        Some(e) => decode_set_params(d, &e.value),
        None => Some(Vec::new()),
    };
    if let (Some(e), Some(set)) = (get(entries, "set_param"), &set_param)
        && let Some(ours) = set.iter().find(|p| FRAMING.iter().any(|f| p.name.replace('-', "_").eq_ignore_ascii_case(f)))
    {
        d.err(e.value.pos, format!("set_param: {} задаёт прокси", ours.name), None);
        return None;
    }
    let mut modifier = |key: &str| match get(entries, key) {
        None => Some(0),
        Some(e) => typed(d, &e.value, |s| value::parse_count_in(s, key, 0, 255)).map(|n| n as u8),
    };
    let (modifier1, modifier2) = (modifier("modifier1"), modifier("modifier2"));
    Some(FastcgiApp { protocol: protocol(scheme, modifier1?, modifier2?), mount: mount?, acls: acls?, set_param: set_param?, ..FastcgiApp::default() })
}

/// `fastcgi` of a route: a name, or an application written in place.
fn decode_use(d: &mut Diags, entry: &Entry) -> Option<FastcgiUse> {
    let pos = entry.key_pos;
    let source = match &entry.value.kind {
        Kind::Scalar { .. } => {
            let name = text(d, &entry.value)?;
            if !valid_ident(name) {
                d.err(entry.value.pos, format!("неверное имя приложения \"{name}\""), None);
                return None;
            }
            FastcgiSource::Named(name.to_string())
        }
        Kind::Map(_) => FastcgiSource::Inline(decode_app(d, &entry.value)?),
        Kind::Null => {
            null_error(d, &entry.value);
            return None;
        }
        Kind::Seq(_) | Kind::Invalid => {
            d.err(entry.value.pos, "ожидалось имя приложения или блок с docroot", None);
            return None;
        }
    };
    Some(FastcgiUse { source, line: pos.line, col: pos.col })
}

/// The body of an application: the keys of `fcgi-app`.
fn decode_app(d: &mut Diags, node: &Node) -> Option<FastcgiApp> {
    let entries = fields(d, node, APP_KEYS)?;
    let docroot = match get(entries, "docroot") {
        Some(e) => decode_docroot(d, &e.value),
        None => {
            d.err(node.pos, "приложение FastCGI должно задавать docroot", None);
            None
        }
    };
    let index = match get(entries, "index") {
        Some(e) => decode_index(d, &e.value).map(Some),
        None => Some(None),
    };
    let path_info = match get(entries, "path_info") {
        Some(e) => decode_path_info(d, &e.value).map(Some),
        None => Some(None),
    };
    let log_stderr = match get(entries, "log_stderr") {
        Some(e) => bool_value(d, &e.value),
        None => Some(false),
    };
    let acls = match get(entries, "acls") {
        Some(e) => decode_acls(d, &e.value),
        None => Some(Vec::new()),
    };
    let pass_header = match get(entries, "pass_header") {
        Some(e) => decode_pass_headers(d, &e.value),
        None => Some(Vec::new()),
    };
    let set_param = match get(entries, "set_param") {
        Some(e) => decode_set_params(d, &e.value),
        None => Some(Vec::new()),
    };
    let keep_conn = match get(entries, "keep_conn") {
        Some(e) => bool_value(d, &e.value),
        None => Some(true),
    };
    Some(FastcgiApp {
        protocol: AppProtocol::Fastcgi,
        mount: None,
        docroot: docroot?,
        index: index?,
        path_info: path_info?,
        log_stderr: log_stderr?,
        pass_header: pass_header?,
        set_param: set_param?,
        acls: acls?,
        keep_conn: keep_conn?,
    })
}

fn decode_docroot(d: &mut Diags, node: &Node) -> Option<String> {
    let path = text(d, node)?;
    if !path.starts_with('/') || path.bytes().any(|b| b < 0x20 || b == 0x7F) {
        d.err(node.pos, format!("docroot должен быть абсолютным путём: \"{path}\""), None);
        return None;
    }
    Some(path.to_string())
}

fn decode_index(d: &mut Diags, node: &Node) -> Option<String> {
    let name = text(d, node)?;
    if name.is_empty() || name.contains('/') || name.bytes().any(|b| b < 0x20 || b == 0x7F) {
        d.err(node.pos, format!("index — имя файла без «/»: \"{name}\""), None);
        return None;
    }
    Some(name.to_string())
}

/// `path_info`: a regular expression with one or two groups: the script name, and the path info.
fn decode_path_info(d: &mut Diags, node: &Node) -> Option<String> {
    let src = text(d, node)?;
    match regex::Regex::new(src) {
        Ok(re) if (2..=3).contains(&re.captures_len()) => Some(src.to_string()),
        Ok(_) => {
            d.err(
                node.pos,
                "path_info: выражение должно содержать одну или две группы",
                Some("первая группа — имя скрипта, вторая (необязательная) — PATH_INFO".into()),
            );
            None
        }
        Err(e) => {
            d.err(node.pos, format!("path_info: неверное регулярное выражение: {e}"), None);
            None
        }
    }
}

/// `pass_header`: a list of names, or of `{ name, if | unless }`.
fn decode_pass_headers(d: &mut Diags, node: &Node) -> Option<Vec<PassHeader>> {
    let mut out = Vec::new();
    for item in list_items(d, node, "pass_header")? {
        let (name, cond) = match &item.kind {
            Kind::Map(_) => {
                let Some(entries) = fields(d, item, PASS_HEADER_KEYS) else { continue };
                let name = required(d, entries, item.pos, "name").and_then(|v| text(d, v).map(str::to_string));
                (name, decode_condition(d, entries))
            }
            _ => (text(d, item).map(str::to_string), Some(None)),
        };
        let (Some(name), Some(cond)) = (name, cond) else { continue };
        if !valid_header_name(&name) {
            d.err(item.pos, format!("неверное имя заголовка \"{name}\""), None);
            continue;
        }
        if name.eq_ignore_ascii_case("proxy") {
            d.err(
                item.pos,
                "заголовок Proxy не передаётся приложению: через него подменяют HTTP_PROXY (httpoxy)",
                None,
            );
            continue;
        }
        out.push(PassHeader { name, cond });
    }
    Some(out)
}

/// `set_param`: a list of `{ name, value, if | unless }`.
fn decode_set_params(d: &mut Diags, node: &Node) -> Option<Vec<SetParam>> {
    let mut out = Vec::new();
    for item in list_items(d, node, "set_param")? {
        let Some(entries) = fields(d, item, SET_PARAM_KEYS) else { continue };
        let name = required(d, entries, item.pos, "name").and_then(|v| text(d, v).map(str::to_string));
        let value = required(d, entries, item.pos, "value").and_then(|v| text(d, v).map(str::to_string));
        let cond = decode_condition(d, entries);
        let (Some(name), Some(value), Some(cond)) = (name, value, cond) else { continue };
        if !valid_header_name(&name) {
            d.err(item.pos, format!("неверное имя параметра \"{name}\""), None);
            continue;
        }
        out.push(SetParam { name, value, cond });
    }
    Some(out)
}

/// `if: <condition>` or `unless: <condition>` in an entry of a map. `Some(None)` when there is none.
fn decode_condition(d: &mut Diags, entries: &[Entry]) -> Option<Option<String>> {
    match (get(entries, "if"), get(entries, "unless")) {
        (None, None) => Some(None),
        (Some(e), None) | (None, Some(e)) => Some(Some(format!("{} {}", e.key, text(d, &e.value)?))),
        (Some(_), Some(second)) => {
            d.err(second.key_pos, "условие может быть только одно: if или unless", None);
            None
        }
    }
}

/// The items of a list. A non-list is an error.
fn list_items<'n>(d: &mut Diags, node: &'n Node, key: &str) -> Option<&'n [Node]> {
    match &node.kind {
        Kind::Seq(items) => Some(items.as_slice()),
        Kind::Null => {
            null_error(d, node);
            None
        }
        Kind::Invalid => None,
        Kind::Scalar { .. } | Kind::Map(_) => {
            d.err(node.pos, format!("\"{key}\": ожидался список"), None);
            None
        }
    }
}

/// Every application that a route uses is declared.
pub(super) fn check_uses(d: &mut Diags, apps: &[FastcgiAppDef], sites: &[Site]) {
    for route in sites.iter().flat_map(|s| &s.routes) {
        let Action::Proxy(Proxy { fastcgi: Some(u), .. }) = &route.action else { continue };
        if let FastcgiSource::Named(name) = &u.source
            && !apps.iter().any(|a| a.name == *name)
        {
            d.err(Pos { line: u.line, col: u.col }, format!("fastcgi: приложение \"{name}\" не объявлено в fastcgi_apps"), None);
        }
    }
}

/// What a route to FastCGI servers cannot have.
pub(super) fn check_route(d: &mut Diags, used: &FastcgiUse, backends: &[Backend], health: &HealthCheck) {
    let pos = Pos { line: used.line, col: used.col };
    if let FastcgiSource::Inline(app) = &used.source
        && app.protocol != AppProtocol::Fastcgi
        && health.enabled
        && health.kind == CheckKind::Http
    {
        d.err(pos, "HTTP-проверка серверов uwsgi и scgi не поддерживается", Some("без type проверяется, что сервер принимает соединение".into()));
    }
    if backends.iter().any(|b| b.http2) {
        d.err(pos, "fastcgi: сервер не может говорить и FastCGI, и HTTP/2", None);
    }
    // The route's own HTTP check runs the application (see attach_checks). A server's named
    // check cannot: it does not know the application.
    let of_servers = backends.iter().filter_map(|b| b.check.as_ref()?.base.as_deref());
    if of_servers.clone().any(|h| h.enabled && h.kind == CheckKind::Http) {
        d.err(pos, "fastcgi: именованная HTTP-проверка сервера FastCGI не подходит", Some("задайте type: tcp или проверку маршрута".into()));
    }
}

/// An HTTP check of a route that uses a FastCGI application runs that application: the check
/// takes its document root and index. A body is not sent by a FastCGI check.
pub(super) fn attach_checks(d: &mut Diags, apps: &[FastcgiAppDef], sites: &mut [Site]) {
    for route in sites.iter_mut().flat_map(|s| s.routes.iter_mut()) {
        let Action::Proxy(p) = &mut route.action else { continue };
        let Some(u) = &p.fastcgi else { continue };
        if !p.health.enabled || p.health.kind != CheckKind::Http {
            continue;
        }
        let app = match &u.source {
            FastcgiSource::Named(name) => apps.iter().find(|a| a.name == *name).map(|a| &a.app),
            FastcgiSource::Inline(app) => Some(app),
        };
        let Some(app) = app else { continue };
        if p.health.body.is_some() {
            d.err(Pos { line: u.line, col: u.col }, "fastcgi: проверка с телом запроса не переносится", None);
            continue;
        }
        p.health.fcgi = Some(FcgiCheck { docroot: app.docroot.clone(), index: app.index.clone().unwrap_or_default() });
    }
}
