//! `php_fastcgi`, and `reverse_proxy` with `transport fastcgi`: a server that speaks FastCGI.

use uniproxy_import_base::text::quote;

use crate::cond::Cond;
use crate::flow::{Action, Flow, Item, State};
use crate::headers::Kind;
use crate::tree::{Spot, Stmt};
use crate::upstream::{self, Upstream};
use crate::values::has_placeholder;

/// What is said to the application.
#[derive(Debug, Default)]
struct App {
    servers: Vec<Upstream>,
    root: Option<String>,
    index: Option<String>,
    env: Vec<(String, String)>,
    log: bool,
    connect: Option<u64>,
    silence: Option<u64>,
}

impl Flow<'_, '_> {
    pub fn php(&mut self, item: &Item, cond: Cond, mut st: State) -> Option<State> {
        let spot = item.spot().clone();
        let mut app = App { index: Some("index.php".into()), ..App::default() };
        for text in item.texts() {
            match upstream::parse(text) {
                Ok(all) => app.servers.extend(all),
                Err(why) => spot.error(self.cx.diags, why),
            }
        }
        for sub in item.stmt.body() {
            self.of_app(sub, &mut app, "php_fastcgi");
        }
        // `try_files {path} /index.php` before it says what it does by itself.
        if let Some(tried) = st.try_files.take() {
            let is_same = tried.names.iter().all(|n| matches!(n.split('?').next().unwrap_or(""), "{path}" | "{path}/" | "{path}/index.php" | "/index.php" | "index.php"));
            if !is_same {
                tried.spot.error(self.cx.diags, "try_files перед php_fastcgi: переносятся {path}, {path}/ и /index.php");
                return Some(st);
            }
        }
        if app.servers.is_empty() {
            spot.error(self.cx.diags, "php_fastcgi: нет сервера");
            return Some(st);
        }
        spot.warn(self.cx.diags, "php_fastcgi: файлы, которые есть на диске, UniProxy отдаёт сам, пути с .php идут приложению как есть, остальные — index.php. Есть ли скрипт на диске, UniProxy не проверяет: на несуществующий .php ответит PHP-FPM, а не index.php");
        if cond.is_always() {
            self.app_route(st, app, true, &spot);
            return None;
        }
        if let Some(inside) = self.branch(&mut st, &cond, &spot) {
            self.app_route(inside, app, true, &spot);
        }
        Some(st)
    }

    /// `transport fastcgi` of a `reverse_proxy`.
    pub fn application_of(&mut self, st: State, servers: Vec<Upstream>, transport: &Stmt, spot: &Spot) {
        let mut app = App { servers, ..App::default() };
        for sub in transport.body() {
            self.of_app(sub, &mut app, "transport fastcgi");
        }
        self.app_route(st, app, false, spot);
    }

    fn of_app(&mut self, sub: &Stmt, app: &mut App, of: &str) {
        let (args, spot) = (sub.args(), &sub.spot);
        match (sub.name(), args.as_slice()) {
            ("root", [root]) => app.root = Some((*root).to_owned()),
            ("index", ["off"]) => app.index = None,
            ("index", [name]) => app.index = Some((*name).to_owned()),
            ("split", [".php"]) => {}
            ("env", [name, value]) if !has_placeholder(value) => app.env.push(((*name).to_owned(), (*value).to_owned())),
            ("env", _) => spot.error(self.cx.diags, "env: переносятся имя и постоянное значение"),
            ("capture_stderr", []) => app.log = true,
            ("dial_timeout", [t]) => app.connect = crate::duration::millis(t).filter(|t| *t > 0),
            ("read_timeout", [t]) => app.silence = crate::duration::millis(t).filter(|t| *t > 0),
            ("write_timeout", _) => spot.warn(self.cx.diags, "write_timeout не переносится: предел молчания — timeouts.idle маршрута"),
            ("resolve_root_symlink", _) => spot.warn(self.cx.diags, "resolve_root_symlink не переносится: приложение получает root как написан. Если это ссылка, которую меняет выкладка, OPcache может держать старые файлы"),
            (name, _) => spot.error(self.cx.diags, format!("{of}: \"{name}\" не переносится")),
        }
    }

    fn app_route(&mut self, st: State, app: App, with_files: bool, spot: &Spot) {
        let Some(to) = self.servers_yaml(&app.servers, spot) else { return };
        let own = app.root.clone();
        self.with_root(st, &own, spot, |flow, mut st, root| {
            if !root.starts_with('/') {
                spot.error(flow.cx.diags, format!("root {root}: приложению нужен путь целиком"));
                return None;
            }
            let root = root.trim_end_matches('/').to_owned();
            let mut keys = Vec::new();
            let front = st.front.take();
            if with_files || front.is_some() {
                let served = front.map(|f| f.served).unwrap_or_default();
                // (The index is a script: files of that kind are not sent from the disk.)
                keys.push(("files", served.without_index().yaml(&root, &[])));
            }
            keys.push(("to", to.clone()));
            keys.push(("health", "off".to_owned()));
            let mut params = Vec::new();
            let mut param = |name: &str, value: &str, unless: &str| params.push(format!("{{name: {}, value: {}{unless}}}", quote(name), quote(&crate::words::literal(value))));
            if let Some(index) = &app.index {
                // All that is no script is for the first one.
                let unless = format!(", unless: {}", quote("{ path_reg -i \\.php(/|$) }"));
                param("SCRIPT_FILENAME", &format!("{root}/{index}"), &unless);
                param("SCRIPT_NAME", &format!("/{index}"), &unless);
            }
            for (name, value) in &app.env {
                param(name, value, "");
            }
            let mut fastcgi = format!("{{docroot: {}, path_info: {}, pass_header: [Authorization]", quote(if root.is_empty() { "/" } else { &root }), quote("^(/.+?\\.php)(/.*)?$"));
            if !params.is_empty() {
                fastcgi.push_str(&format!(", set_param: [{}]", params.join(", ")));
            }
            if app.log {
                fastcgi.push_str(", log_stderr: true");
            }
            fastcgi.push('}');
            keys.push(("fastcgi", fastcgi));
            keys.push(("timeouts", crate::proxy::timeouts(app.connect, None, app.silence)));
            flow.end(st, Action::Keys(keys), Kind::Proxy, spot);
            Some(())
        });
    }
}
