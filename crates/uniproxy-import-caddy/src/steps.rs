//! The directives that are not blocks: each one either changes the way or ends it.

use uniproxy_import_base::text::quote;

use crate::cond::{Atom, Cond, Dep};
use crate::flow::{Action, Flow, Item, PathVar, Rest, State};
use crate::headers::{Kind, Part, with_groups};
use crate::tree::Spot;
use crate::values::{Format, Sample, has_placeholder, short};
use crate::words::{arg, ident, patterns, word};

impl Flow<'_, '_> {
    /// Does one directive. What is left of the way: `None` if all of it ends here.
    pub fn step(&mut self, item: &Item, rest: &Rest<'_>, mut st: State) -> Option<State> {
        let spot = item.spot().clone();
        // The matcher `file` is for files alone.
        if item.name == "file_server" && self.files_first(item, &mut st) {
            return Some(st);
        }
        if item.name == "rewrite" {
            self.rewrites(&mut st, item, rest);
            return Some(st);
        }
        let Some(cond) = self.cond_of(&mut st, item.set.as_ref(), &spot) else { return Some(st) };
        if cond.is_never() {
            return Some(st);
        }
        match item.name.as_str() {
            "header" => self.header(&mut st, item, cond),
            "request_header" => {
                let args = item.texts();
                if let [name, values @ ..] = args.as_slice() {
                    self.request_headers(&mut st, name, values, &cond, &spot);
                }
                for sub in item.stmt.body() {
                    self.request_headers(&mut st, sub.name(), &sub.args(), &cond, &sub.spot);
                }
            }
            "vars" => self.vars_step(&mut st, item, &cond),
            "map" => self.map(&mut st, item, &cond),
            "root" => self.root(&mut st, item, cond),
            "method" => match item.texts().as_slice() {
                [method] if !has_placeholder(method) => self.rule(&mut st, format!("set-method {}", word(&method.to_ascii_uppercase())), cond, [Dep::Method], &spot),
                _ => spot.error(self.cx.diags, "method: нужен один метод"),
            },
            "uri" => self.uri(&mut st, item, &cond),
            "try_files" => self.try_files(&mut st, item),
            "request_body" => self.request_body(&mut st, item, cond),
            "timeouts" => spot.warn(self.cx.diags, "timeouts не переносится: пределы молчания клиента и сервера — timeouts маршрута"),
            "encode" => self.encode(&mut st, item, &cond),
            "basic_auth" => self.basic_auth(&mut st, item, &cond),
            "forward_auth" => self.forward_auth(&mut st, item, cond),
            "log_skip" => self.rule(&mut st, "set-log-level silent".into(), cond, [], &spot),
            "log_append" => self.log_append(&mut st, item, &cond),
            "log_name" => spot.warn(self.cx.diags, "log_name не переносится: журнал у сайта один, отдельный задаёт log.to"),
            "log_level" => spot.warn(self.cx.diags, "log_level не переносится: уровень строки меняет правило set-log-level"),
            "push" => spot.warn(self.cx.diags, "push не переносится: браузеры больше не принимают Server Push"),
            "tracing" => spot.warn(self.cx.diags, "tracing не переносится: трассировку задаёт блок tracing конфигурации UniProxy"),
            "fs" | "intercept" | "templates" | "acme_server" | "metrics" | "copy_response" | "copy_response_headers" => {
                let instead = match item.name.as_str() {
                    "metrics" => ": метрики UniProxy — на listen.admin, /metrics",
                    "templates" => ": шаблонов Caddy в UniProxy нет, страницы из частей собирает ssi",
                    "acme_server" => ": UniProxy не выдаёт сертификаты другим",
                    "intercept" => ": переносится handle_response внутри reverse_proxy",
                    "fs" => ": файлы отдаются только с диска",
                    _ => ": бывает только в handle_response",
                };
                spot.error(self.cx.diags, format!("{} не переносится{instead}", item.name));
            }
            "redir" => return self.redir(item, cond, st),
            "respond" => return self.respond(item, cond, st),
            "error" => return self.error(item, cond, st),
            "abort" => return self.answer(st, "reject".into(), cond, &spot),
            "file_server" => return self.file_server(item, cond, st),
            "reverse_proxy" => return self.reverse_proxy(item, cond, st),
            "php_fastcgi" => return self.php(item, cond, st),
            other => spot.error(self.cx.diags, format!("{other} не переносится")),
        }
        Some(st)
    }

    /// A rule that answers the requests of `cond`.
    pub fn answer(&mut self, mut st: State, rule: String, cond: Cond, spot: &Spot) -> Option<State> {
        let ends = cond.is_always();
        if st.front.is_some() {
            spot.error(self.cx.diags, "ответ после file_server с pass_thru или с матчером file не переносится: за файлами может стоять только reverse_proxy");
            return None;
        }
        self.rule(&mut st, rule, cond, [], spot);
        if ends {
            self.end(st, Action::Nothing, Kind::Own, spot);
            return None;
        }
        Some(st)
    }

    /// The fields that Caddy has written before it answers by itself, and that the rules on answers leave to each
    /// route: an answer to some requests of a site has none.
    fn lasting(&self, st: &State) -> String {
        let all = ["Cache-Control", "Expires", "ETag", "Last-Modified", "Retry-After", "Content-Disposition", "Content-Language", "Location"];
        let of = |name: &&str| self.written(st, name).map(|value| format!(" hdr {name} {}", Format::of_text(&value).word()));
        if st.at_site { all.iter().filter_map(of).collect() } else { String::new() }
    }

    fn respond(&mut self, item: &Item, cond: Cond, mut st: State) -> Option<State> {
        let spot = item.spot().clone();
        let texts = item.texts();
        let is_code = |t: &str| t.len() == 3 && t.bytes().all(|b| b.is_ascii_digit());
        let some = |text: &str| Some(text.to_owned());
        let (mut body, mut code) = match texts.as_slice() {
            [] => (None, None),
            [one] if is_code(one) => (None, some(one)),
            [one] => (some(one), None),
            [body, code] => (some(body), some(code)),
            _ => {
                spot.error(self.cx.diags, "respond: текст и код, лишнее слово (текст с пробелами пишется в кавычках)");
                return None;
            }
        };
        for sub in item.stmt.body() {
            match (sub.name(), sub.args().as_slice()) {
                ("body", [text]) if body.is_none() => body = some(text),
                ("status", [status]) if code.is_none() => code = some(status),
                ("close", []) => sub.spot.warn(self.cx.diags, "respond: close не переносится, соединение остаётся открытым"),
                (name, _) => {
                    sub.spot.error(self.cx.diags, format!("respond: \"{name}\" не переносится"));
                    return None;
                }
            }
        }
        let code = match code {
            None => 200,
            Some(text) => match text.parse::<u16>().ok().filter(|c| (200..=599).contains(c)) {
                Some(code) => code,
                None => {
                    spot.error(self.cx.diags, format!("respond: код {text} не переносится, нужен от 200 до 599"));
                    return None;
                }
            },
        };
        let mut rule = format!("return status {code}");
        if let Some(body) = body.filter(|b| !b.is_empty()) {
            let kind = self.written(&st, "Content-Type").unwrap_or_else(|| {
                let is_json = crate::json::is_object_or_list(&body);
                if is_json { "application/json".into() } else { "text/plain; charset=utf-8".into() }
            });
            let format = self.format(&mut st, &body, &spot)?;
            rule.push_str(&format!(" content-type {}", word(&kind)));
            match &format.plain {
                Some(text) => rule.push_str(&format!(" string {}", one_word(text))),
                None => rule.push_str(&format!(" lf-string {}", format.word())),
            }
        }
        rule.push_str(&self.lasting(&st));
        self.answer(st, rule, cond, &spot)
    }

    fn error(&mut self, item: &Item, cond: Cond, st: State) -> Option<State> {
        let spot = item.spot().clone();
        let texts = item.texts();
        let code = match texts.as_slice() {
            [] => Some(500),
            [one] => one.parse::<u16>().ok().or(if one.bytes().all(|b| b.is_ascii_digit()) { None } else { Some(500) }),
            [_, code] => code.parse().ok(),
            _ => None,
        };
        let Some(code) = code.filter(|c| (400..=599).contains(c)) else {
            spot.error(self.cx.diags, "error: нужен текст и код от 400 до 599");
            return None;
        };
        // (The text is for the log of Caddy and for `handle_errors`.)
        self.answer(st, format!("deny deny_status {code}"), cond, &spot)
    }

    fn redir(&mut self, item: &Item, cond: Cond, mut st: State) -> Option<State> {
        let spot = item.spot().clone();
        let texts = item.texts();
        let (to, code) = match texts.as_slice() {
            [to] => (*to, "temporary"),
            [to, code] => (*to, *code),
            _ => {
                spot.error(self.cx.diags, "redir: нужны адрес и, если надо, код");
                return None;
            }
        };
        let target = self.format(&mut st, to, &spot)?;
        let extra = self.lasting(&st);
        let rule = match code {
            "html" => {
                let Some(to) = &target.plain else {
                    spot.error(self.cx.diags, "redir html с подстановкой в адресе не переносится");
                    return None;
                };
                let safe: String = to.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;").replace('>', "&gt;");
                let page = format!("<!DOCTYPE html>\n<html><head><title>Redirecting...</title><meta http-equiv=\"refresh\" content=\"0; URL='{safe}'\"></head><body>Redirecting to <a href=\"{safe}\">{safe}</a>...</body></html>\n");
                format!("return status 200 content-type \"text/html; charset=utf-8\" string {}{extra}", one_word(&page))
            }
            code => {
                let code = match code {
                    "temporary" => 302,
                    "permanent" => 301,
                    code => code.parse::<u16>().unwrap_or(0),
                };
                match code {
                    301 | 302 | 303 | 307 | 308 if extra.is_empty() => format!("redirect location {} code {code}", target.word()),
                    300..=399 | 401 => format!("return status {code} hdr Location {}{extra}", target.word()),
                    _ => {
                        spot.error(self.cx.diags, "redir: код — 3xx, 401, permanent, temporary или html");
                        return None;
                    }
                }
            }
        };
        self.answer(st, rule, cond, &spot)
    }

    fn vars_step(&mut self, st: &mut State, item: &Item, cond: &Cond) {
        let args = item.texts();
        let mut lines: Vec<(String, String, Spot)> = Vec::new();
        match args.as_slice() {
            [] => {}
            [name, value] => lines.push(((*name).to_owned(), (*value).to_owned(), item.spot().clone())),
            _ => item.spot().error(self.cx.diags, "vars: имя и значение"),
        }
        for sub in item.stmt.body() {
            match sub.args().as_slice() {
                [value] => lines.push((sub.name().to_owned(), (*value).to_owned(), sub.spot.clone())),
                _ => sub.spot.error(self.cx.diags, "vars: имя и значение"),
            }
        }
        for (name, value, spot) in lines {
            let Some(value) = self.format(st, &value, &spot) else { continue };
            if name == "root" {
                spot.error(self.cx.diags, "vars root: каталог задаёт root");
                continue;
            }
            let var = format!("txn.v_{}", ident(&name));
            self.rule(st, format!("set-var-fmt({var}) {}", value.word()), cond.clone(), [Dep::Var(var)], &spot);
        }
    }

    /// `map`: the first input that is the source gives the values.
    fn map(&mut self, st: &mut State, item: &Item, cond: &Cond) {
        let spot = item.spot().clone();
        let args: Vec<String> = item.texts().iter().map(|t| (*t).to_owned()).collect();
        let [source, places @ ..] = args.as_slice() else {
            spot.error(self.cx.diags, "map: нужны источник и подстановки, которые он задаёт");
            return;
        };
        let inner = |text: &str| text.strip_prefix('{').and_then(|t| t.strip_suffix('}')).map(str::to_owned);
        let places: Option<Vec<String>> = places.iter().map(|p| inner(p)).collect();
        let (Some(name), Some(places)) = (inner(source), places.filter(|p| !p.is_empty())) else {
            spot.error(self.cx.diags, "map: источник и то, что он задаёт, переносятся, если каждый — одна подстановка");
            return;
        };
        let sample = match self.sample(st, &name) {
            Ok(sample) => sample,
            Err(why) => return spot.error(self.cx.diags, why),
        };
        let vars: Vec<String> = places.iter().map(|_| self.new_var("map")).collect();
        let hit = self.new_var("hit");
        let mut defaults: Vec<(String, Spot)> = Vec::new();
        let mut inputs = Vec::new();
        for sub in item.stmt.body() {
            let outputs: Vec<String> = sub.args().iter().map(|a| (*a).to_owned()).collect();
            if outputs.len() > places.len() {
                sub.spot.error(self.cx.diags, "map: значений больше, чем подстановок");
                return;
            }
            if sub.name() == "default" {
                defaults = outputs.into_iter().map(|o| (o, sub.spot.clone())).collect();
            } else {
                inputs.push((sub.name().to_owned(), outputs, sub.spot.clone()));
            }
        }
        for (n, (input, outputs, spot)) in inputs.into_iter().enumerate() {
            let (test, re) = match input.strip_prefix('~') {
                Some(re) => match regex::Regex::new(re) {
                    Ok(compiled) => (format!("-m reg {}", patterns([re])), Some((re.to_owned(), compiled))),
                    Err(_) => return spot.error(self.cx.diags, format!("map: выражение {re} не разбирается")),
                },
                None => (format!("-m str {}", patterns([input.as_str()])), None),
            };
            let is_it = Cond::of(Atom::new(&format!("{} {test}", sample.expr), sample.deps.clone()));
            let Some(is_it) = self.sane(cond.and(&is_it), &spot) else { return };
            self.rule(st, format!("set-var({hit},ifnotexists) int({n})"), is_it, [Dep::Var(hit.clone())], &spot);
            let here = Cond::of(Atom::new(&format!("var({hit}) -m int {n}"), [Dep::Var(hit.clone())]));
            for (var, output) in vars.iter().zip(&outputs).filter(|(_, o)| *o != "-") {
                let Some(value) = self.output(st, output, re.as_ref(), &sample, &spot) else { return };
                self.rule(st, format!("set-var-fmt({var}) {value}"), here.clone(), [Dep::Var(var.clone())], &spot);
            }
        }
        for (var, (value, spot)) in vars.iter().zip(&defaults).filter(|(_, (v, _))| v != "-") {
            let Some(value) = self.format(st, value, spot) else { return };
            self.rule(st, format!("set-var-fmt({var},ifnotexists) {}", value.word()), cond.clone(), [Dep::Var(var.clone())], spot);
        }
        for (place, var) in places.iter().zip(vars) {
            self.mapped.insert(short(place), var);
        }
    }

    /// An output of `map`, with the groups of its input.
    fn output(&mut self, st: &mut State, text: &str, re: Option<&(String, regex::Regex)>, of: &Sample, spot: &Spot) -> Option<String> {
        let Some((re, compiled)) = re else { return self.format(st, text, spot).map(|f| f.word()) };
        let mut out = String::new();
        for part in with_groups(text, compiled, 0) {
            match part {
                Part::Text(text) => out.push_str(&self.format(st, &text, spot)?.text),
                Part::Group(n) => {
                    let var = self.new_var("s");
                    let expr = format!("{},regsub({},{})", of.expr, arg(&format!("(?s)^.*?(?:{re}).*$")), arg(&format!("\\{n}")));
                    self.rule(st, format!("set-var({var}) {}", word(&expr)), Cond::always(), [Dep::Var(var.clone())], spot);
                    out.push_str(&format!("%[var({var})]"));
                }
            }
        }
        Some(Format { text: out, plain: None, deps: Default::default() }.word())
    }

    fn request_body(&mut self, st: &mut State, item: &Item, cond: Cond) {
        for sub in item.stmt.body() {
            match (sub.name(), sub.args().as_slice()) {
                ("max_size", [size]) => match bytes(size) {
                    Some(size) if size > 0 => {
                        let cond = self.kept(st, cond.clone(), &sub.spot);
                        st.bodies.push((cond, size));
                    }
                    _ => sub.spot.error(self.cx.diags, format!("max_size: размер \"{size}\" не разбирается")),
                },
                ("read_timeout" | "write_timeout", _) => sub.spot.warn(self.cx.diags, format!("request_body {}: не переносится, предел молчания — timeouts.client маршрута", sub.name())),
                ("set", _) => sub.spot.error(self.cx.diags, "request_body set не переносится: UniProxy не заменяет тело запроса"),
                (name, _) => sub.spot.error(self.cx.diags, format!("request_body: \"{name}\" не переносится")),
            }
        }
    }

    fn encode(&mut self, st: &mut State, item: &Item, cond: &Cond) {
        let spot = item.spot();
        let mut formats: Vec<String> = item.texts().iter().map(|t| (*t).to_owned()).collect();
        let (mut level, mut smallest, mut types) = (None, 512, Vec::new());
        for sub in item.stmt.body() {
            match (sub.name(), sub.args().as_slice()) {
                (format @ ("gzip" | "zstd" | "br"), args) => {
                    formats.push(format.to_owned());
                    if format == "gzip" {
                        level = args.first().and_then(|l| l.parse::<u8>().ok()).filter(|l| (1..=9).contains(l));
                    }
                }
                ("minimum_length", [n]) => match n.parse::<u64>() {
                    Ok(n) => smallest = n.max(1),
                    Err(_) => sub.spot.error(self.cx.diags, "minimum_length: нужно число байт"),
                },
                ("match", args) => {
                    let lines: Vec<Vec<&str>> = if sub.block.is_some() { sub.body().iter().map(|s| s.words.iter().map(|w| w.text.as_str()).collect()).collect() } else { vec![args.to_vec()] };
                    for line in lines {
                        match line.as_slice() {
                            ["header", name, kind] if name.eq_ignore_ascii_case("content-type") => types.push((*kind).to_owned()),
                            _ => sub.spot.warn(self.cx.diags, "encode match: переносится только header Content-Type, остальное сжимается по типам UniProxy"),
                        }
                    }
                }
                (name, _) => sub.spot.warn(self.cx.diags, format!("encode: \"{name}\" не переносится")),
            }
        }
        if formats.is_empty() {
            formats = vec!["zstd".into(), "gzip".into()];
        }
        let mut algorithms: Vec<&str> = Vec::new();
        for format in &formats {
            match format.as_str() {
                "gzip" | "br" => algorithms.extend(["gzip", "br"].iter().find(|f| *f == format).filter(|f| !algorithms.contains(f)).copied().into_iter().collect::<Vec<_>>()),
                "zstd" => self.cx.once(spot, "encode zstd: UniProxy сжимает в gzip и br, а не в zstd. Перенесён gzip, его принимают все; br жмёт лучше: compress.algorithms: [br, gzip]"),
                other => spot.warn(self.cx.diags, format!("encode {other}: такого сжатия нет")),
            }
        }
        if algorithms.is_empty() {
            algorithms.push("gzip");
        }
        if !cond.is_always() {
            spot.warn(self.cx.diags, "encode с матчером: в UniProxy сжатие одно на сайт, сжимаются ответы на все запросы (только текстовые типы)");
        }
        let mut value = format!("{{algorithms: [{}], min_size: {smallest}b", algorithms.join(", "));
        if let Some(level) = level {
            value.push_str(&format!(", level: {level}"));
        }
        let types: Vec<String> = types.iter().map(|t| t.trim_end_matches('*')).filter(|t| !t.is_empty()).map(|t| quote(&if let Some(kind) = t.strip_suffix('/') { format!("{kind}/*") } else { t.to_owned() })).collect();
        if !types.is_empty() {
            value.push_str(&format!(", types: [{}]", types.join(", ")));
        }
        value.push('}');
        st.encoded = true;
        match &self.site.compress {
            Some(known) if *known != value => spot.warn(self.cx.diags, "второй encode с другими настройками: в UniProxy сжатие одно на сайт, действует первый"),
            _ => self.site.compress = Some(value),
        }
    }

    fn log_append(&mut self, st: &mut State, item: &Item, cond: &Cond) {
        let spot = item.spot();
        let texts = item.texts();
        let [name, value] = texts.as_slice() else {
            spot.warn(self.cx.diags, "log_append: переносятся имя и значение");
            return;
        };
        let Some(value) = self.format(st, value, spot) else { return };
        let var = self.new_var("log");
        self.rule(st, format!("set-var-fmt({var}) {}", value.word()), cond.clone(), [Dep::Var(var.clone())], spot);
        let field = ((*name).to_owned(), format!("%[var({var})]"));
        if !self.site.fields.iter().any(|(n, _)| *n == field.0) {
            self.site.fields.push(field);
        }
    }

    /// `rewrite`: of several in a row only the first that matches counts.
    fn rewrites(&mut self, st: &mut State, item: &Item, rest: &Rest<'_>) {
        // (The first of a row has done the others.)
        if st.rewritten > 0 {
            st.rewritten -= 1;
            return;
        }
        let more = Self::following(rest, "rewrite");
        if Self::is_later(rest, "rewrite") {
            item.spot().error(self.cx.diags, "rewrite вперемешку с другими директивами: из них сработал бы один, и это не переносится. Поставьте их подряд");
            return;
        }
        let all: Vec<&Item> = std::iter::once(item).chain(more).collect();
        let mut conds = Vec::new();
        for one in &all {
            let Some(cond) = self.cond_of(st, one.set.as_ref(), one.spot()) else { return };
            conds.push(cond);
        }
        if all.len() > 1 {
            st.rewritten = more.len();
            let mark = self.new_var("rewrite");
            for (n, (one, cond)) in all.iter().zip(&mut conds).enumerate() {
                self.rule(st, format!("set-var({mark},ifnotexists) int({n})"), cond.clone(), [Dep::Var(mark.clone())], one.spot());
                *cond = Cond::of(Atom::new(&format!("var({mark}) -m int {n}"), [Dep::Var(mark.clone())]));
            }
        }
        for (one, cond) in all.iter().zip(conds) {
            match one.texts().as_slice() {
                [to] => self.rewrite_to(st, to, cond, one.spot()),
                _ => one.spot().error(self.cx.diags, "rewrite: нужен один новый адрес"),
            }
        }
    }

    pub fn rewrite_to(&mut self, st: &mut State, to: &str, cond: Cond, spot: &Spot) {
        let (path, query) = to.split_once('?').map_or((to, None), |(p, q)| (p, Some(q)));
        let whole = path.contains("{uri}") || path.contains("{http.request.uri}");
        let Some(path_format) = self.format(st, path, spot) else { return };
        let rule = match (path.is_empty(), query) {
            (true, Some(query)) => {
                let Some(query) = self.format(st, query, spot) else { return };
                return self.rule(st, format!("set-query {}", query.word()), cond, [Dep::Query], spot);
            }
            (true, None) => return spot.error(self.cx.diags, "rewrite: пустой адрес"),
            (false, None) if whole => format!("set-pathq {}", path_format.word()),
            (false, None) => format!("set-path {}", path_format.word()),
            (false, Some(_)) => {
                let Some(all) = self.format(st, to, spot) else { return };
                format!("set-pathq {}", all.word())
            }
        };
        if path_format.plain.as_ref().is_some_and(|p| !p.starts_with('/')) {
            return spot.error(self.cx.diags, format!("rewrite {to}: путь начинается с /"));
        }
        self.change_path(st, rule, cond, spot);
    }

    /// A rule that writes the path, and maybe the query.
    pub fn change_path(&mut self, st: &mut State, rule: String, cond: Cond, spot: &Spot) {
        if cond.is_never() {
            return;
        }
        self.rule(st, rule, cond, [Dep::Path, Dep::Query], spot);
        st.path = PathVar::Stale;
    }

    fn uri(&mut self, st: &mut State, item: &Item, cond: &Cond) {
        let spot = item.spot().clone();
        let texts: Vec<String> = item.texts().iter().map(|t| (*t).to_owned()).collect();
        let args: Vec<&str> = texts.iter().map(String::as_str).collect();
        if args.iter().skip(1).any(|a| has_placeholder(a)) {
            return spot.error(self.cx.diags, "uri: подстановки здесь не переносятся, используйте rewrite");
        }
        let rule = match args.as_slice() {
            ["strip_prefix", prefix] => {
                if prefix.contains('%') {
                    return spot.error(self.cx.diags, "uri strip_prefix: префикс с % не переносится");
                }
                let parts: Vec<String> = prefix.split('/').filter(|p| !p.is_empty()).map(crate::glob::literal).collect();
                if parts.is_empty() {
                    return;
                }
                // The rest begins with one slash, whatever stood before it.
                format!("replace-path {} {}", word(&format!("(?i)^/+{}/*(.*)$", parts.join("/+"))), word("/\\1"))
            }
            ["strip_suffix", suffix] if !suffix.is_empty() => format!("replace-path {} {}", word(&format!("(?i)^(.*){}$", crate::glob::literal(suffix))), word("\\1")),
            ["replace", find, with] => {
                let expr = format!("pathq,regsub({},{},g)", arg(&crate::glob::literal(find)), arg(&with.replace('\\', "\\\\")));
                format!("set-pathq {}", self.through_var(st, expr, &spot))
            }
            ["replace", ..] => return spot.error(self.cx.diags, "uri replace: переносится без предела числа замен"),
            ["path_regexp", find, with] => {
                let Ok(re) = regex::Regex::new(find) else { return spot.error(self.cx.diags, format!("uri path_regexp: выражение {find} не разбирается")) };
                let with: String = with_groups(with, &re, 0).iter().map(|p| match p {
                    Part::Text(text) => text.replace('\\', "\\\\"),
                    Part::Group(n) => format!("\\{n}"),
                }).collect();
                let expr = format!("path,regsub({},{},g)", arg(find), arg(&with));
                format!("set-path {}", self.through_var(st, expr, &spot))
            }
            ["query", rest @ ..] => return self.uri_query(st, item, rest, cond, &spot),
            _ => return spot.error(self.cx.diags, format!("uri {} не переносится", args.join(" "))),
        };
        self.change_path(st, rule, cond.clone(), &spot);
    }

    /// An expression as a format, by way of a variable: it may have brackets.
    fn through_var(&mut self, st: &mut State, expr: String, spot: &Spot) -> String {
        let var = self.new_var("s");
        self.rule(st, format!("set-var({var}) {}", word(&expr)), Cond::always(), [Dep::Var(var.clone())], spot);
        format!("%[var({var})]")
    }

    /// `uri query`: one parameter is added, set or taken away.
    fn uri_query(&mut self, st: &mut State, item: &Item, args: &[&str], cond: &Cond, spot: &Spot) {
        let mut lines: Vec<(Vec<String>, Spot)> = Vec::new();
        if !args.is_empty() {
            lines.push((args.iter().map(|a| (*a).to_owned()).collect(), spot.clone()));
        }
        lines.extend(item.stmt.body().iter().map(|s| (s.words.iter().map(|w| w.text.clone()).collect(), s.spot.clone())));
        for (words, spot) in lines {
            let words: Vec<&str> = words.iter().map(String::as_str).collect();
            let (name, value) = match words.as_slice() {
                [name] if name.starts_with('-') && name.len() > 1 => (&name[1..], None),
                [name, value] if !name.contains('>') && !name.starts_with('-') => (*name, Some(*value)),
                _ => return spot.error(self.cx.diags, "uri query: переносятся имя со значением, +имя со значением и -имя"),
            };
            if words.iter().any(|w| has_placeholder(w)) {
                return spot.error(self.cx.diags, "uri query: подстановки здесь не переносятся, используйте rewrite");
            }
            let bare = name.strip_prefix('+').unwrap_or(name);
            if !name.starts_with('+') {
                // Each parameter gets a sign of its own on both sides, so that it can go without its neighbours.
                let re = format!("(?:^|&){}(?:=[^&]*)?(?:&|$)", crate::glob::literal(&escaped(bare)));
                let expr = format!("query,regsub(&,&&,g),regsub({},\"\",g),regsub(\"&+\",&,g),ltrim(&),rtrim(&)", arg(&re));
                let query = self.through_var(st, expr, &spot);
                let has = Cond::of(Atom::new("query -m found", [Dep::Query]));
                if let Ok(cond) = cond.and(&has) {
                    self.rule(st, format!("set-query {query}"), cond, [Dep::Query], &spot);
                }
            }
            if let Some(value) = value {
                let pair = crate::words::literal(&format!("{}={}", escaped(bare), escaped(value)));
                let has = Cond::of(Atom::new("query -m len gt 0", [Dep::Query]));
                let mark = self.new_var("q");
                self.rule(st, format!("set-var({mark}) bool(true)"), has, [Dep::Var(mark.clone())], &spot);
                let has = Cond::of(Atom::is_set(&mark));
                let without = has.not().unwrap_or_else(|_| Cond::never());
                for (with, text) in [(has, format!("%[query]&{pair}")), (without, pair)] {
                    if let Ok(cond) = cond.and(&with) {
                        self.rule(st, format!("set-query {}", word(&text)), cond, [Dep::Query], &spot);
                    }
                }
            }
        }
    }
}

/// A name or a value of a query.
fn escaped(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        match b {
            b if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') => out.push(b as char),
            b => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// A text that is no format, as one word that does not begin a condition.
fn one_word(text: &str) -> String {
    match text {
        "if" | "unless" => format!("\"{text}\""),
        text => word(text),
    }
}

/// `10MB`, `2GiB`, `512`: units of a thousand, and those with an `i` of 1024.
pub fn bytes(text: &str) -> Option<u64> {
    let text = text.trim();
    let digits = text.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(text.len());
    let (number, unit) = text.split_at(digits);
    let scale: u64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" => 1_000,
        "m" | "mb" => 1_000_000,
        "g" | "gb" => 1_000_000_000,
        "t" | "tb" => 1_000_000_000_000,
        "ki" | "kib" => 1 << 10,
        "mi" | "mib" => 1 << 20,
        "gi" | "gib" => 1 << 30,
        "ti" | "tib" => 1 << 40,
        _ => return None,
    };
    let (whole, part) = number.split_once('.').unwrap_or((number, ""));
    let whole: u64 = whole.parse().ok()?;
    let part: u64 = if part.is_empty() { 0 } else { format!("{part:0<6}").get(..6)?.parse().ok()? };
    whole.checked_mul(scale)?.checked_add(scale.checked_mul(part)? / 1_000_000).filter(|n| *n < 1 << 60)
}

#[cfg(test)]
mod tests {
    use super::bytes;

    #[test]
    fn sizes_as_caddy_reads_them() {
        for (text, n) in [("512", 512), ("10MB", 10_000_000), ("1.5KiB", 1536), ("2 GiB", 2 << 30), ("100mb", 100_000_000), ("1k", 1000)] {
            assert_eq!(bytes(text), Some(n), "{text}");
        }
        for text in ["", "MB", "x", "1.2.3MB", "99999999999999TB", "-1"] {
            assert_eq!(bytes(text), None, "{text}");
        }
    }
}
