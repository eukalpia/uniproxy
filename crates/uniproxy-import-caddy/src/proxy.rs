//! `reverse_proxy`: servers, how they are chosen and checked, and what is done with their answers.

use std::collections::HashMap;

use uniproxy_import_base::text::{format_ms, quote};

use crate::cond::{Cond, Deps};
use crate::duration::millis;
use crate::flow::{Action, Flow, Item, Rule, State};
use crate::headers::{Kind, status_range};
use crate::tree::{Spot, Stmt};
use crate::upstream::{self, Speaks, Upstream};
use crate::values::{has_placeholder, short};
use crate::words::word;

/// Caddy sets no limit to the silence of a server. Something has to end the wait for one that is gone.
const LONG: u64 = 3_600_000;
/// A WebSocket may be silent for longer than an answer.
const TUNNEL: u64 = 86_400_000;
/// How long a client may take nothing (`write_idle` of Caddy).
const CLIENT: u64 = 60_000;

/// What the block of a proxy says.
#[derive(Debug, Default)]
struct Said {
    servers: Vec<Upstream>,
    /// Entries of `to` for names whose addresses are found as they come.
    dynamic: Vec<String>,
    balance: Option<String>,
    weights: Vec<u16>,
    cookie: Option<String>,
    retries: Option<u64>,
    try_for: Option<u64>,
    try_every: Option<u64>,
    checks: Checks,
    max_connections: Option<u32>,
    connect: Option<u64>,
    response: Option<u64>,
    silence: Option<u64>,
    purge: Option<u64>,
    no_reuse: bool,
    tls: bool,
    /// Keys of `backend_tls`.
    tls_keys: Vec<(&'static str, String)>,
    http2: bool,
    h2c: bool,
    send_proxy: Option<&'static str>,
    host: Option<Host>,
    /// Fields that the proxy writes unless it is told not to.
    remove: Vec<String>,
    app: Option<Stmt>,
}

#[derive(Debug, Clone, PartialEq)]
enum Host {
    /// That of the client, as it was said in so many words.
    Client,
    /// The address of the server.
    Server,
    Fixed(String),
}

#[derive(Debug, Default)]
struct Checks {
    active: bool,
    path: Option<String>,
    port: Option<u16>,
    every: Option<u64>,
    timeout: Option<u64>,
    passes: Option<u64>,
    fails: Option<u64>,
    method: Option<String>,
    status: Option<String>,
    body: Option<String>,
    host: Option<String>,
    headers: Vec<(String, String)>,
    /// Failures of requests count for so long.
    window: Option<u64>,
    most: Option<u64>,
    statuses: bool,
}

/// Said in the settings, and nothing that UniProxy would do otherwise.
const NOTHING: [&str; 6] = ["flush_interval", "verbose_logs", "stream_close_delay", "stream_buffer_size", "health_follow_redirects", "proxy_status_name"];

impl Flow<'_, '_> {
    pub fn reverse_proxy(&mut self, item: &Item, cond: Cond, mut st: State) -> Option<State> {
        let spot = item.spot().clone();
        if cond.is_always() {
            self.proxy(item, st);
            return None;
        }
        if st.try_files.is_some() || st.front.is_some() {
            spot.error(self.cx.diags, "reverse_proxy с матчером после файлов (try_files, pass_thru, матчер file) не переносится");
            return Some(st);
        }
        let mut inside = st.clone();
        if self.select(&mut inside, &cond, &spot).is_some() {
            self.proxy(item, inside);
        }
        st.at_site = false;
        Some(st)
    }

    fn proxy(&mut self, item: &Item, mut st: State) {
        let spot = item.spot().clone();
        self.unanswered.clear();
        let mut said = Said::default();
        for text in item.texts() {
            self.server(text, &mut said, &spot);
        }
        self.block(&mut st, item, &mut said);
        if said.servers.is_empty() && said.dynamic.is_empty() {
            spot.error(self.cx.diags, "reverse_proxy: нет серверов");
            return;
        }
        if st.try_files.is_some() && said.app.is_none() {
            spot.error(self.cx.diags, "reverse_proxy после try_files не переносится: сервер получил бы путь файла, который есть у Caddy на диске");
            return;
        }
        let app = said.app.take();
        if let Some(app) = app {
            return self.application_of(st, said.servers, &app, &spot);
        }
        let Some(keys) = self.route_keys(&said, &spot) else { return };
        match st.front.take() {
            None => self.end(st, Action::Keys(keys), Kind::Proxy, &spot),
            Some(front) => self.with_root(st, &front.served.own_root(), &spot, |flow, mut st, root| {
                if !front.served.is_plain() {
                    front.spot.error(flow.cx.diags, "hide и status у file_server перед серверами не переносятся");
                    return None;
                }
                let mut keys = keys.clone();
                keys.insert(0, ("files", front.served.yaml(&root, &[])));
                st.try_files = None;
                flow.end(st, Action::Keys(keys), Kind::Proxy, &spot);
                Some(())
            }),
        }
    }

    fn server(&mut self, text: &str, said: &mut Said, spot: &Spot) {
        match upstream::parse(text) {
            Ok(all) => said.servers.extend(all),
            Err(why) => spot.error(self.cx.diags, why),
        }
    }

    fn time(&mut self, text: &str, spot: &Spot) -> Option<u64> {
        let ms = millis(text);
        if ms.is_none() {
            spot.error(self.cx.diags, format!("длительность \"{text}\" не разбирается"));
        }
        ms.filter(|ms| *ms > 0)
    }

    fn number(&mut self, text: &str, spot: &Spot) -> Option<u64> {
        let n = text.parse().ok();
        if n.is_none() {
            spot.error(self.cx.diags, format!("число \"{text}\" не разбирается"));
        }
        n
    }

    fn block(&mut self, st: &mut State, item: &Item, said: &mut Said) {
        let mut conditions: HashMap<String, Cond> = HashMap::new();
        for sub in item.stmt.body() {
            let (name, args, spot) = (sub.name(), sub.args(), &sub.spot);
            if let Some(matcher) = name.strip_prefix('@') {
                if let Some(cond) = self.answers(sub) {
                    conditions.insert(matcher.to_owned(), cond);
                }
                continue;
            }
            match (name, args.as_slice()) {
                ("to", all) => all.iter().for_each(|text| self.server(text, said, spot)),
                ("dynamic", _) => self.dynamic(sub, said),
                ("lb_policy", all) => self.balance(sub, all, said),
                ("lb_retries", [n]) => said.retries = self.number(n, spot),
                ("lb_try_duration", [t]) => said.try_for = self.time(t, spot),
                ("lb_try_interval", [t]) => said.try_every = self.time(t, spot),
                ("lb_retry_match", _) => spot.warn(self.cx.diags, "lb_retry_match не переносится: UniProxy повторяет запрос, если соединения не вышло, а GET и подобные — и если сервер умер, не ответив (retry_on)"),
                ("header_up", [name, values @ ..]) => self.header_up(st, name, values, said, spot),
                ("header_down", [name, values @ ..]) => {
                    if let Some(rule) = self.answer_header(st, name, values, spot) {
                        st.answers.push(rule);
                    }
                }
                ("method", [method]) if !has_placeholder(method) => {
                    self.rule(st, format!("set-method {}", word(&method.to_ascii_uppercase())), Cond::always(), [crate::cond::Dep::Method], spot);
                }
                ("rewrite", [to]) => self.rewrite_to(st, to, Cond::always(), spot),
                ("transport", ["http"]) => sub.body().iter().for_each(|s| self.transport(s, said)),
                ("transport", ["fastcgi"]) => said.app = Some(sub.clone()),
                ("transport", _) => spot.error(self.cx.diags, "transport: переносятся http и fastcgi"),
                ("handle_response" | "replace_status", _) => self.answered(st, sub, &conditions),
                // (It has been read before the sites.)
                ("trusted_proxies", _) => {}
                ("request_buffers" | "response_buffers" | "buffer_requests" | "buffer_responses" | "max_buffer_size", _) => {
                    spot.warn(self.cx.diags, format!("{name} не переносится: UniProxy передаёт тело по мере прихода"));
                }
                ("stream_timeout", _) => spot.warn(self.cx.diags, "stream_timeout не переносится: у туннеля есть предел молчания (timeouts.tunnel), а не длительности"),
                ("unhealthy_latency", _) => spot.warn(self.cx.diags, "unhealthy_latency не переносится: медленный ответ не считается сбоем"),
                (name, args) if name.starts_with("health_") || name == "fail_duration" || name == "max_fails" || name.starts_with("unhealthy_") => self.check(sub, name, args, said),
                (name, _) if NOTHING.contains(&name) => {}
                (name, _) => spot.error(self.cx.diags, format!("reverse_proxy: \"{name}\" не переносится")),
            }
        }
    }

    fn dynamic(&mut self, sub: &Stmt, said: &mut Said) {
        let (args, spot) = (sub.args(), &sub.spot);
        let value = |name: &str| sub.body().iter().find(|s| s.name() == name).and_then(|s| s.words.get(1)).map(|w| w.text.as_str());
        let entry = match args.first() {
            Some(&"srv") => {
                let name = args.get(1).copied().map(str::to_owned).or_else(|| match (value("service"), value("proto"), value("name")) {
                    (Some(service), Some(proto), Some(name)) => Some(format!("_{service}._{proto}.{name}")),
                    (None, None, Some(name)) => Some(name.to_owned()),
                    _ => None,
                });
                name.filter(|n| n.starts_with('_')).map(|n| quote(&n))
            }
            Some(&"a") => {
                let name = args.get(1).copied().or(value("name"));
                let port = args.get(2).copied().or(value("port"));
                name.zip(port.and_then(|p| p.parse::<u16>().ok())).map(|(name, port)| format!("{{addr: {}, replicas: 20}}", quote(&format!("{name}:{port}"))))
            }
            _ => None,
        };
        match entry.filter(|e| !has_placeholder(e.trim_start_matches('{'))) {
            Some(entry) => said.dynamic.push(entry),
            None => return spot.error(self.cx.diags, "dynamic: переносятся srv с именем _служба._протокол.домен и a с именем и портом"),
        }
        if sub.body().iter().any(|s| !matches!(s.name(), "name" | "port" | "service" | "proto")) {
            spot.warn(self.cx.diags, "dynamic: как часто и у кого спрашивать DNS, задаёт блок dns конфигурации UniProxy");
        }
    }

    fn balance(&mut self, sub: &Stmt, args: &[&str], said: &mut Said) {
        let spot = &sub.spot;
        let balance = match args {
            ["random"] => "random".to_owned(),
            ["random_choose"] => "random draws 2".into(),
            ["random_choose", n] => format!("random draws {}", self.number(n, spot).unwrap_or(2).clamp(1, 32)),
            ["round_robin"] => "round-robin".into(),
            ["weighted_round_robin", weights @ ..] => {
                for weight in weights {
                    match weight.parse::<u16>().ok().filter(|w| *w <= 256) {
                        Some(weight) => said.weights.push(weight),
                        None => spot.error(self.cx.diags, format!("weighted_round_robin: вес от 0 до 256, а не {weight}")),
                    }
                }
                "round-robin".into()
            }
            ["least_conn"] => "least-conn".into(),
            ["first"] => "first".into(),
            ["ip_hash" | "client_ip_hash"] => "source".into(),
            ["uri_hash"] => "uri whole".into(),
            ["query", name] => format!("url_param:{name}"),
            ["header", name] => format!("header:{name}"),
            ["cookie", rest @ ..] => {
                let name = rest.first().copied().unwrap_or("lb");
                said.cookie = Some(format!("{{name: {}}}", quote(name)));
                if rest.len() > 1 {
                    spot.warn(self.cx.diags, "lb_policy cookie: секрет не переносится, значение cookie UniProxy считает сам. Клиенты один раз получат новую cookie");
                }
                "random".into()
            }
            _ => return spot.error(self.cx.diags, format!("lb_policy {} не переносится", args.join(" "))),
        };
        if sub.block.is_some() {
            spot.warn(self.cx.diags, "lb_policy: fallback и max_age не переносятся: без ключа или cookie сервер выбирается по кругу или наугад");
        }
        said.balance = Some(balance);
    }

    fn header_up(&mut self, st: &mut State, name: &str, values: &[&str], said: &mut Said, spot: &Spot) {
        let bare = name.trim_start_matches(['+', '-', '>', '?']).trim_end_matches(':').to_ascii_lowercase();
        let forwarded = matches!(bare.as_str(), "x-forwarded-for" | "x-forwarded-proto" | "x-forwarded-host");
        if bare == "host" && !name.starts_with('-') {
            match values {
                [value] => {
                    let inner = value.strip_prefix('{').and_then(|v| v.strip_suffix('}')).map(short);
                    said.host = match inner.as_deref() {
                        Some("upstream_hostport" | "rp.upstream.hostport" | "rp.upstream.host") => Some(Host::Server),
                        Some("host" | "hostport") => Some(Host::Client),
                        _ if !has_placeholder(value) => Some(Host::Fixed((*value).to_owned())),
                        _ => {
                            // The address that the client has asked for stays in its own field.
                            self.rule(st, "set-header X-Forwarded-Host %[req.hdr(host)]".into(), Cond::always(), [], spot);
                            self.request_headers(st, "Host", values, &Cond::always(), spot);
                            Some(Host::Client)
                        }
                    };
                }
                _ => spot.error(self.cx.diags, "header_up Host: нужно одно значение"),
            }
            return;
        }
        if name.starts_with('-') && forwarded {
            said.remove.push(bare);
            return;
        }
        // What UniProxy writes by itself need not be written once more.
        let same = matches!((bare.as_str(), values.first().and_then(|v| v.strip_prefix('{')).and_then(|v| v.strip_suffix('}')).map(short).as_deref()), ("x-forwarded-proto", Some("scheme")) | ("x-forwarded-host", Some("host" | "hostport")) | ("x-forwarded-for", Some("remote_host" | "client_ip" | "remote")));
        if !(same && values.len() == 1 && !name.starts_with('+')) {
            self.request_headers(st, name, values, &Cond::always(), spot);
        }
    }

    fn transport(&mut self, sub: &Stmt, said: &mut Said) {
        let (args, spot) = (sub.args(), &sub.spot);
        match (sub.name(), args.as_slice()) {
            ("dial_timeout", [t]) => said.connect = self.time(t, spot),
            ("response_header_timeout", [t]) => said.response = self.time(t, spot),
            ("read_timeout", [t]) => said.silence = self.time(t, spot),
            ("write_timeout" | "tls_timeout" | "expect_continue_timeout" | "dial_fallback_delay", _) => spot.warn(self.cx.diags, format!("transport http {}: отдельного предела в UniProxy нет (timeouts маршрута)", sub.name())),
            ("tls", []) => said.tls = true,
            ("tls_server_name", [name]) => {
                said.tls = true;
                if has_placeholder(name) {
                    let inner = name.strip_prefix('{').and_then(|v| v.strip_suffix('}')).map(short);
                    match inner.as_deref() {
                        Some("host") => said.tls_keys.push(("sni", quote("%[req.hdr(host),host_only]"))),
                        Some("rp.upstream.host" | "upstream_hostport") => {}
                        _ => spot.error(self.cx.diags, "tls_server_name: переносятся имя и {host}"),
                    }
                } else {
                    said.tls_keys.push(("sni", quote(name)));
                }
            }
            ("tls_insecure_skip_verify", []) => {
                said.tls = true;
                spot.warn(self.cx.diags, "tls_insecure_skip_verify: сертификат сервера не проверяется, как и в Caddy: любой посредник может выдать себя за него");
                said.tls_keys.push(("verify", "false".into()));
            }
            ("tls_trusted_ca_certs", files) | ("tls_trust_pool", ["file", files @ ..]) => {
                said.tls = true;
                let mut files: Vec<&str> = files.to_vec();
                files.extend(sub.body().iter().filter(|s| s.name() == "pem_file").flat_map(|s| s.words.iter().skip(1)).map(|w| w.text.as_str()));
                match files.as_slice() {
                    [file] => said.tls_keys.push(("ca", quote(file))),
                    _ => spot.error(self.cx.diags, "доверенные CA сервера: переносится один файл, сложите сертификаты в него"),
                }
            }
            ("tls_client_auth", [cert, key]) => {
                said.tls = true;
                said.tls_keys.push(("cert", quote(cert)));
                said.tls_keys.push(("key", quote(key)));
            }
            ("tls_curves", _) => spot.warn(self.cx.diags, "tls_curves не переносится: кривые к серверу — backend_tls.curves"),
            ("tls_renegotiation", ["never"]) | ("compression" | "read_buffer" | "write_buffer" | "max_response_header" | "local_address" | "keepalive_interval", _) => {
                if sub.name() == "local_address" {
                    spot.error(self.cx.diags, "local_address не переносится: адрес для соединений с серверами — server_socket.source");
                }
            }
            ("proxy_protocol", [version]) => match *version {
                "v1" => said.send_proxy = Some("v1"),
                "v2" => said.send_proxy = Some("v2"),
                _ => spot.error(self.cx.diags, "proxy_protocol: v1 или v2"),
            },
            ("keepalive", ["off"]) => said.no_reuse = true,
            ("keepalive", [t]) => said.purge = self.time(t, spot),
            ("keepalive_idle_conns" | "keepalive_idle_conns_per_host", _) => spot.warn(self.cx.diags, format!("{} не переносится: сколько соединений держать, задаёт pool_max_conn маршрута", sub.name())),
            ("versions", versions) => {
                said.http2 = versions.contains(&"2") && !versions.contains(&"1.1");
                said.h2c = versions.contains(&"h2c");
                if versions.contains(&"3") {
                    spot.warn(self.cx.diags, "versions 3: HTTP/3 к серверам UniProxy не говорит");
                }
            }
            ("max_conns_per_host", [n]) => said.max_connections = self.number(n, spot).and_then(|n| u32::try_from(n).ok()).filter(|n| *n > 0),
            ("resolvers", _) => spot.warn(self.cx.diags, "resolvers не переносится: DNS-серверы задаёт блок dns конфигурации UniProxy"),
            ("tls_except_ports", _) => spot.error(self.cx.diags, "tls_except_ports не переносится: пишите https:// у тех серверов, где нужен TLS"),
            (name, _) => spot.error(self.cx.diags, format!("transport http: \"{name}\" не переносится")),
        }
    }

    fn check(&mut self, sub: &Stmt, name: &str, args: &[&str], said: &mut Said) {
        let spot = &sub.spot;
        let checks = &mut said.checks;
        match (name, args) {
            ("health_uri" | "health_path", [uri]) => {
                checks.active = true;
                checks.path = Some((*uri).to_owned());
            }
            ("health_port", [port]) => {
                checks.active = true;
                checks.port = port.parse().ok().filter(|p| *p > 0);
                if checks.port.is_none() {
                    spot.error(self.cx.diags, format!("health_port: порт \"{port}\""));
                }
            }
            ("health_interval", [t]) => checks.every = self.time(t, spot),
            ("health_timeout", [t]) => checks.timeout = self.time(t, spot),
            ("health_passes", [n]) => checks.passes = self.number(n, spot),
            ("health_fails", [n]) => checks.fails = self.number(n, spot),
            ("health_method", [method]) => checks.method = Some(method.to_ascii_uppercase()),
            ("health_status", [status]) => {
                checks.status = status_range(status).map(|r| r.replace(':', "-"));
                if checks.status.is_none() {
                    spot.error(self.cx.diags, format!("health_status {status}: код или вид 2xx"));
                }
            }
            ("health_body", [re]) => checks.body = Some((*re).to_owned()),
            ("health_headers", []) => {
                for line in sub.body() {
                    match line.args().as_slice() {
                        [value] if line.name().eq_ignore_ascii_case("host") => checks.host = Some((*value).to_owned()),
                        [value] => checks.headers.push((line.name().to_owned(), (*value).to_owned())),
                        _ => line.spot.error(self.cx.diags, "health_headers: поле и одно значение"),
                    }
                }
            }
            ("fail_duration", [t]) => {
                checks.window = self.time(t, spot);
                self.cx.once(spot, "fail_duration: после max_fails сбоев подряд сервер выводится, как в Caddy, но возвращает его не время, а удачная проверка: соединение раз в fail_duration");
            }
            ("max_fails", [n]) => checks.most = self.number(n, spot),
            ("unhealthy_status", codes) => {
                checks.statuses = true;
                if codes.iter().any(|c| !c.starts_with('5')) {
                    spot.warn(self.cx.diags, "unhealthy_status: сбоем считается ответ 5xx, кроме 501 и 505, а не выбранные коды (health.observe: layer7)");
                }
            }
            ("unhealthy_request_count", [n]) => said.max_connections = self.number(n, spot).and_then(|n| u32::try_from(n).ok()).filter(|n| *n > 0),
            (name, _) => spot.error(self.cx.diags, format!("reverse_proxy: \"{name}\" не переносится")),
        }
    }

    /// `handle_response` and `replace_status`: what is done instead of the answer of a server.
    fn answered(&mut self, st: &mut State, sub: &Stmt, conditions: &HashMap<String, Cond>) {
        let (args, spot) = (sub.args(), &sub.spot);
        let (cond, rest) = match args.split_first() {
            Some((first, rest)) if first.starts_with('@') => match conditions.get(&first[1..]) {
                Some(cond) => (cond.clone(), rest),
                None => return spot.error(self.cx.diags, format!("{}: {first} должен стоять выше, в этом же reverse_proxy", sub.name())),
            },
            _ => (Cond::always(), args.as_slice()),
        };
        let mut rules: Vec<String> = Vec::new();
        if sub.name() == "replace_status" {
            match rest {
                [code] if code.parse::<u16>().is_ok_and(|c| (200..=599).contains(&c)) => rules.push(format!("set-status {code}")),
                _ => return spot.error(self.cx.diags, "replace_status: нужен код"),
            }
        }
        for line in sub.body() {
            let (args, spot) = (line.args(), &line.spot);
            match (line.name(), args.as_slice()) {
                ("copy_response_headers", _) => {}
                ("copy_response", []) => break,
                ("copy_response", [code]) if code.parse::<u16>().is_ok_and(|c| (200..=599).contains(&c)) => {
                    rules.push(format!("set-status {code}"));
                    break;
                }
                ("respond", [body, more @ ..]) => {
                    let is_code = |t: &str| t.len() == 3 && t.parse::<u16>().is_ok_and(|c| (200..=599).contains(&c));
                    let (body, code) = match more {
                        [] if is_code(body) => ("", *body),
                        [] => (*body, "200"),
                        [code] if is_code(code) => (*body, *code),
                        _ => return spot.error(self.cx.diags, "respond в handle_response: текст и код от 200 до 599"),
                    };
                    let Some(body) = self.format_for_later(st, body, spot) else { return };
                    let text = if body.text.is_empty() { String::new() } else { format!(" content-type \"text/plain; charset=utf-8\" lf-string {}", body.word()) };
                    rules.push(format!("return status {code}{text}"));
                }
                ("redir", [to, more @ ..]) => {
                    let code = match more {
                        [] | ["temporary"] => "302",
                        ["permanent"] => "301",
                        [code @ ("301" | "302" | "303" | "307" | "308")] => code,
                        _ => return spot.error(self.cx.diags, "redir в handle_response: код 301, 302, 303, 307 или 308"),
                    };
                    let Some(to) = self.format_for_later(st, to, spot) else { return };
                    rules.push(format!("redirect location {} code {code}", to.word()));
                }
                ("header", [name, values @ ..]) if !name.starts_with('@') && !name.starts_with('/') => match self.answer_header(st, name.trim_start_matches('>'), values, spot) {
                    Some(rule) => rules.push(rule.text),
                    None => return,
                },
                (name, _) => return spot.error(self.cx.diags, format!("handle_response: \"{name}\" не переносится. Переносятся respond, redir, header и copy_response")),
            }
        }
        // (The first of the blocks that match is the one that counts.)
        let cond = match self.sane(self.unanswered.iter().try_fold(cond.clone(), |all, before| all.and(&before.not()?)), spot) {
            Some(cond) => cond,
            None => return,
        };
        self.unanswered.push(cond.clone());
        st.answers.extend(rules.into_iter().map(|text| Rule { text, cond: cond.clone(), changes: Deps::new(), spot: spot.clone() }));
    }

    /// The keys of the route.
    fn route_keys(&mut self, said: &Said, spot: &Spot) -> Option<Vec<(&'static str, String)>> {
        let mut keys = vec![("to", self.to(said, spot)?)];
        let host = self.host(said, spot)?;
        let several = said.servers.len() + said.dynamic.len() > 1 || !said.dynamic.is_empty();
        if several || said.balance.is_some() {
            keys.push(("balance", quote(said.balance.as_deref().unwrap_or("random"))));
        }
        if let Some(cookie) = &said.cookie {
            keys.push(("cookie", cookie.clone()));
        }
        keys.push(("health", health(said)));
        let ms = |ms: u64| quote(&format_ms(ms));
        keys.push(("timeouts", timeouts(said.connect, said.response, said.silence)));
        let retries = said.retries.or_else(|| said.try_for.map(|all| all.div_ceil(said.try_every.unwrap_or(250))));
        if let Some(n) = retries {
            if n > 10 {
                spot.warn(self.cx.diags, format!("повторов вышло бы {n}, в UniProxy их не больше 10"));
            }
            keys.push(("retries", n.min(10).to_string()));
        }
        if said.no_reuse {
            keys.push(("pool_max_conn", "0".into()));
        }
        if let Some(t) = said.purge {
            keys.push(("pool_purge_delay", ms(t)));
        }
        if !said.tls_keys.is_empty() {
            let mut seen: Vec<&str> = Vec::new();
            let all: Vec<String> = said.tls_keys.iter().filter(|(k, _)| !seen.contains(k) && { seen.push(k); true }).map(|(k, v)| format!("{k}: {v}")).collect();
            keys.push(("backend_tls", format!("{{{}}}", all.join(", "))));
        }
        let mut headers = Vec::new();
        if let Some(host) = host {
            headers.push(format!("set: {{host: {}}}", quote(&host)));
        }
        if !said.remove.is_empty() {
            headers.push(format!("remove: [{}]", said.remove.join(", ")));
        }
        if !headers.is_empty() {
            keys.push(("headers", format!("{{{}}}", headers.join(", "))));
        }
        Some(keys)
    }

    pub fn to_of(&mut self, said_servers: &[Upstream], spot: &Spot) -> Option<String> {
        self.to(&Said { servers: said_servers.to_vec(), ..Said::default() }, spot)
    }

    fn to(&mut self, said: &Said, spot: &Spot) -> Option<String> {
        let mut out = Vec::new();
        for (i, server) in said.servers.iter().enumerate() {
            let speaks = match server.speaks {
                Speaks::Http if server.bare && said.tls => Speaks::Https,
                Speaks::Http if said.h2c => Speaks::H2c,
                speaks => speaks,
            };
            let is_socket = server.host.is_empty();
            let mut more: Vec<String> = Vec::new();
            let addr = match (speaks, is_socket) {
                (Speaks::Http, _) => server.addr.clone(),
                (Speaks::Https, false) if said.http2 => format!("h2://{}", server.addr),
                (Speaks::Https, false) => format!("https://{}", server.addr),
                (Speaks::H2c, false) => format!("h2c://{}", server.addr),
                (Speaks::Https, true) => {
                    more.push("tls: true".into());
                    server.addr.clone()
                }
                (Speaks::H2c, true) => {
                    more.push("http2: true".into());
                    server.addr.clone()
                }
            };
            if said.servers[..i].iter().any(|s| s.addr == server.addr) {
                spot.error(self.cx.diags, format!("сервер {} назван дважды", server.addr));
                return None;
            }
            if let Some(weight) = said.weights.get(i).filter(|w| **w != 1) {
                more.push(format!("weight: {weight}"));
            }
            if let Some(most) = said.max_connections {
                more.push(format!("max_connections: {most}"));
            }
            if let Some(version) = said.send_proxy {
                more.push(format!("send_proxy: {version}"));
            }
            let addr = quote(&addr);
            out.push(if more.is_empty() { addr } else { format!("{{addr: {addr}, {}}}", more.join(", ")) });
        }
        out.extend(said.dynamic.iter().cloned());
        Some(format!("[{}]", out.join(", ")))
    }

    /// The `Host` for the servers, if it is not that of the client.
    fn host(&mut self, said: &Said, spot: &Spot) -> Option<Option<String>> {
        let tls = said.tls || said.servers.iter().any(|s| s.speaks == Speaks::Https);
        let wanted = said.host.clone().unwrap_or(if tls { Host::Server } else { Host::Client });
        Some(match wanted {
            Host::Client => None,
            Host::Fixed(host) => Some(host),
            Host::Server => {
                let mut hosts: Vec<&str> = said.servers.iter().map(|s| s.host.as_str()).filter(|h| !h.is_empty()).collect();
                hosts.dedup();
                match hosts.as_slice() {
                    [] => None,
                    [host] => {
                        if said.host.is_none() {
                            self.cx.once(spot, "сервер с https:// получает в Host свой адрес, как в Caddy с версии 2.11 (раньше — Host клиента). Другой задаёт headers.set.host");
                        }
                        Some((*host).to_owned())
                    }
                    _ if said.host.is_none() && hosts.iter().all(|h| h.split(':').next().is_some_and(|h| h.parse::<std::net::Ipv4Addr>().is_ok())) => {
                        spot.warn(self.cx.diags, "у серверов с https:// разные адреса: в Host остаётся имя, которое прислал клиент (Caddy с версии 2.11 ставит адрес сервера)");
                        None
                    }
                    _ => {
                        spot.error(self.cx.diags, "Host с адресом сервера: у серверов этого списка он разный, а в UniProxy заголовок один на маршрут. Задайте header_up Host с одним именем");
                        return None;
                    }
                }
            }
        })
    }
}

/// The `timeouts` of a route: to connect, for the head of the answer, and for silence.
pub fn timeouts(connect: Option<u64>, response: Option<u64>, silence: Option<u64>) -> String {
    let ms = |ms: u64| quote(&format_ms(ms));
    format!("{{connect: {}, request: {}, idle: {}, client: {}, tunnel: {}}}", ms(connect.unwrap_or(3_000)), ms(response.unwrap_or(LONG)), ms(silence.unwrap_or(LONG)), ms(CLIENT), ms(TUNNEL))
}

/// The `health` of a route. Caddy checks nobody who has not been told to be checked.
fn health(said: &Said) -> String {
    let checks = &said.checks;
    let ms = |ms: u64| quote(&format_ms(ms));
    let mut out: Vec<String> = Vec::new();
    if checks.active {
        out.push(format!("path: {}", quote(checks.path.as_deref().filter(|p| p.starts_with('/')).unwrap_or("/"))));
        out.push(format!("every: {}, timeout: {}", ms(checks.every.unwrap_or(30_000)), ms(checks.timeout.unwrap_or(5_000))));
        out.push(format!("rise: {}, fall: {}", checks.passes.unwrap_or(1).max(1), checks.fails.unwrap_or(1).max(1)));
        if let Some(method) = &checks.method {
            out.push(format!("method: {}", quote(method)));
        }
        if let Some(port) = checks.port {
            out.push(format!("port: {port}"));
            // (A check on another port does not take TLS from the server.)
            if said.tls || said.servers.iter().any(|s| s.speaks == Speaks::Https) {
                out.push("tls: true".into());
            }
        }
        if let Some(host) = &checks.host {
            out.push(format!("host: {}", quote(host)));
        }
        if !checks.headers.is_empty() {
            let all: Vec<String> = checks.headers.iter().map(|(n, v)| format!("{}: {}", quote(n), quote(v))).collect();
            out.push(format!("headers: {{{}}}", all.join(", ")));
        }
        if said.h2c || said.servers.iter().any(|s| s.speaks == Speaks::H2c) {
            out.push("h2: true".into());
        }
        let mut expect = vec![format!("{{status: {}}}", quote(checks.status.as_deref().unwrap_or("200-299")))];
        expect.extend(checks.body.iter().map(|re| format!("{{rstring: {}}}", quote(re))));
        out.push(format!("expect: [{}]", expect.join(", ")));
    }
    if let Some(window) = checks.window {
        if !checks.active {
            // A server that has failed comes back when it can be reached again.
            out.push(format!("type: tcp, every: {}, timeout: {}, rise: 1, fall: 1", ms(window.max(1_000)), ms(said.connect.unwrap_or(3_000))));
        }
        out.push(format!("observe: {}, error_limit: {}, on_error: mark-down", if checks.statuses { "layer7" } else { "layer4" }, checks.most.unwrap_or(1).max(1)));
    }
    if out.is_empty() { "off".into() } else { format!("{{{}}}", out.join(", ")) }
}
